// SPDX-License-Identifier: AGPL-3.0-or-later

//! The sync engine (ADR 0019, task 10b): makes each conversation live on
//! this device. Ordered reading of each conversation's sequence, the inbox
//! of Welcomes and its barrier, the pace of requests, grouped
//! acknowledgements, the passes of each connection, and the engine's
//! lifecycle; commits, sending and joins follow in commits 4 and 5 of the
//! task.

pub(crate) mod pace;
pub(crate) mod state;

pub(crate) mod read;
#[cfg(test)]
pub(crate) mod testing;

use std::collections::{HashMap, HashSet, VecDeque};
use std::future::Future;
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use tavern_crypto::identity::{ID_LEN, IdentityPublicKey};
use tavern_crypto::mls::group_id::GroupIdentity;
use tavern_crypto::mls::{Alarm, ExpectedGroup, Group, MlsError, Provider, Roster};
use tavern_protocol::gateway::v1 as proto;
use tavern_protocol::gateway::v1::client_frame::Payload as ClientPayload;
use tavern_protocol::gateway::v1::server_frame::Payload as ServerPayload;
use tavern_protocol::rest;
use tokio::sync::{mpsc, watch};
use tokio::task::JoinSet;
use uuid::Uuid;

use self::pace::{Pace, Priority};
use self::state::{Action, Context, Listed, Step, Trigger};
use crate::error::ClientError;
use crate::gateway::{GatewayEvent, Relation, RequestError};
use crate::local::mls::SqlStorage;
use crate::local::sync::{self as kept, AlarmCause, AlarmRecord, Conversation, State};
use crate::local::{LocalStore, LocalStoreError};

/// Why a step of the engine failed: always on this device's side, never a
/// refusal nor a counted failure. The step is rolled back and tried again
/// (invariant 10).
#[derive(Debug, thiserror::Error)]
pub(crate) enum Failure {
    #[error(transparent)]
    Store(#[from] LocalStoreError),
    /// OpenMLS's storage, or one of its own errors: built only by
    /// [`classify`], never from any MLS error.
    #[error("MLS: {0}")]
    Mls(MlsError),
    /// The cursor moved under this step: it is dropped, and done again.
    #[error("the conversation moved meanwhile")]
    Moved,
}

/// What an MLS error means to the engine (review of a19dd6d..a8b802d, 4).
#[derive(Debug)]
pub(crate) enum MlsOutcome {
    /// This device's own trouble (OpenMLS's storage, a bug): tried again.
    Local(Failure),
    /// The alarm of section 11.
    Alarm(AlarmCause),
    /// This device's state is not the group's.
    OutOfSync,
    /// A leaf of the group outlived its KeyPackage.
    Expired,
    /// Refused: unreadable for an application message, out of sync for a
    /// handshake message, as the caller says.
    Refused,
}

/// Classifies an MLS error, exhaustively: only OpenMLS's storage and its
/// own errors (and a state this engine should not have kept) are local, so
/// that no refusal is tried again forever.
pub(crate) fn classify(error: MlsError) -> MlsOutcome {
    match error {
        MlsError::Library(_) | MlsError::GroupExists => MlsOutcome::Local(Failure::Mls(error)),
        MlsError::Alarm(alarm) => MlsOutcome::Alarm(match alarm {
            Alarm::Leaf(_) => AlarmCause::Leaf,
            Alarm::Policy(_) => AlarmCause::Policy,
            Alarm::UnknownProposal => AlarmCause::UnknownProposal,
            Alarm::InvalidCommit(_) => AlarmCause::InvalidCommit,
        }),
        MlsError::OutOfSync(_) => MlsOutcome::OutOfSync,
        MlsError::Expired => MlsOutcome::Expired,
        MlsError::Leaf(_)
        | MlsError::Policy(_)
        | MlsError::Refused(_)
        | MlsError::BeingRemoved
        | MlsError::RemovalPending
        | MlsError::WrongSender
        | MlsError::GroupInfo
        | MlsError::Invalid(_)
        | MlsError::Padding(_)
        | MlsError::Malformed
        | MlsError::Parameters
        | MlsError::UnexpectedGroup => MlsOutcome::Refused,
    }
}

/// `FetchMessages` reads at most this many messages at a time.
const FETCH_LIMIT: u32 = 200;
/// `AckMessages` is grouped over this window (invariant 3).
const ACK_WINDOW: Duration = Duration::from_secs(1);
/// A step that failed locally is tried again after this, doubled at each
/// failure up to [`LOCAL_RETRY_MAX`] (invariant 10).
const LOCAL_RETRY: Duration = Duration::from_secs(1);
const LOCAL_RETRY_MAX: Duration = Duration::from_secs(60);
/// After this many local failures of one step in a row, the conversation
/// shows it ([`Engine::stalled`]), and the step is still tried again.
const STALL_AFTER: u32 = 3;
/// Events of the gateway waiting for the application at most: beyond, the
/// connection is closed so that the next `Ready` gives them again (the
/// rule of task 10a: the reader of events never waits for the
/// application).
const RELAY_LIMIT: usize = 1024;

/// What the engine needs of the instance: the gateway's requests, its
/// state, and the REST reads of a pass.
pub(crate) trait Instance: Send + Sync + 'static {
    /// Whether the gateway is connected (never inferred from events).
    fn is_connected(&self) -> bool;
    /// A request of the gateway, as [`crate::gateway::Gateway::request`].
    fn request(
        &self,
        payload: ClientPayload,
    ) -> impl Future<Output = Result<ServerPayload, RequestError>> + Send;
    /// `GET /v1/conversations`.
    fn conversations(
        &self,
    ) -> impl Future<Output = Result<Vec<rest::Conversation>, ClientError>> + Send;
    /// The identity keys of `users`, as this device trusts them.
    fn identity_keys(
        &self,
        users: Vec<Uuid>,
    ) -> impl Future<Output = Result<Keys, ClientError>> + Send;
    /// Closes the connection, so that the next `Ready` gives again what the
    /// application could not take in time.
    fn replay(&self);
}

/// The identity keys a conversation's devices are checked against.
#[derive(Debug, Clone, Default)]
pub(crate) struct Keys(pub(crate) HashMap<[u8; ID_LEN], IdentityPublicKey>);

impl Roster for Keys {
    fn identity_key(&self, user_id: &[u8; ID_LEN]) -> Option<IdentityPublicKey> {
        self.0.get(user_id).copied()
    }
}

/// What the engine tells the application.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum EngineEvent {
    /// An event of the gateway the engine does not handle by itself,
    /// passed on as it came (the notices, devices, friends...).
    Gateway(GatewayEvent),
    /// A conversation changed: messages written, its state, or whether it
    /// is stalled ([`Engine::stalled`]).
    Conversation(Uuid),
}

/// The members of a conversation, from the list.
#[derive(Debug, Clone, Default)]
struct Members(Vec<[u8; ID_LEN]>);

/// What an actor is asked to do.
#[derive(Debug)]
enum Input {
    /// The conversation as the list shows it.
    Listed(Listed, Members),
    /// A number of the sequence, pushed by the instance.
    Live(proto::StoredMessage),
    /// Read the sequence from the cursor.
    Read,
    /// The barrier numbered so came back, and the reader of events wrote
    /// every Welcome queued before it: none is still to come.
    Barrier(u64),
    /// Something that changes the state.
    Trigger(Trigger),
    /// Whether this device's state of the group holds its own removal.
    CheckRemoval,
}

impl Input {
    /// A global transition (an alarm, a recreation): never held behind a
    /// step that fails locally.
    fn is_global(&self) -> bool {
        matches!(
            self,
            Self::Trigger(Trigger::Alarm { .. } | Trigger::Recreate)
        ) || matches!(self, Self::Listed(listed, _) if listed.needs_recreation)
    }
}

/// A barrier's answer, handed to the reader of events: it concludes once
/// every event queued before the answer is written.
#[derive(Debug, Clone, Copy)]
struct Token {
    /// The conversation whose own barrier it is; `None` for a pass's.
    target: Option<Uuid>,
    number: u64,
}

/// What waits for the application: the events of the gateway in order, and
/// the conversations that changed, each once.
#[derive(Debug, Default)]
struct Outgoing {
    gateway: VecDeque<GatewayEvent>,
    conversations: Vec<Uuid>,
}

/// What every task of the engine shares.
struct Shared<I: Instance> {
    store: LocalStore,
    instance: Arc<I>,
    pace: Pace,
    /// This device.
    device: Uuid,
    /// The gateway minor version of the instance, from the last `Connected`.
    minor: AtomicU32,
    /// The actor of each conversation.
    actors: Mutex<HashMap<Uuid, mpsc::UnboundedSender<Input>>>,
    /// The members of each conversation, from the last list.
    members: Mutex<HashMap<Uuid, Members>>,
    /// The identity keys read so far, by user.
    keys: Mutex<Keys>,
    /// The number of the last barrier sent.
    barriers: AtomicU64,
    /// Barriers answered, to the reader of events.
    tokens: mpsc::UnboundedSender<Token>,
    /// For each conversation that entered `AwaitingWelcome` while the
    /// engine runs, the number of the last barrier sent then: only a later
    /// one concludes (review of v2, e).
    awaiting: Mutex<HashMap<Uuid, u64>>,
    /// The conversations whose step fails locally, again and again.
    stalled: Mutex<HashSet<Uuid>>,
    /// What waits for the application, and its relay's wake-up.
    outgoing: Mutex<Outgoing>,
    outgoing_ready: tokio::sync::Notify,
    /// Woken when something is to acknowledge.
    acks: tokio::sync::Notify,
    stop: watch::Receiver<bool>,
    tasks: Mutex<JoinSet<()>>,
    now: fn() -> u64,
    /// Tests: the reader of events takes this long before writing a batch.
    #[cfg(test)]
    reader_delay: Mutex<Duration>,
    /// Tests: the actions left to commits 4 and 5, as asked.
    #[cfg(test)]
    performed: Mutex<Vec<Action>>,
}

/// The running engine. [`Engine::stop`] ends it, and waits for its tasks:
/// before the store closes, before "sign out and erase this device", and
/// on `SessionEnded` (invariant 11).
pub(crate) struct Engine<I: Instance> {
    shared: Arc<Shared<I>>,
    stop: watch::Sender<bool>,
}

impl<I: Instance> Engine<I> {
    /// Starts the engine on the events of a gateway. Its events come out of
    /// the returned receiver.
    pub(crate) fn start(
        store: LocalStore,
        instance: Arc<I>,
        device: Uuid,
        gateway_events: mpsc::Receiver<GatewayEvent>,
        now: fn() -> u64,
    ) -> (Self, mpsc::Receiver<EngineEvent>) {
        let (events, received) = mpsc::channel(256);
        let (stop, stopped) = watch::channel(false);
        let (tokens, answered) = mpsc::unbounded_channel();
        let shared = Arc::new(Shared {
            store,
            instance,
            pace: Pace::default(),
            device,
            minor: AtomicU32::new(0),
            actors: Mutex::new(HashMap::new()),
            members: Mutex::new(HashMap::new()),
            keys: Mutex::new(Keys::default()),
            barriers: AtomicU64::new(0),
            tokens,
            awaiting: Mutex::new(HashMap::new()),
            stalled: Mutex::new(HashSet::new()),
            outgoing: Mutex::new(Outgoing::default()),
            outgoing_ready: tokio::sync::Notify::new(),
            acks: tokio::sync::Notify::new(),
            stop: stopped,
            tasks: Mutex::new(JoinSet::new()),
            now,
            #[cfg(test)]
            reader_delay: Mutex::new(Duration::ZERO),
            #[cfg(test)]
            performed: Mutex::new(Vec::new()),
        });
        spawn(
            &shared,
            read_events(Arc::clone(&shared), gateway_events, answered),
        );
        spawn(&shared, acknowledge(Arc::clone(&shared)));
        spawn(&shared, relay(Arc::clone(&shared), events));
        (Self { shared, stop }, received)
    }

    /// Stops the engine and waits for every one of its tasks.
    pub(crate) async fn stop(self) {
        stop_and_wait(&self.shared, &self.stop).await;
    }

    /// Whether the steps of `conversation` fail locally again and again
    /// (they are still tried).
    pub(crate) fn stalled(&self, conversation: Uuid) -> bool {
        lock(&self.shared.stalled).contains(&conversation)
    }

    /// The user asks to try again the creation of `conversation`, which
    /// could not be made ([`Conversation::creation_failed`]).
    pub(crate) fn retry_creation(&self, conversation: Uuid) {
        self.shared
            .send(conversation, Input::Trigger(Trigger::RetryCreation));
    }
}

fn lock<T>(mutex: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

async fn stop_and_wait<I: Instance>(shared: &Shared<I>, stop: &watch::Sender<bool>) {
    let _ = stop.send(true);
    lock(&shared.actors).clear();
    loop {
        let mut tasks = std::mem::take(&mut *lock(&shared.tasks));
        if tasks.is_empty() {
            return;
        }
        while tasks.join_next().await.is_some() {}
    }
}

fn spawn<I: Instance>(shared: &Shared<I>, task: impl Future<Output = ()> + Send + 'static) {
    let mut stop = shared.stop.clone();
    if *stop.borrow() {
        return;
    }
    lock(&shared.tasks).spawn(async move {
        tokio::select! {
            () = task => {}
            _ = stop.wait_for(|stopped| *stopped) => {}
        }
    });
}

/// What `transition` needs beyond the conversation's row, read in the
/// transaction of the transition.
fn context_in(
    transaction: &rusqlite::Connection,
    conversation: Uuid,
    minor: u32,
    now_ms: u64,
) -> Result<Context, LocalStoreError> {
    Ok(Context {
        minor,
        now_ms,
        resyncs_day: kept::resyncs_since(
            transaction,
            conversation,
            now_ms.saturating_sub(state::DAY_MS),
        )?,
        resyncs_month: kept::resyncs_since(
            transaction,
            conversation,
            now_ms.saturating_sub(30 * state::DAY_MS),
        )?,
        welcome_waiting: welcome_waits(transaction, conversation)?,
    })
}

/// One transition, in the caller's transaction: the transaction of the
/// operation that causes it (invariant 3; review of a19dd6d..a8b802d, 1).
/// Writes the new state and what is written with it (the pending commit
/// dropped, a resync or an alarm recorded, Welcomes dropped); returns the
/// conversation before it and the step, whose other actions the caller
/// does once the transaction is committed ([`perform`]).
fn transition(
    transaction: &rusqlite::Connection,
    id: Uuid,
    trigger: Trigger,
    minor: u32,
    now_ms: u64,
) -> Result<(Conversation, Step), LocalStoreError> {
    let context = context_in(transaction, id, minor, now_ms)?;
    let current = kept::conversation(transaction, id)?
        .unwrap_or_else(|| Conversation::new(id, State::NoGroup, now_ms));
    let pending = kept::pending_commit(transaction, id)?.map(|pending| pending.kind);
    let step = state::step(&current, pending, context, trigger);
    kept::put_conversation(transaction, &step.conversation, now_ms)?;
    for action in &step.actions {
        match *action {
            Action::DropPendingCommit => kept::drop_pending_commit(transaction, id)?,
            Action::RecordResync => kept::record_resync(transaction, id, now_ms)?,
            Action::RecordAlarm { cause, device } => kept::record_alarm(
                transaction,
                id,
                &AlarmRecord {
                    cause,
                    device,
                    user: None,
                    at_ms: now_ms,
                    lifted: false,
                },
            )?,
            Action::DropWelcomes => {
                for welcome in kept::waiting_welcomes(transaction)? {
                    if welcome.conversation == id {
                        kept::settle_welcome(transaction, welcome.welcome_id)?;
                    }
                }
            }
            _ => {}
        }
    }
    Ok((current, step))
}

impl<I: Instance> Shared<I> {
    fn stopped(&self) -> bool {
        *self.stop.borrow()
    }

    fn minor(&self) -> u32 {
        self.minor.load(Ordering::Acquire)
    }

    /// A request, at its turn; `RATE_LIMITED` holds every request.
    async fn request(
        &self,
        priority: Priority,
        payload: ClientPayload,
    ) -> Result<ServerPayload, RequestError> {
        if !self.instance.is_connected() {
            return Err(RequestError::NotSent);
        }
        self.pace.turn(priority).await;
        let answer = self.instance.request(payload).await;
        if let Err(RequestError::Refused {
            code: proto::ErrorCode::RateLimited,
            retry_after_ms,
            ..
        }) = &answer
        {
            self.pace.wait(Duration::from_millis(u64::from(
                (*retry_after_ms).max(1_000),
            )));
        }
        answer
    }

    /// Sends a barrier: a `Heartbeat`, whose answer comes after every
    /// event the instance queued before it. Once answered, the reader of
    /// events concludes it ([`Token`]). Returns whether it was answered.
    async fn barrier(&self, target: Option<Uuid>) -> bool {
        let number = self.barriers.fetch_add(1, Ordering::AcqRel) + 1;
        let answered = self
            .request(
                Priority::Read,
                ClientPayload::Heartbeat(proto::Heartbeat {}),
            )
            .await
            .is_ok();
        if answered {
            let _ = self.tokens.send(Token { target, number });
        }
        answered
    }

    /// The actor of `conversation`, started if needed.
    fn actor(self: &Arc<Self>, conversation: Uuid) -> Option<mpsc::UnboundedSender<Input>> {
        if self.stopped() {
            return None;
        }
        let mut actors = lock(&self.actors);
        if let Some(actor) = actors.get(&conversation)
            && !actor.is_closed()
        {
            return Some(actor.clone());
        }
        let (inputs, queue) = mpsc::unbounded_channel();
        actors.insert(conversation, inputs.clone());
        drop(actors);
        spawn(self, run_actor(Arc::clone(self), conversation, queue));
        Some(inputs)
    }

    fn send(self: &Arc<Self>, conversation: Uuid, input: Input) {
        if let Some(actor) = self.actor(conversation) {
            let _ = actor.send(input);
        }
    }

    /// The identity keys of `members`, read once; `None` if they cannot
    /// be read now.
    async fn roster(&self, members: &Members) -> Option<Keys> {
        let missing: Vec<Uuid> = {
            let keys = lock(&self.keys);
            members
                .0
                .iter()
                .filter(|user| !keys.0.contains_key(*user))
                .map(|user| Uuid::from_bytes(*user))
                .collect()
        };
        if !missing.is_empty() {
            match self.instance.identity_keys(missing).await {
                Ok(found) => lock(&self.keys).0.extend(found.0),
                Err(error) => {
                    tracing::warn!(%error, "cannot read the identity keys");
                    return None;
                }
            }
        }
        let keys = lock(&self.keys);
        Some(Keys(
            members
                .0
                .iter()
                .filter_map(|user| keys.0.get(user).map(|key| (*user, *key)))
                .collect(),
        ))
    }

    /// Hands `event` to the application without waiting for it: a
    /// conversation's change once until it is taken, a gateway event in
    /// order. Beyond [`RELAY_LIMIT`] waiting events, the connection is
    /// closed so that the next `Ready` gives them again.
    fn tell(&self, event: EngineEvent) {
        let mut outgoing = lock(&self.outgoing);
        match event {
            EngineEvent::Conversation(id) => {
                if !outgoing.conversations.contains(&id) {
                    outgoing.conversations.push(id);
                }
            }
            EngineEvent::Gateway(event) => {
                if outgoing.gateway.len() >= RELAY_LIMIT {
                    drop(outgoing);
                    tracing::warn!("the application is behind: the connection is replayed");
                    self.instance.replay();
                    return;
                }
                outgoing.gateway.push_back(event);
            }
        }
        drop(outgoing);
        self.outgoing_ready.notify_one();
    }

    /// Marks `conversation` as stalled or not, and says so.
    fn stall(&self, conversation: Uuid, stalled: bool) {
        let changed = if stalled {
            lock(&self.stalled).insert(conversation)
        } else {
            lock(&self.stalled).remove(&conversation)
        };
        if changed {
            self.tell(EngineEvent::Conversation(conversation));
        }
    }

    /// The conversations whose members include `user`.
    fn conversations_of(&self, user: Uuid) -> Vec<Uuid> {
        lock(&self.members)
            .iter()
            .filter(|(_, members)| members.0.contains(user.as_bytes()))
            .map(|(id, _)| *id)
            .collect()
    }
}

/// Hands what waits to the application, at its pace.
async fn relay<I: Instance>(shared: Arc<Shared<I>>, events: mpsc::Sender<EngineEvent>) {
    loop {
        let next = {
            let mut outgoing = lock(&shared.outgoing);
            match outgoing.gateway.pop_front() {
                Some(event) => Some(EngineEvent::Gateway(event)),
                None if !outgoing.conversations.is_empty() => {
                    Some(EngineEvent::Conversation(outgoing.conversations.remove(0)))
                }
                None => None,
            }
        };
        match next {
            Some(event) => {
                if events.send(event).await.is_err() {
                    return;
                }
            }
            None => shared.outgoing_ready.notified().await,
        }
    }
}

/// The reader of the gateway's events: never waits for the network nor
/// for the application. Each batch of what is available is written in one
/// transaction (Welcomes in the inbox), then handed to the actors; the
/// inbox is acknowledged by the task of acknowledgements, at the lowest
/// priority (section "Progress"). A barrier's answer is concluded here,
/// once every event queued before it is written (review of
/// a19dd6d..a8b802d, 3).
async fn read_events<I: Instance>(
    shared: Arc<Shared<I>>,
    mut gateway_events: mpsc::Receiver<GatewayEvent>,
    mut tokens: mpsc::UnboundedReceiver<Token>,
) {
    let mut batch = Vec::new();
    loop {
        tokio::select! {
            biased;
            received = gateway_events.recv_many(&mut batch, 512) => {
                if received == 0 {
                    return;
                }
                if !handle_events(&shared, &mut batch).await {
                    return;
                }
            }
            Some(token) = tokens.recv() => {
                // The instance queued before its answer everything it sent
                // before it: written first.
                while let Ok(event) = gateway_events.try_recv() {
                    batch.push(event);
                }
                if !batch.is_empty() && !handle_events(&shared, &mut batch).await {
                    return;
                }
                conclude(&shared, token);
            }
        }
    }
}

/// A barrier concluded: to its conversation, or, a pass's, to every
/// conversation, which then reads its sequence.
fn conclude<I: Instance>(shared: &Arc<Shared<I>>, token: Token) {
    match token.target {
        Some(conversation) => shared.send(conversation, Input::Barrier(token.number)),
        None => {
            let conversations: Vec<Uuid> = lock(&shared.members).keys().copied().collect();
            for conversation in conversations {
                shared.send(conversation, Input::Barrier(token.number));
                shared.send(conversation, Input::Read);
            }
        }
    }
}

/// One batch of the gateway's events. Returns `false` once the session
/// ended.
async fn handle_events<I: Instance>(
    shared: &Arc<Shared<I>>,
    batch: &mut Vec<GatewayEvent>,
) -> bool {
    #[cfg(test)]
    {
        let delay = *lock(&shared.reader_delay);
        if !delay.is_zero() {
            tokio::time::sleep(delay).await;
        }
    }
    let welcomes: Vec<proto::WelcomeEvent> = batch
        .iter()
        .filter_map(|event| match event {
            GatewayEvent::Welcome(welcome) => Some(welcome.clone()),
            _ => None,
        })
        .collect();
    if !welcomes.is_empty() {
        let now_ms = (shared.now)();
        let written = shared
            .store
            .transaction(move |transaction| {
                let mut conversations = HashSet::new();
                let mut dropped = false;
                for welcome in &welcomes {
                    let (Ok(id), Ok(conversation)) = (
                        Uuid::from_slice(&welcome.welcome_id),
                        Uuid::from_slice(&welcome.conversation_id),
                    ) else {
                        continue;
                    };
                    let received = kept::receive_welcome(
                        transaction,
                        id,
                        conversation,
                        welcome.joined_seq,
                        &welcome.mls_welcome,
                        now_ms,
                    )?;
                    dropped |= !received.dropped.is_empty();
                    conversations.insert(conversation);
                }
                Ok::<_, LocalStoreError>((conversations, dropped))
            })
            .await;
        match written {
            Ok((conversations, dropped)) => {
                shared.acks.notify_one();
                for conversation in conversations {
                    shared.send(conversation, Input::Trigger(Trigger::Welcome));
                }
                // Welcomes dropped from a full inbox (review of
                // a19dd6d..a8b802d, minor 4): the list tells what they were
                // for (a barrier without them, a later generation).
                if dropped {
                    let again = Arc::clone(shared);
                    spawn(shared, async move {
                        list(&again).await;
                    });
                }
            }
            // Not written: not acknowledged, so the instance sends them
            // again at the next connection.
            Err(error) => tracing::warn!(%error, "cannot keep the Welcomes"),
        }
    }
    for event in batch.drain(..) {
        match event {
            GatewayEvent::Welcome(_) => {}
            GatewayEvent::Sequenced(message) => {
                if let Ok(conversation) = Uuid::from_slice(&message.conversation_id) {
                    shared.send(conversation, Input::Live(message));
                }
            }
            GatewayEvent::Connected { protocol_minor, .. } => {
                shared.minor.store(protocol_minor, Ordering::Release);
                let pass = Arc::clone(shared);
                spawn(shared, async move { full_pass(pass).await });
                shared.tell(EngineEvent::Gateway(event));
            }
            GatewayEvent::EventsMissed => {
                let actors: Vec<_> = lock(&shared.actors).keys().copied().collect();
                for conversation in actors {
                    shared.send(conversation, Input::Read);
                }
            }
            GatewayEvent::JoinConversation { conversation_id } => {
                shared.send(conversation_id, Input::Trigger(Trigger::JoinConversation));
            }
            GatewayEvent::RecreateConversation { conversation_id } => {
                shared.send(conversation_id, Input::Trigger(Trigger::Recreate));
            }
            GatewayEvent::ConversationCreated { .. } => {
                let pass = Arc::clone(shared);
                spawn(shared, async move {
                    list(&pass).await;
                });
                shared.tell(EngineEvent::Gateway(event));
            }
            // A change of circumstances for a creation that could not be
            // made (review of a19dd6d..a8b802d, 6).
            GatewayEvent::FriendshipChanged {
                user_id,
                relation: Relation::Friends,
            }
            | GatewayEvent::UserDevicesChanged {
                user_id,
                added: true,
                ..
            } => {
                for conversation in shared.conversations_of(user_id) {
                    shared.send(conversation, Input::Trigger(Trigger::CircumstancesChanged));
                }
                shared.tell(EngineEvent::Gateway(event));
            }
            GatewayEvent::SessionEnded(_) => {
                shared.tell(EngineEvent::Gateway(event));
                // The engine ends with the session; its owner stops it
                // and waits for it before closing the store.
                return false;
            }
            other => shared.tell(EngineEvent::Gateway(other)),
        }
    }
    true
}

/// The pass of a connection: the list, then the barrier, then each
/// conversation reads (invariant 5). Done at each `Connected`, even without
/// a `Disconnected` before it.
async fn full_pass<I: Instance>(shared: Arc<Shared<I>>) {
    if !list(&shared).await {
        return;
    }
    // The barrier: its answer comes after every event the instance queued
    // before it, the Welcomes it replays included; the reader concludes it,
    // and each conversation then reads. Not connected any more: the next
    // `Connected` does it again.
    shared.barrier(None).await;
}

/// Reads the list of conversations and hands each to its actor. Returns
/// whether it was read.
async fn list<I: Instance>(shared: &Arc<Shared<I>>) -> bool {
    let conversations = match shared.instance.conversations().await {
        Ok(conversations) => conversations,
        Err(error) => {
            tracing::warn!(%error, "cannot list the conversations");
            return false;
        }
    };
    for listed in conversations {
        let members = Members(listed.members.iter().map(|user| *user.as_bytes()).collect());
        lock(&shared.members).insert(listed.conversation_id, members.clone());
        let row = Listed {
            group: listed
                .generation
                .zip(listed.epoch)
                .map(|(generation, epoch)| (u64::from(generation), epoch)),
            joined: listed.joined,
            read_only: listed.read_only,
            needs_recreation: listed.needs_recreation,
        };
        shared.send(listed.conversation_id, Input::Listed(row, members));
    }
    true
}

/// The actor of one conversation: its inputs one at a time, each step in
/// one transaction (the guard of invariant 1). A step that fails locally is
/// tried again later and later; meanwhile a global transition (an alarm, a
/// recreation) is not held behind it, and the others wait their turn
/// (review of a19dd6d..a8b802d, 4).
async fn run_actor<I: Instance>(
    shared: Arc<Shared<I>>,
    id: Uuid,
    mut inputs: mpsc::UnboundedReceiver<Input>,
) {
    let mut deferred: VecDeque<Input> = VecDeque::new();
    loop {
        let input = match deferred.pop_front() {
            Some(input) => input,
            None => match inputs.recv().await {
                Some(input) => input,
                None => return,
            },
        };
        let mut retry = LOCAL_RETRY;
        let mut failures = 0;
        let mut globals: VecDeque<Input> = VecDeque::new();
        loop {
            match handle(&shared, id, &input).await {
                Ok(()) => break,
                Err(Failure::Moved) => {}
                Err(error) => {
                    // A local failure: rolled back, tried again later and
                    // later; never a refusal, never a resync or a broken
                    // conversation (invariant 10).
                    tracing::warn!(%error, "a step of the sync engine failed");
                    failures += 1;
                    if failures == STALL_AFTER {
                        shared.stall(id, true);
                    }
                    let wait = tokio::time::sleep(retry);
                    tokio::pin!(wait);
                    loop {
                        for _ in 0..globals.len() {
                            if let Some(global) = globals.pop_front()
                                && handle(&shared, id, &global).await.is_err()
                            {
                                globals.push_back(global);
                            }
                        }
                        if shared.stopped() {
                            return;
                        }
                        tokio::select! {
                            () = &mut wait => break,
                            next = inputs.recv() => match next {
                                Some(next) if next.is_global() => globals.push_back(next),
                                Some(next) => deferred.push_back(next),
                                None => return,
                            },
                        }
                    }
                    retry = (retry * 2).min(LOCAL_RETRY_MAX);
                }
            }
            if shared.stopped() {
                return;
            }
        }
        // Global transitions still to do come first.
        while let Some(global) = globals.pop_back() {
            deferred.push_front(global);
        }
        if failures >= STALL_AFTER {
            shared.stall(id, false);
        }
    }
}

/// The conversation `id`, kept from now on if it is new (first seen at
/// `created_at_ms`).
async fn conversation<I: Instance>(
    shared: &Shared<I>,
    id: Uuid,
    created_at_ms: u64,
) -> Result<Conversation, Failure> {
    let now_ms = (shared.now)();
    Ok(shared
        .store
        .transaction(move |transaction| {
            if let Some(found) = kept::conversation(transaction, id)? {
                return Ok::<_, LocalStoreError>(found);
            }
            let new = Conversation::new(id, State::NoGroup, created_at_ms);
            kept::put_conversation(transaction, &new, now_ms)?;
            Ok(new)
        })
        .await?)
}

async fn handle<I: Instance>(
    shared: &Arc<Shared<I>>,
    id: Uuid,
    input: &Input,
) -> Result<(), Failure> {
    match input {
        Input::Listed(listed, members) => {
            lock(&shared.members).insert(id, members.clone());
            conversation(shared, id, (shared.now)()).await?;
            apply(shared, id, Trigger::Listed(*listed)).await
        }
        Input::Trigger(trigger) => {
            conversation(shared, id, (shared.now)()).await?;
            apply(shared, id, *trigger).await
        }
        Input::Barrier(number) => {
            let current = conversation(shared, id, (shared.now)()).await?;
            let entered = lock(&shared.awaiting).get(&id).copied().unwrap_or(0);
            // Only a barrier sent after the entry concludes.
            if current.state != State::AwaitingWelcome || *number <= entered {
                return Ok(());
            }
            let waiting = shared
                .store
                .transaction(move |transaction| welcome_waits(transaction, id))
                .await?;
            let trigger = if waiting {
                Trigger::Welcome
            } else {
                Trigger::BarrierPassed
            };
            apply(shared, id, trigger).await
        }
        Input::Live(message) => {
            let current = conversation(shared, id, (shared.now)()).await?;
            if matches!(current.state, State::Resyncing | State::Joining)
                && current.failed_epoch.is_some()
            {
                // An external commit waiting for another epoch.
                let epoch = if message.kind == proto::MessageKind::Commit as i32 {
                    message.epoch.saturating_add(1)
                } else {
                    message.epoch
                };
                return apply(shared, id, Trigger::EpochSeen { epoch }).await;
            }
            if message.seq <= current.cursor || !reads(current.state) {
                return Ok(());
            }
            if message.seq == current.cursor + 1 {
                // In order: processed at once, no fetch.
                return read_messages(shared, &current, std::slice::from_ref(message)).await;
            }
            // Ahead of the cursor: the numbers between are fetched first.
            catch_up(shared, id).await
        }
        Input::Read => catch_up(shared, id).await,
        Input::CheckRemoval => check_removal(shared, id).await,
    }
}

/// Whether a Welcome of `conversation` waits in the inbox.
fn welcome_waits(
    transaction: &rusqlite::Connection,
    conversation: Uuid,
) -> Result<bool, LocalStoreError> {
    Ok(kept::waiting_welcomes(transaction)?
        .iter()
        .any(|welcome| welcome.conversation == conversation))
}

/// Whether a conversation in `state` reads its sequence.
fn reads(state: State) -> bool {
    matches!(state, State::Joined | State::BeingRemoved { .. })
}

/// The identity of the group this device holds for `conversation`.
fn identity(conversation: &Conversation) -> GroupIdentity {
    GroupIdentity {
        conversation_id: *conversation.id.as_bytes(),
        generation: u32::try_from(conversation.generation).unwrap_or(u32::MAX),
    }
}

/// Reads the sequence from the cursor, batch after batch, until the
/// instance has no more or reading stops.
async fn catch_up<I: Instance>(shared: &Arc<Shared<I>>, id: Uuid) -> Result<(), Failure> {
    loop {
        let current = conversation(shared, id, (shared.now)()).await?;
        if !reads(current.state) {
            return Ok(());
        }
        if let State::BeingRemoved { proposal } = current.state
            && current.cursor >= proposal
        {
            return apply(shared, id, Trigger::RemovalReached).await;
        }
        let request = ClientPayload::FetchMessages(proto::FetchMessages {
            conversation_id: id.as_bytes().to_vec(),
            after_seq: current.cursor,
            limit: FETCH_LIMIT,
        });
        let batch = match shared.request(Priority::Read, request).await {
            Ok(ServerPayload::MessageBatch(batch)) => batch,
            // Never a member of the conversation's group: nothing to read,
            // it joins (a device being removed reads up to its removal).
            Err(RequestError::Refused {
                code: proto::ErrorCode::NotAMember,
                ..
            }) => return apply(shared, id, Trigger::RemovalReached).await,
            Err(RequestError::Refused {
                code: proto::ErrorCode::GroupRecreationRequired,
                ..
            }) => return apply(shared, id, Trigger::Recreate).await,
            // Not connected, or no answer: the next pass reads again.
            Ok(_) | Err(_) => return Ok(()),
        };
        if batch.messages.is_empty() {
            return Ok(());
        }
        let before = current.cursor;
        read_messages(shared, &current, &batch.messages).await?;
        let after = conversation(shared, id, (shared.now)()).await?;
        if after.state != current.state || after.cursor == before || !batch.more {
            return Ok(());
        }
    }
}

/// One batch, in one transaction with the transition it stops on (review
/// of a19dd6d..a8b802d, 1); the acknowledgement is grouped.
async fn read_messages<I: Instance>(
    shared: &Arc<Shared<I>>,
    current: &Conversation,
    messages: &[proto::StoredMessage],
) -> Result<(), Failure> {
    let id = current.id;
    let members = lock(&shared.members).get(&id).cloned().unwrap_or_default();
    let Some(roster) = shared.roster(&members).await else {
        // The keys could not be read (offline): the next pass reads again.
        return Ok(());
    };
    let before = current.cursor;
    let (current, messages) = (current.clone(), messages.to_vec());
    let (device, now_ms, minor) = (shared.device, (shared.now)(), shared.minor());
    let (read, transitioned) = shared
        .store
        .transaction(move |transaction| {
            let pending = kept::pending_commit(transaction, id)?;
            let reader = read::Reader {
                device,
                expected: ExpectedGroup {
                    identity: identity(&current),
                    participants: &members.0,
                },
                roster: &roster,
                now_ms,
            };
            let read =
                read::read_batch(transaction, &reader, &current, pending.as_ref(), &messages)?;
            if read.merged_pending || read.superseded_pending {
                kept::drop_pending_commit(transaction, id)?;
            }
            // What stops the batch, or a commit to build again once the
            // batch is read, in its transaction.
            let trigger = read
                .stop
                .or(read.superseded_pending.then_some(Trigger::CommitNeeded));
            let transitioned = match trigger {
                Some(trigger) => Some(transition(transaction, id, trigger, minor, now_ms)?),
                None => None,
            };
            Ok::<_, Failure>((read, transitioned))
        })
        .await?;
    if read.written > 0 || read.cursor > before {
        shared.tell(EngineEvent::Conversation(id));
        shared.acks.notify_one();
    }
    if let Some((before, step)) = transitioned {
        perform(shared, id, &before, step);
    }
    Ok(())
}

/// Whether this device's state of the group holds its own removal, which
/// the list or a refusal suggests: it then reads up to it (the proposal may
/// be behind the cursor) and joins again. Without a state, it resyncs.
async fn check_removal<I: Instance>(shared: &Arc<Shared<I>>, id: Uuid) -> Result<(), Failure> {
    let (now_ms, minor) = ((shared.now)(), shared.minor());
    let transitioned = shared
        .store
        .transaction(move |transaction| {
            let Some(current) = kept::conversation(transaction, id)? else {
                return Ok(None);
            };
            if current.state != State::Joined {
                return Ok(None);
            }
            let provider = Provider::new(SqlStorage::new(transaction));
            let trigger = match Group::load(&provider, identity(&current)) {
                Ok(Some(group)) if group.being_removed() => Trigger::SelfRemoval {
                    seq: current.cursor,
                },
                // A member in good standing: the list was older than its
                // state.
                Ok(Some(_)) => return Ok(None),
                Ok(None) => Trigger::NoState,
                Err(error) => match classify(error) {
                    MlsOutcome::Local(failure) => return Err(failure),
                    _ => Trigger::NoState,
                },
            };
            Ok::<_, Failure>(Some(transition(transaction, id, trigger, minor, now_ms)?))
        })
        .await?;
    if let Some((before, step)) = transitioned {
        perform(shared, id, &before, step);
    }
    Ok(())
}

/// One transition in its own transaction, for what happened outside any
/// MLS operation of this device (an event, an answer, the list).
async fn apply<I: Instance>(
    shared: &Arc<Shared<I>>,
    id: Uuid,
    trigger: Trigger,
) -> Result<(), Failure> {
    let (now_ms, minor) = ((shared.now)(), shared.minor());
    let (before, step) = shared
        .store
        .transaction(move |transaction| transition(transaction, id, trigger, minor, now_ms))
        .await?;
    perform(shared, id, &before, step);
    Ok(())
}

/// What a step does once its transaction is committed.
fn perform<I: Instance>(shared: &Arc<Shared<I>>, id: Uuid, before: &Conversation, step: Step) {
    if *before != step.conversation {
        shared.tell(EngineEvent::Conversation(id));
    }
    if before.state != State::AwaitingWelcome && step.conversation.state == State::AwaitingWelcome {
        let last = shared.barriers.load(Ordering::Acquire);
        lock(&shared.awaiting).insert(id, last);
    }
    for action in step.actions {
        match action {
            Action::Read => shared.send(id, Input::Read),
            Action::CheckRemoval => shared.send(id, Input::CheckRemoval),
            Action::Then(trigger) => shared.send(id, Input::Trigger(trigger)),
            Action::ReadList => {
                let again = Arc::clone(shared);
                spawn(shared, async move {
                    list(&again).await;
                });
            }
            Action::Barrier => {
                let again = Arc::clone(shared);
                // Not connected: the next pass sends its own.
                spawn(shared, async move {
                    again.barrier(Some(id)).await;
                });
            }
            // Written in the transition's transaction.
            Action::DropPendingCommit
            | Action::RecordResync
            | Action::RecordAlarm { .. }
            | Action::DropWelcomes => {}
            // The outbox sends only in `Joined` without a pending commit:
            // the state is the pause.
            Action::PauseOutbox => {}
            // Building, sending and merging commits, joining by Welcome or
            // by external commit, the update of the leaf, the report and
            // the gap a resync writes: commits 4 and 5 of task 10b (ADR
            // 0019, section "Task 10b"). The state is written; the action
            // is done by the pass that follows them.
            Action::Create
            | Action::DeleteGroup
            | Action::MergePendingCommit { .. }
            | Action::ResendPendingCommit
            | Action::RebuildPendingCommit
            | Action::JoinByWelcome
            | Action::ExternalCommit(_)
            | Action::WriteResyncGap
            | Action::SendReport
            | Action::UpdateDue => {
                #[cfg(test)]
                lock(&shared.performed).push(action);
            }
        }
    }
}

/// The acknowledgements, grouped: every [`ACK_WINDOW`] at most, each
/// conversation's cursor once processed (never before its transaction),
/// then the inbox's Welcomes, at the lowest priority.
async fn acknowledge<I: Instance>(shared: Arc<Shared<I>>) {
    loop {
        shared.acks.notified().await;
        tokio::time::sleep(ACK_WINDOW).await;
        if let Err(error) = acknowledge_once(&shared).await {
            tracing::warn!(%error, "cannot acknowledge");
        }
    }
}

async fn acknowledge_once<I: Instance>(shared: &Arc<Shared<I>>) -> Result<(), Failure> {
    let conversations = shared
        .store
        .transaction(|transaction| kept::conversations(transaction))
        .await?;
    for conversation in conversations {
        if conversation.cursor <= conversation.acked_seq || !shared.instance.is_connected() {
            continue;
        }
        let (id, up_to) = (conversation.id, conversation.cursor);
        let answer = shared
            .request(
                Priority::AckMessages,
                ClientPayload::AckMessages(proto::AckMessages {
                    conversation_id: id.as_bytes().to_vec(),
                    up_to_seq: up_to,
                }),
            )
            .await;
        if matches!(answer, Ok(ServerPayload::Ack(_))) {
            let now_ms = (shared.now)();
            shared
                .store
                .transaction(move |transaction| {
                    if let Some(mut current) = kept::conversation(transaction, id)?
                        && current.acked_seq < up_to
                    {
                        current.acked_seq = up_to.min(current.cursor);
                        kept::put_conversation(transaction, &current, now_ms)?;
                    }
                    Ok::<_, LocalStoreError>(())
                })
                .await?;
        }
    }
    let welcomes = shared
        .store
        .transaction(|transaction| kept::unacknowledged_welcomes(transaction))
        .await?;
    for welcome in welcomes {
        if !shared.instance.is_connected() {
            break;
        }
        let answer = shared
            .request(
                Priority::AckWelcome,
                ClientPayload::AckWelcome(proto::AckWelcome {
                    welcome_id: welcome.as_bytes().to_vec(),
                }),
            )
            .await;
        let done = matches!(answer, Ok(ServerPayload::Ack(_)))
            || matches!(
                answer,
                Err(RequestError::Refused {
                    code: proto::ErrorCode::NotFound,
                    ..
                })
            );
        if done {
            shared
                .store
                .transaction(move |transaction| kept::welcome_acknowledged(transaction, welcome))
                .await?;
        }
    }
    Ok(())
}

#[cfg(test)]
#[path = "engine_tests.rs"]
mod engine_tests;
