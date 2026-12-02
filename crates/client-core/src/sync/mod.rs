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

use std::collections::{HashMap, HashSet};
use std::future::Future;
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use tavern_crypto::identity::{ID_LEN, IdentityPublicKey};
use tavern_crypto::mls::group_id::GroupIdentity;
use tavern_crypto::mls::{ExpectedGroup, MlsError, Roster};
use tavern_protocol::gateway::v1 as proto;
use tavern_protocol::gateway::v1::client_frame::Payload as ClientPayload;
use tavern_protocol::gateway::v1::server_frame::Payload as ServerPayload;
use tavern_protocol::rest;
use tokio::sync::{mpsc, watch};
use tokio::task::JoinSet;
use uuid::Uuid;

use self::pace::{Pace, Priority};
use self::state::{Action, Context, Listed, Trigger};
use crate::error::ClientError;
use crate::gateway::{GatewayEvent, RequestError};
use crate::local::sync::{self as kept, Conversation, State};
use crate::local::{LocalStore, LocalStoreError};

/// Why a step of the engine failed. Local failures (the store) are never a
/// refusal nor a counted failure: the step is rolled back and tried again
/// (invariant 10).
#[derive(Debug, thiserror::Error)]
pub(crate) enum Failure {
    #[error(transparent)]
    Store(#[from] LocalStoreError),
    #[error("MLS: {0}")]
    Mls(#[from] MlsError),
    /// The cursor moved under this step: it is dropped, and done again.
    #[error("the conversation moved meanwhile")]
    Moved,
}

/// `FetchMessages` reads at most this many messages at a time.
const FETCH_LIMIT: u32 = 200;
/// `AckMessages` is grouped over this window (invariant 3).
const ACK_WINDOW: Duration = Duration::from_secs(1);
/// A step that failed locally is tried again after this, doubled at each
/// failure up to [`LOCAL_RETRY_MAX`] (invariant 10).
const LOCAL_RETRY: Duration = Duration::from_secs(1);
const LOCAL_RETRY_MAX: Duration = Duration::from_secs(60);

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
    /// A conversation changed: messages written, or its state.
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
    /// The barrier numbered so came back: no Welcome queued before it is
    /// still to come.
    Barrier(u64),
    /// Something that changes the state.
    Trigger(Trigger),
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
    events: mpsc::Sender<EngineEvent>,
    /// The actor of each conversation.
    actors: Mutex<HashMap<Uuid, mpsc::UnboundedSender<Input>>>,
    /// The members of each conversation, from the last list.
    members: Mutex<HashMap<Uuid, Members>>,
    /// The identity keys read so far, by user.
    keys: Mutex<Keys>,
    /// The number of the last barrier sent.
    barriers: AtomicU64,
    /// For each conversation that entered `AwaitingWelcome` while the
    /// engine runs, the number of the last barrier sent then: only a later
    /// one concludes (review of v2, e).
    awaiting: Mutex<HashMap<Uuid, u64>>,
    /// Woken when something is to acknowledge.
    acks: tokio::sync::Notify,
    stop: watch::Receiver<bool>,
    tasks: Mutex<JoinSet<()>>,
    now: fn() -> u64,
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
        let shared = Arc::new(Shared {
            store,
            instance,
            pace: Pace::default(),
            device,
            minor: AtomicU32::new(0),
            events,
            actors: Mutex::new(HashMap::new()),
            members: Mutex::new(HashMap::new()),
            keys: Mutex::new(Keys::default()),
            barriers: AtomicU64::new(0),
            awaiting: Mutex::new(HashMap::new()),
            acks: tokio::sync::Notify::new(),
            stop: stopped,
            tasks: Mutex::new(JoinSet::new()),
            now,
        });
        spawn(&shared, read_events(Arc::clone(&shared), gateway_events));
        spawn(&shared, acknowledge(Arc::clone(&shared)));
        (Self { shared, stop }, received)
    }

    /// Stops the engine and waits for every one of its tasks.
    pub(crate) async fn stop(self) {
        stop_and_wait(&self.shared, &self.stop).await;
    }
}

async fn stop_and_wait<I: Instance>(shared: &Shared<I>, stop: &watch::Sender<bool>) {
    let _ = stop.send(true);
    shared
        .actors
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .clear();
    loop {
        let mut tasks =
            std::mem::take(&mut *shared.tasks.lock().unwrap_or_else(PoisonError::into_inner));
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
    shared
        .tasks
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .spawn(async move {
            tokio::select! {
                () = task => {}
                _ = stop.wait_for(|stopped| *stopped) => {}
            }
        });
}

impl<I: Instance> Shared<I> {
    fn stopped(&self) -> bool {
        *self.stop.borrow()
    }

    async fn context(&self, conversation: Uuid) -> Result<Context, Failure> {
        let now_ms = (self.now)();
        let (day, month, welcome_waiting) = self
            .store
            .transaction(move |transaction| {
                Ok::<_, LocalStoreError>((
                    kept::resyncs_since(
                        transaction,
                        conversation,
                        now_ms.saturating_sub(state::DAY_MS),
                    )?,
                    kept::resyncs_since(
                        transaction,
                        conversation,
                        now_ms.saturating_sub(30 * state::DAY_MS),
                    )?,
                    welcome_waits(transaction, conversation)?,
                ))
            })
            .await?;
        Ok(Context {
            minor: self.minor.load(Ordering::Acquire),
            now_ms,
            resyncs_day: day,
            resyncs_month: month,
            welcome_waiting,
        })
    }

    /// Sends a barrier: a `Heartbeat`, whose answer comes after every
    /// event the instance queued before it. Returns its number once
    /// answered.
    async fn barrier(&self) -> Option<u64> {
        let number = self.barriers.fetch_add(1, Ordering::AcqRel) + 1;
        self.request(
            Priority::Read,
            ClientPayload::Heartbeat(proto::Heartbeat {}),
        )
        .await
        .ok()
        .map(|_| number)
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

    /// The actor of `conversation`, started if needed.
    fn actor(self: &Arc<Self>, conversation: Uuid) -> Option<mpsc::UnboundedSender<Input>> {
        if self.stopped() {
            return None;
        }
        let mut actors = self.actors.lock().unwrap_or_else(PoisonError::into_inner);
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
            let keys = self.keys.lock().unwrap_or_else(PoisonError::into_inner);
            members
                .0
                .iter()
                .filter(|user| !keys.0.contains_key(*user))
                .map(|user| Uuid::from_bytes(*user))
                .collect()
        };
        if !missing.is_empty() {
            match self.instance.identity_keys(missing).await {
                Ok(found) => self
                    .keys
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .0
                    .extend(found.0),
                Err(error) => {
                    tracing::warn!(%error, "cannot read the identity keys");
                    return None;
                }
            }
        }
        let keys = self.keys.lock().unwrap_or_else(PoisonError::into_inner);
        Some(Keys(
            members
                .0
                .iter()
                .filter_map(|user| keys.0.get(user).map(|key| (*user, *key)))
                .collect(),
        ))
    }

    async fn tell(&self, event: EngineEvent) {
        let _ = self.events.send(event).await;
    }
}

/// The reader of the gateway's events: never waits for the network. Each
/// batch of what is available is written in one transaction (Welcomes in
/// the inbox), then handed to the actors; the inbox is acknowledged by the
/// task of acknowledgements, at the lowest priority (section "Progress").
async fn read_events<I: Instance>(
    shared: Arc<Shared<I>>,
    mut gateway_events: mpsc::Receiver<GatewayEvent>,
) {
    let mut batch = Vec::new();
    while gateway_events.recv_many(&mut batch, 512).await > 0 {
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
                    for welcome in &welcomes {
                        let (Ok(id), Ok(conversation)) = (
                            Uuid::from_slice(&welcome.welcome_id),
                            Uuid::from_slice(&welcome.conversation_id),
                        ) else {
                            continue;
                        };
                        kept::receive_welcome(
                            transaction,
                            id,
                            conversation,
                            welcome.joined_seq,
                            &welcome.mls_welcome,
                            now_ms,
                        )?;
                        conversations.insert(conversation);
                    }
                    Ok::<_, LocalStoreError>(conversations)
                })
                .await;
            match written {
                Ok(conversations) => {
                    shared.acks.notify_one();
                    for conversation in conversations {
                        shared.send(conversation, Input::Trigger(Trigger::Welcome));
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
                    let pass = Arc::clone(&shared);
                    spawn(&shared, async move { full_pass(pass).await });
                    shared.tell(EngineEvent::Gateway(event)).await;
                }
                GatewayEvent::EventsMissed => {
                    let actors: Vec<_> = shared
                        .actors
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner)
                        .keys()
                        .copied()
                        .collect();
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
                    let pass = Arc::clone(&shared);
                    spawn(&shared, async move {
                        list(&pass).await;
                    });
                    shared.tell(EngineEvent::Gateway(event)).await;
                }
                GatewayEvent::SessionEnded(_) => {
                    shared.tell(EngineEvent::Gateway(event)).await;
                    // The engine ends with the session; its owner stops it
                    // and waits for it before closing the store.
                    return;
                }
                other => shared.tell(EngineEvent::Gateway(other)).await,
            }
        }
    }
}

/// The pass of a connection: the list, then the barrier, then each
/// conversation reads (invariant 5). Done at each `Connected`, even without
/// a `Disconnected` before it.
async fn full_pass<I: Instance>(shared: Arc<Shared<I>>) {
    if !list(&shared).await {
        return;
    }
    // The barrier: its answer comes after every event the instance queued
    // before it, the Welcomes it replays included.
    let Some(barrier) = shared.barrier().await else {
        // Not connected any more: the next `Connected` does it again.
        return;
    };
    let conversations: Vec<Uuid> = shared
        .members
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .keys()
        .copied()
        .collect();
    for conversation in conversations {
        shared.send(conversation, Input::Barrier(barrier));
        shared.send(conversation, Input::Read);
    }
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
        shared
            .members
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(listed.conversation_id, members.clone());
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
/// one transaction (the guard of invariant 1).
async fn run_actor<I: Instance>(
    shared: Arc<Shared<I>>,
    id: Uuid,
    mut inputs: mpsc::UnboundedReceiver<Input>,
) {
    while let Some(input) = inputs.recv().await {
        let mut retry = LOCAL_RETRY;
        loop {
            match handle(&shared, id, &input).await {
                Ok(()) => break,
                Err(Failure::Moved) => {}
                Err(error) => {
                    // A local failure: rolled back, tried again later and
                    // later; never a refusal, never a resync or a broken
                    // conversation (invariant 10).
                    tracing::warn!(%error, "a step of the sync engine failed");
                    if shared.stopped() {
                        return;
                    }
                    tokio::time::sleep(retry).await;
                    retry = (retry * 2).min(LOCAL_RETRY_MAX);
                }
            }
            if shared.stopped() {
                return;
            }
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
            shared
                .members
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .insert(id, members.clone());
            conversation(shared, id, (shared.now)()).await?;
            apply(shared, id, Trigger::Listed(*listed)).await
        }
        Input::Trigger(trigger) => {
            conversation(shared, id, (shared.now)()).await?;
            apply(shared, id, *trigger).await
        }
        Input::Barrier(number) => {
            let current = conversation(shared, id, (shared.now)()).await?;
            let entered = shared
                .awaiting
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .get(&id)
                .copied()
                .unwrap_or(0);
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
                if let Some(next) =
                    read_messages(shared, &current, std::slice::from_ref(message)).await?
                {
                    apply(shared, id, next).await?;
                }
                return Ok(());
            }
            // Ahead of the cursor: the numbers between are fetched first.
            catch_up(shared, id).await
        }
        Input::Read => catch_up(shared, id).await,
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

/// Reads the sequence from the cursor, batch after batch, until the
/// instance has no more or reading stops.
async fn catch_up<I: Instance>(shared: &Arc<Shared<I>>, id: Uuid) -> Result<(), Failure> {
    loop {
        let current = conversation(shared, id, (shared.now)()).await?;
        if !reads(current.state) {
            return Ok(());
        }
        let request = ClientPayload::FetchMessages(proto::FetchMessages {
            conversation_id: id.as_bytes().to_vec(),
            after_seq: current.cursor,
            limit: FETCH_LIMIT,
        });
        let batch = match shared.request(Priority::Read, request).await {
            Ok(ServerPayload::MessageBatch(batch)) => batch,
            Err(RequestError::Refused {
                code: proto::ErrorCode::NotAMember,
                ..
            }) => return apply(shared, id, Trigger::NotAMember).await,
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
        if let Some(stop) = read_messages(shared, &current, &batch.messages).await? {
            return apply(shared, id, stop).await;
        }
        if !batch.more {
            return Ok(());
        }
    }
}

/// One batch, in one transaction; the acknowledgement is grouped.
async fn read_messages<I: Instance>(
    shared: &Arc<Shared<I>>,
    current: &Conversation,
    messages: &[proto::StoredMessage],
) -> Result<Option<Trigger>, Failure> {
    let id = current.id;
    let members = shared
        .members
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .get(&id)
        .cloned()
        .unwrap_or_default();
    let Some(roster) = shared.roster(&members).await else {
        // The keys could not be read (offline): the next pass reads again.
        return Ok(None);
    };
    let before = current.cursor;
    let (current, messages) = (current.clone(), messages.to_vec());
    let (device, now_ms) = (shared.device, (shared.now)());
    let read = shared
        .store
        .transaction(move |transaction| {
            let pending = kept::pending_commit(transaction, id)?;
            let reader = read::Reader {
                device,
                expected: ExpectedGroup {
                    identity: GroupIdentity {
                        conversation_id: *id.as_bytes(),
                        generation: u32::try_from(current.generation).unwrap_or(u32::MAX),
                    },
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
            Ok::<_, Failure>(read)
        })
        .await?;
    if read.written > 0 || read.cursor > before {
        shared.tell(EngineEvent::Conversation(id)).await;
        shared.acks.notify_one();
    }
    Ok(read.stop)
}

/// One transition: the new state written, then its actions.
async fn apply<I: Instance>(
    shared: &Arc<Shared<I>>,
    id: Uuid,
    trigger: Trigger,
) -> Result<(), Failure> {
    let context = shared.context(id).await?;
    let now_ms = context.now_ms;
    let (before, step) = shared
        .store
        .transaction(move |transaction| {
            let current = kept::conversation(transaction, id)?
                .unwrap_or_else(|| Conversation::new(id, State::NoGroup, now_ms));
            let pending = kept::pending_commit(transaction, id)?.map(|pending| pending.kind);
            let step = state::step(&current, pending, context, trigger);
            kept::put_conversation(transaction, &step.conversation, now_ms)?;
            for action in &step.actions {
                match action {
                    Action::DropPendingCommit => kept::drop_pending_commit(transaction, id)?,
                    Action::RecordResync => kept::record_resync(transaction, id, now_ms)?,
                    _ => {}
                }
            }
            Ok::<_, LocalStoreError>((current, step))
        })
        .await?;
    if before != step.conversation {
        shared.tell(EngineEvent::Conversation(id)).await;
    }
    if before.state != State::AwaitingWelcome && step.conversation.state == State::AwaitingWelcome {
        let last = shared.barriers.load(Ordering::Acquire);
        shared
            .awaiting
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(id, last);
    }
    for action in step.actions {
        match action {
            Action::Read => shared.send(id, Input::Read),
            Action::ReadList => {
                let again = Arc::clone(shared);
                spawn(shared, async move {
                    list(&again).await;
                });
            }
            Action::Barrier => {
                let again = Arc::clone(shared);
                spawn(shared, async move {
                    // Not connected: the next pass sends its own.
                    if let Some(number) = again.barrier().await {
                        again.send(id, Input::Barrier(number));
                    }
                });
            }
            // Written in the transaction above.
            Action::DropPendingCommit | Action::RecordResync => {}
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
            | Action::UpdateDue => {}
        }
    }
    Ok(())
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
