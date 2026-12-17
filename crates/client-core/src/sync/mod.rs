// SPDX-License-Identifier: AGPL-3.0-or-later

//! The sync engine (ADR 0019, task 10b): makes each conversation live on
//! this device. Ordered reading of each conversation's sequence, the inbox
//! of Welcomes and its barrier, the pace of requests, grouped
//! acknowledgements, the passes of each connection, the group's creation,
//! the one pending commit of each conversation, the outbox, joins by
//! Welcome and by external commit, resyncs and reports, and the engine's
//! lifecycle.

mod live;
pub(crate) mod pace;
pub(crate) mod state;

pub(crate) mod read;
pub(crate) mod screens;

pub use self::live::{
    AlarmKind, AlarmView, ConversationState, ConversationSummary, ConversationView,
    GenerationCause, MessageContent, MessageView, OutgoingFailure, OutgoingStatus, OutgoingView,
    PinnedDeviceView, ResyncRetryView, SyncEngine, TrustEventView, TrustLevel, UserNameView,
    UserTrustView,
};
pub(crate) use self::live::{Checked, Live, trusted_identity_keys};
#[cfg(test)]
pub(crate) mod testing;

use std::collections::{HashMap, HashSet, VecDeque};
use std::future::Future;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use tavern_crypto::identity::{DeviceKey, ID_LEN, IdentityPublicKey, PUBLIC_KEY_LEN};
use tavern_crypto::mls::credential::for_device;
use tavern_crypto::mls::credential::{LeafError, VerifiedLeaf};
use tavern_crypto::mls::group_id::GroupIdentity;
use tavern_crypto::mls::{
    Alarm, ClaimedKeyPackage, Commit, DeviceSigner, ExpectedGroup, Group, MlsError, Provider,
    Roster,
};
use tavern_protocol::gateway::v1 as proto;
use tavern_protocol::gateway::v1::client_frame::Payload as ClientPayload;
use tavern_protocol::gateway::v1::server_frame::Payload as ServerPayload;
use tavern_protocol::rest;
use tokio::sync::{mpsc, watch};
use tokio::task::JoinSet;
use uuid::Uuid;

use self::pace::{Pace, Priority};
use self::state::{Action, AfterOldRead, Context, Listed, Step, Trigger};
use crate::error::ClientError;
use crate::gateway::{GatewayEvent, Relation, RequestError};
use crate::local::mls::SqlStorage;
use crate::local::sync::{
    self as kept, AlarmCause, AlarmRecord, CommitKind, Conversation, MessageRow, OutboxEntry,
    OutboxStatus, PendingCommit, State,
};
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

impl From<Failure> for ClientError {
    fn from(failure: Failure) -> Self {
        match failure {
            Failure::Store(error) => Self::LocalStore(error),
            Failure::Mls(error) => Self::Mls(error),
            Failure::Moved => Self::Interrupted,
        }
    }
}

/// What an MLS error means to the engine (review of a19dd6d..a8b802d, 4).
#[derive(Debug)]
pub(crate) enum MlsOutcome {
    /// This device's own trouble (OpenMLS's storage, a bug): tried again.
    Local(Failure),
    /// The alarm of section 11: its cause, who it is about.
    Alarm(Found),
    /// A certificate of a later version than this client reads (issue
    /// #13): never an alarm, the conversation waits for an update.
    ClientOutdated,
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
        MlsError::Alarm(Alarm::Leaf(LeafError::NewerVersion(_))) => MlsOutcome::ClientOutdated,
        MlsError::Alarm(alarm) => MlsOutcome::Alarm(Found::of(&alarm)),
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
        | MlsError::UnexpectedGroup
        | MlsError::ProposalsPending => MlsOutcome::Refused,
    }
}

/// An alarm found by an MLS operation: its cause, the user it is about
/// when known, and the device whose pinned key changed with the key it
/// shows up with (task 11).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Found {
    pub(crate) cause: AlarmCause,
    pub(crate) user: Option<Uuid>,
    pub(crate) changed: Option<(Uuid, [u8; 32])>,
}

impl Found {
    /// Classifies an alarm (task 11; review of plan v2, Im1 and Cr1): a
    /// leaf certified under a key recorded for its user is
    /// `IdentityChanged` (the client's roster never offers its own user's
    /// recorded keys, so that a leaf of its own is `Leaf`); a device with
    /// another key than the pinned one, `DeviceChanged`; any other leaf,
    /// `Leaf`.
    pub(crate) fn of(alarm: &Alarm) -> Self {
        let (cause, user, changed) = match alarm {
            Alarm::Leaf(leaf) => {
                let user = leaf.user().map(Uuid::from_bytes);
                match *leaf {
                    LeafError::ChangedIdentity(_) => (AlarmCause::IdentityChanged, user, None),
                    LeafError::PinnedKeyChanged { device, key, .. } => (
                        AlarmCause::DeviceChanged,
                        user,
                        Some((Uuid::from_bytes(device), key)),
                    ),
                    _ => (AlarmCause::Leaf, user, None),
                }
            }
            Alarm::Policy(_) => (AlarmCause::Policy, None, None),
            Alarm::UnknownProposal => (AlarmCause::UnknownProposal, None, None),
            Alarm::InvalidCommit(_) => (AlarmCause::InvalidCommit, None, None),
        };
        Self {
            cause,
            user,
            changed,
        }
    }

    /// Its trigger, in the transaction of the transition: another key of a
    /// device is recorded (once), and the alarm raised every time (review
    /// of plan v2, Im2). `sender`: the sender of the message that raised
    /// it, when known.
    pub(crate) fn trigger(
        self,
        connection: &rusqlite::Connection,
        now_ms: u64,
        sender: Option<Uuid>,
    ) -> Result<Trigger, LocalStoreError> {
        let device = match self.changed {
            Some((device, key)) => {
                if let Some(user) = self.user {
                    kept::record_device_change(connection, user, device, &key, now_ms)?;
                }
                Some(device)
            }
            None => sender,
        };
        Ok(Trigger::Alarm {
            cause: self.cause,
            device,
            user: self.user,
        })
    }
}

/// From when the messages a conversation waiting for an update cannot read
/// yet are lost (issue #13, m4): the first one's time, plus the retention
/// the instance announced.
pub(crate) fn messages_lost_from(
    outdated: Option<kept::Outdated>,
    retention_ms: Option<u64>,
) -> Option<u64> {
    Some(outdated?.from_ms?.saturating_add(retention_ms?))
}

/// This build's version, as a number (major, minor and patch of the
/// crate's version): what a conversation waiting for an update compares.
pub(crate) fn client_version() -> u64 {
    let mut parts = env!("CARGO_PKG_VERSION")
        .split(['.', '-', '+'])
        .map(|part| part.parse::<u64>().unwrap_or(0));
    let mut part = || parts.next().unwrap_or(0) & 0xf_ffff;
    (part() << 40) | (part() << 20) | part()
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
/// A refused send or commit is tried again after this, doubled at each
/// transient refusal up to [`RETRY_MAX`] (decision 3).
const RETRY: Duration = Duration::from_secs(1);
const RETRY_MAX: Duration = Duration::from_secs(60);
/// A message refused this many times for a transient reason fails.
const SEND_FAILURES: u32 = 3;
/// The server's removals read live are committed after a random delay of 1
/// to this many milliseconds, so that the members do not all commit them
/// at once (I10).
const REMOVAL_DELAY_MS: u128 = 2_000;
/// Events of the gateway waiting for the application at most: beyond, they
/// are dropped for one [`SyncEvent::Reload`], and the connection is
/// replayed once (the rule of task 10a: the reader of events never waits
/// for the application; review of a8b802d..da59e63, 1).
const RELAY_LIMIT: usize = 1024;
/// A rank's wait before a recreation's claim (task 10c, rule D): 20 to 30
/// seconds a rank.
const RECREATION_RANK_MS: u64 = 20_000;
const RECREATION_JITTER_MS: u64 = 10_000;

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
    /// The DM with `user`, created or as it is (`POST /v1/conversations`,
    /// one per pair).
    fn create_dm(
        &self,
        user: Uuid,
    ) -> impl Future<Output = Result<rest::Conversation, ClientError>> + Send;
    /// The identity keys of `users`, as this device trusts them, and those
    /// of them whose key the instance now serves differently from the one
    /// pinned (ADR 0019, section 10).
    fn identity_keys(
        &self,
        users: Vec<Uuid>,
    ) -> impl Future<Output = Result<TrustedKeys, ClientError>> + Send;
    /// Closes the connection, so that the next `Ready` gives again what the
    /// application could not take in time. Returns whether the request was
    /// taken (the gateway's queue of commands may be full).
    fn replay(&self) -> bool;
    /// Whether a Welcome was dropped since the connection began (the
    /// gateway's or the engine's queue full): known at once, before the
    /// signal [`GatewayEvent::WelcomesMissed`] that may wait for room.
    fn welcomes_dropped(&self) -> bool;
    /// Claims a KeyPackage of each active device of `user` (this device
    /// excepted), each checked against the keys and pins of `roster`.
    fn claim_key_packages(
        &self,
        user: Uuid,
        roster: Trust,
    ) -> impl Future<Output = Result<Vec<ClaimedKeyPackage>, ClientError>> + Send;
    /// A Welcome used this device's last-resort KeyPackage, now deleted: the
    /// upkeep of KeyPackages uploads a new one (ADR 0019, section 3).
    fn upkeep_key_packages(&self);
    /// The instance's external sender key, declared in every group
    /// (`GET /version`).
    fn external_sender(
        &self,
    ) -> impl Future<Output = Result<[u8; PUBLIC_KEY_LEN], ClientError>> + Send;
    /// This device's user.
    fn user(&self) -> Uuid;
    /// The devices of this device's account (`GET /v1/devices`).
    fn own_devices(
        &self,
    ) -> impl Future<Output = Result<Vec<rest::DeviceInfo>, ClientError>> + Send;
}

/// What this device signs with.
pub(crate) struct Signing {
    pub(crate) key: DeviceKey,
    /// The device's certificate, under its account's identity key.
    pub(crate) certificate: Vec<u8>,
}

/// What [`Instance::identity_keys`] gives.
#[derive(Debug, Clone, Default)]
pub(crate) struct TrustedKeys {
    /// The keys this device trusts, of the users it has one for.
    pub(crate) keys: Keys,
    /// The users whose key the instance serves differently from the one
    /// pinned, recorded as a change just now: never replaced, an alarm in
    /// each of their conversations (task 11, Im2).
    pub(crate) changed: Vec<Uuid>,
    /// The users waiting on a change of key (review of plan v2, Cr1): an
    /// alarm in each conversation whose keys are read (m6).
    pub(crate) pending: Vec<Uuid>,
    /// The users whose served key is the pinned one again: a change of
    /// circumstances (Im6).
    pub(crate) restored: Vec<Uuid>,
    /// The alarm of the account was raised, or is still open (task 12, I2):
    /// the application is told.
    pub(crate) account_alarm: bool,
}

/// The identity keys a conversation's devices are checked against.
#[derive(Debug, Clone, Default)]
pub(crate) struct Keys(pub(crate) HashMap<[u8; ID_LEN], IdentityPublicKey>);

impl Roster for Keys {
    fn identity_key(&self, user_id: &[u8; ID_LEN]) -> Option<IdentityPublicKey> {
        self.0.get(user_id).copied()
    }
}

/// What a conversation's devices are checked against (ADR 0019, task 11):
/// the pinned identity keys, the other identity keys recorded for each
/// user (a leaf under one is `IdentityChanged`), and the key pinned for
/// each device seen with the other keys seen for it. Read in the
/// transaction of the MLS operation it checks.
#[derive(Debug, Clone, Default)]
pub(crate) struct Trust {
    keys: Keys,
    recorded: HashMap<[u8; ID_LEN], Vec<IdentityPublicKey>>,
    devices: HashMap<([u8; ID_LEN], [u8; ID_LEN]), Vec<u8>>,
    device_changes: HashSet<([u8; ID_LEN], [u8; ID_LEN], Vec<u8>)>,
}

impl Trust {
    /// The trust of the users of `keys`; `me`, this device's user, without
    /// recorded identity keys (review of plan v2, Cr1).
    pub(crate) fn read(
        connection: &rusqlite::Connection,
        keys: &Keys,
        me: Uuid,
    ) -> Result<Self, LocalStoreError> {
        let users: Vec<Uuid> = keys.0.keys().map(|user| Uuid::from_bytes(*user)).collect();
        let pins = kept::pins(connection, &users, me)?;
        let mut trust = Self {
            keys: keys.clone(),
            ..Self::default()
        };
        for (user, key) in pins.recorded {
            if let Ok(key) = IdentityPublicKey::from_bytes(&key) {
                trust
                    .recorded
                    .entry(*user.as_bytes())
                    .or_default()
                    .push(key);
            }
        }
        for (user, device, key) in pins.devices {
            trust
                .devices
                .insert((*user.as_bytes(), *device.as_bytes()), key);
        }
        for (user, device, key) in pins.device_changes {
            trust
                .device_changes
                .insert((*user.as_bytes(), *device.as_bytes(), key));
        }
        Ok(trust)
    }
}

impl Roster for Trust {
    fn identity_key(&self, user_id: &[u8; ID_LEN]) -> Option<IdentityPublicKey> {
        self.keys.identity_key(user_id)
    }

    fn recorded_identity_keys(&self, user_id: &[u8; ID_LEN]) -> Vec<IdentityPublicKey> {
        self.recorded.get(user_id).cloned().unwrap_or_default()
    }

    fn device_change_recorded(&self, device: &VerifiedLeaf, signature_key: &[u8]) -> bool {
        self.device_changes
            .contains(&(device.user_id, device.device_id, signature_key.to_vec()))
    }

    /// A device seen before keeps its key, in every group (ADR 0019,
    /// section 2; task 11, P).
    fn check_device(
        &self,
        device: &VerifiedLeaf,
        signature_key: &[u8],
        _certificate: &[u8],
    ) -> Result<(), LeafError> {
        match self.devices.get(&(device.user_id, device.device_id)) {
            Some(pinned) if pinned != signature_key => Err(LeafError::PinnedKeyChanged {
                user: device.user_id,
                device: device.device_id,
                key: signature_key.try_into().map_err(|_| LeafError::Malformed)?,
            }),
            _ => Ok(()),
        }
    }
}

/// The alarm about `user`'s identity key served differently (task 11, I).
fn identity_changed(user: Uuid) -> Trigger {
    Trigger::Alarm {
        cause: AlarmCause::IdentityChanged,
        device: None,
        user: Some(user),
    }
}

/// Pins the key of each device a claim served (task 11, D4).
fn pin_claimed(
    connection: &rusqlite::Connection,
    claimed: &[ClaimedKeyPackage],
    now_ms: u64,
) -> Result<(), LocalStoreError> {
    let seen: Vec<(Uuid, Uuid, Vec<u8>)> = claimed
        .iter()
        .filter_map(|package| {
            let leaf = package.device()?;
            Some((
                Uuid::from_bytes(leaf.user_id),
                Uuid::from_bytes(leaf.device_id),
                package.signature_key(),
            ))
        })
        .collect();
    kept::pin_devices(connection, &seen, now_ms)
}

/// Pins the key of every device of `group` on first sight, in the
/// transaction of the operation that shows it (task 11, invariant 10).
fn pin_group_devices(
    connection: &rusqlite::Connection,
    group: &Group,
    now_ms: u64,
) -> Result<(), LocalStoreError> {
    let seen: Vec<(Uuid, Uuid, Vec<u8>)> = group
        .device_keys()
        .into_iter()
        .map(|(leaf, key)| {
            (
                Uuid::from_bytes(leaf.user_id),
                Uuid::from_bytes(leaf.device_id),
                key,
            )
        })
        .collect();
    kept::pin_devices(connection, &seen, now_ms)
}

/// Where the engine stops in tests (`test-faults`): just after a durable
/// write, before its effect (ADR 0019, task 10b, the crash points). The
/// engine then does nothing more, as after a crash; the test stops it and
/// starts another on the same store.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CrashPoint {
    /// A batch read and its cursor written, before `AckMessages`.
    BatchRead,
    /// Welcomes written in the inbox, before `AckWelcome`.
    WelcomeKept,
    /// Joined by a Welcome, before the leaf's update.
    WelcomeJoined,
    /// A message encrypted and kept, before `SendMessage`.
    MessageKept,
    /// A message accepted, before its acknowledgement is written.
    MessageAccepted,
    /// A commit of this kind kept, before `SubmitCommit`.
    CommitKept(FaultCommit),
    /// A commit of this kind accepted, before its acknowledgement is written.
    CommitAccepted(FaultCommit),
    /// A report marked sent, before `ReportUnjoinable`.
    ReportMarked,
    /// A claim's device with another key: the change noted and its alarm
    /// recorded, in one transaction, before what the transition does next.
    DeviceChangeRaised,
    /// A decision of the user (a lifting, the pinned key kept) written,
    /// before what it does next (reading the list).
    Decided,
}

/// The kinds of commits of [`CrashPoint`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FaultCommit {
    Creation,
    Member,
    Join,
    Resync,
}

impl From<CommitKind> for FaultCommit {
    fn from(kind: CommitKind) -> Self {
        match kind {
            CommitKind::Creation => Self::Creation,
            CommitKind::Member => Self::Member,
            CommitKind::Join => Self::Join,
            CommitKind::Resync => Self::Resync,
        }
    }
}

/// The faults a test sets (`test-faults`).
#[cfg(feature = "test-faults")]
struct Faults {
    /// Where the engine stops next, and whether it only pauses there.
    armed: Mutex<Option<(CrashPoint, bool)>>,
    /// Where it stopped, or paused.
    crashed: watch::Sender<Option<CrashPoint>>,
    /// Ends a pause.
    resume: tokio::sync::Notify,
    /// The engine's stop, given at the crash.
    stop: Arc<watch::Sender<bool>>,
    /// The next external commit is kept with a byte changed: the instance
    /// refuses it (`INVALID_COMMIT`).
    corrupt_external: std::sync::atomic::AtomicBool,
    /// Each send of a pending commit: its kind, the SHA-256 of its bytes,
    /// and its outcome.
    commits: Mutex<Vec<CommitSent>>,
    /// Each send of a message of the outbox.
    messages: Mutex<Vec<MessageSent>>,
}

/// A send of a message of the outbox, as a test sees it (`test-faults`).
#[cfg(feature = "test-faults")]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MessageSent {
    pub client_message_id: Uuid,
    /// SHA-256 of the ciphertext sent.
    pub ciphertext_hash: [u8; 32],
    /// `accepted <seq>`, `not_sent`, `unknown`, or the refusal's code.
    pub outcome: String,
}

/// A send of a pending commit, as a test sees it (`test-faults`).
#[cfg(feature = "test-faults")]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommitSent {
    pub kind: FaultCommit,
    pub hash: [u8; 32],
    /// `accepted`, `not_sent`, `unknown`, or the refusal's code.
    pub outcome: String,
}

/// What the sync engine tells the application.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SyncEvent {
    /// An event of the gateway the engine does not handle by itself,
    /// passed on as it came (the notices, devices, friends...).
    Gateway(GatewayEvent),
    /// A conversation changed: messages written, its state, or whether it
    /// is stalled ([`Engine::stalled`]).
    Conversation(Uuid),
    /// The application fell behind: events of the gateway were dropped
    /// for this one. It reads everything again, as at a `Connected`.
    Reload,
    /// The alarm of the account was raised, raised again or lifted (task
    /// 12, I2): the application reads it again.
    Account,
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
    /// Read the sequence to its end, then the trigger (never if the reading
    /// stopped short).
    ReadThen(Trigger),
    /// The barrier numbered so came back, and the reader of events wrote
    /// every Welcome queued before it: none is still to come.
    Barrier(u64),
    /// Something that changes the state.
    Trigger(Trigger),
    /// Whether this device's state of the group holds its own removal.
    CheckRemoval,
    /// Claims KeyPackages and builds the group's first commit.
    Create,
    /// Builds a member's commit if one is needed (the server's removals,
    /// the leaf's update), then sends.
    Build,
    /// Sends what waits: the pending commit, else the outbox.
    Flush,
    /// The member's pending commit past the retention, once the sequence
    /// was read: abandoned if still there.
    ExpirePending,
    /// Processes the Welcomes of the conversation waiting in the inbox.
    JoinByWelcome,
    /// Builds an external commit of this kind and sends it.
    External(CommitKind),
    /// Sends `ReportUnjoinable`.
    Report,
    /// Reads the old group's sequence to its end, then what follows.
    ReadOld(AfterOldRead),
    /// Claims, builds and keeps this device's recreation of the group.
    Recreate,
    /// The user's action on a message of the outbox (task 12).
    Outbox(Arc<screens::OutboxAsk>),
}

impl Input {
    /// Its name, for the logs (never its content).
    fn name(&self) -> &'static str {
        match self {
            Self::Listed(..) => "listed",
            Self::Live(_) => "live",
            Self::Read => "read",
            Self::ReadThen(_) => "read-then",
            Self::Barrier(_) => "barrier",
            Self::Trigger(_) => "trigger",
            Self::CheckRemoval => "check-removal",
            Self::Create => "create",
            Self::Build => "build",
            Self::Flush => "flush",
            Self::ExpirePending => "expire-pending",
            Self::JoinByWelcome => "join-by-welcome",
            Self::External(_) => "external",
            Self::Report => "report",
            Self::ReadOld(_) => "read-old",
            Self::Recreate => "recreate",
            Self::Outbox(_) => "outbox",
        }
    }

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

/// What waits for the application: the events of the gateway in order (or
/// the reload that replaced them), and the conversations that changed, each
/// once.
#[derive(Debug, Default)]
struct Outgoing {
    gateway: VecDeque<SyncEvent>,
    conversations: Vec<Uuid>,
    /// A replay was asked since the application last emptied the queue: no
    /// other until it does.
    replay_asked: bool,
}

/// The identity keys of a conversation's members.
enum Keyring {
    Keys(Keys),
    /// A participant without a key this device trusts: the conversation
    /// waits, never an alarm (review of 10b, minor 3).
    Unavailable,
    /// They could not be read now (the instance or the store failed): to
    /// try again.
    Unreadable,
    /// The conversation's members are not known yet (no list read since
    /// the engine started): it waits for the pass, which reads the list
    /// then hands the conversation its readings and what waits (the CI
    /// failure of `row_2_a_welcome_kept_and_not_acknowledged`). Never an
    /// empty roster, against which every leaf would be foreign: an alarm.
    MembersUnknown,
    /// A member waits on a change of identity key (task 11): its alarm is
    /// raised, and nothing goes on with these keys (no claim, no reading,
    /// no join), whatever comes before the alarm.
    Alarmed,
}

/// What is tried again later and later while the gateway stays connected,
/// one count per conversation and kind (review of a8b802d..da59e63, 2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum Retry {
    /// The pending commit, or the GroupInfo of an external commit.
    Commit,
    /// The outbox.
    Send,
    /// A reading of the sequence.
    Read,
    /// A reading of the sequence with a trigger at its end: its own wait,
    /// never lost behind a plain reading's (final review of 10b, minor 1).
    ReadThen,
    /// `ReportUnjoinable`.
    Report,
    /// The reading of an old group's sequence to its end (task 10c).
    ReadOld,
}

/// The KeyPackages claimed for a conversation, by user.
type ClaimedByUser = HashMap<[u8; ID_LEN], Vec<ClaimedKeyPackage>>;

/// What every task of the engine shares.
struct Shared<I: Instance> {
    store: LocalStore,
    instance: Arc<I>,
    pace: Pace,
    /// This device.
    device: Uuid,
    signing: Signing,
    /// The gateway minor version of the instance, from the last `Connected`.
    minor: AtomicU32,
    /// The instance generation of the last `Connected`.
    instance_generation: AtomicU64,
    /// This account's devices, read once a connection (rule D).
    own_devices: Mutex<Option<Vec<rest::DeviceInfo>>>,
    /// The message retention the instance announced at the last
    /// `Connected`, in days; 0 before.
    retention: AtomicU32,
    /// Tries in a row without an answer, or with a transient refusal, by
    /// conversation and kind (the next waits longer, 1 to 60 s).
    retries: Mutex<HashMap<(Uuid, Retry), u32>>,
    /// The input each wait hands over when it ends, by conversation and
    /// kind: one wait at a time.
    waits: Mutex<HashMap<(Uuid, Retry), Input>>,
    /// The actor of each conversation.
    actors: Mutex<HashMap<Uuid, mpsc::UnboundedSender<Input>>>,
    /// The members of each conversation, from the last list.
    members: Mutex<HashMap<Uuid, Members>>,
    /// Each conversation as the last list showed it.
    listed: Mutex<HashMap<Uuid, Listed>>,
    /// Conversations reserved before the first connection: their creation
    /// starts once the instance's minor is known.
    reserved_early: Mutex<HashSet<Uuid>>,
    /// For a conversation whose claim of KeyPackages the limits per pair
    /// refused: no claim before this time (ms), whatever asks for one.
    claims_after: Mutex<HashMap<Uuid, u64>>,
    /// The KeyPackages a claim got before another user's failed, by
    /// conversation and user: a user served is never claimed again at the
    /// next try (review of 361a116..463d1e0, minor 3).
    claimed: Mutex<HashMap<Uuid, ClaimedByUser>>,
    /// Missing DMs to create again after a restore (L), by the DM missing:
    /// not before this time (ms), this device's rank.
    missing_dms_after: Mutex<HashMap<Uuid, u64>>,
    /// The users whose DM the instance refused to create again
    /// (`NOT_FRIENDS`): not before their friendship changes (minor 4).
    missing_dms_refused: Mutex<HashSet<Uuid>>,
    /// The identity keys read so far, by user.
    keys: Mutex<Keys>,
    /// The users read so far waiting on a change of key (task 11, Cr1).
    pending: Mutex<HashSet<Uuid>>,
    /// Counts what made [`Shared::keys`] and [`Shared::pending`] stale (a
    /// connection, a friendship, a decision of trust), changed under the
    /// lock of `keys`: a reading begun before is not kept (mid-way review
    /// of task 11, point 3).
    trust_epoch: AtomicU64,
    /// The number of the last barrier sent.
    barriers: AtomicU64,
    /// Barriers answered, to the reader of events.
    tokens: mpsc::UnboundedSender<Token>,
    /// The replay was asked for during this connection: at most once.
    welcomes_replay_asked: std::sync::atomic::AtomicBool,
    /// For each conversation that entered `AwaitingWelcome` while the
    /// engine runs, the number of the last barrier sent then: only a later
    /// one concludes (review of v2, e).
    awaiting: Mutex<HashMap<Uuid, u64>>,
    /// The conversations whose step fails locally, again and again.
    stalled: Mutex<HashSet<Uuid>>,
    /// The instance went back to an earlier generation (task 10c, M2):
    /// nothing more is done, no step, no request, until the engine stops.
    went_back: AtomicBool,
    /// The conversations with a participant whose identity key this device
    /// has no trust for: they wait.
    keys_unavailable: Mutex<HashSet<Uuid>>,
    /// What waits for the application, and its relay's wake-up.
    outgoing: Mutex<Outgoing>,
    outgoing_ready: tokio::sync::Notify,
    /// Woken when something is to acknowledge.
    acks: tokio::sync::Notify,
    stop: watch::Receiver<bool>,
    tasks: Mutex<JoinSet<()>>,
    now: fn() -> u64,
    /// This client's version ([`client_version`]): another one than the one
    /// that found a certificate it could not read takes it up again (D6).
    client_version: u64,
    /// Tests: the reader of events takes this long before writing a batch.
    #[cfg(test)]
    reader_delay: Mutex<Duration>,
    #[cfg(feature = "test-faults")]
    faults: Faults,
}

/// The running engine. [`Engine::stop`] ends it, and waits for its tasks:
/// before the store closes, before "sign out and erase this device", and
/// on `SessionEnded` (invariant 11).
pub(crate) struct Engine<I: Instance> {
    shared: Arc<Shared<I>>,
    stop: Arc<watch::Sender<bool>>,
}

impl<I: Instance> Clone for Engine<I> {
    fn clone(&self) -> Self {
        Self {
            shared: Arc::clone(&self.shared),
            stop: Arc::clone(&self.stop),
        }
    }
}

impl<I: Instance> Engine<I> {
    /// Starts the engine on the events of a gateway. Its events come out of
    /// the returned receiver.
    pub(crate) fn start(
        store: LocalStore,
        instance: Arc<I>,
        device: Uuid,
        signing: Signing,
        gateway_events: mpsc::Receiver<GatewayEvent>,
        now: fn() -> u64,
        client_version: u64,
    ) -> (Self, mpsc::Receiver<SyncEvent>) {
        let (events, received) = mpsc::channel(256);
        let (stop, stopped) = watch::channel(false);
        let stop = Arc::new(stop);
        let (tokens, answered) = mpsc::unbounded_channel();
        let shared = Arc::new(Shared {
            store,
            instance,
            pace: Pace::default(),
            device,
            signing,
            minor: AtomicU32::new(0),
            instance_generation: AtomicU64::new(0),
            own_devices: Mutex::new(None),
            retention: AtomicU32::new(0),
            retries: Mutex::new(HashMap::new()),
            waits: Mutex::new(HashMap::new()),
            actors: Mutex::new(HashMap::new()),
            members: Mutex::new(HashMap::new()),
            listed: Mutex::new(HashMap::new()),
            claims_after: Mutex::new(HashMap::new()),
            claimed: Mutex::new(HashMap::new()),
            missing_dms_after: Mutex::new(HashMap::new()),
            missing_dms_refused: Mutex::new(HashSet::new()),
            reserved_early: Mutex::new(HashSet::new()),
            keys: Mutex::new(Keys::default()),
            pending: Mutex::new(HashSet::new()),
            trust_epoch: AtomicU64::new(0),
            barriers: AtomicU64::new(0),
            tokens,
            welcomes_replay_asked: std::sync::atomic::AtomicBool::new(false),
            awaiting: Mutex::new(HashMap::new()),
            stalled: Mutex::new(HashSet::new()),
            went_back: AtomicBool::new(false),
            keys_unavailable: Mutex::new(HashSet::new()),
            outgoing: Mutex::new(Outgoing::default()),
            outgoing_ready: tokio::sync::Notify::new(),
            acks: tokio::sync::Notify::new(),
            stop: stopped,
            tasks: Mutex::new(JoinSet::new()),
            now,
            client_version,
            #[cfg(test)]
            reader_delay: Mutex::new(Duration::ZERO),
            #[cfg(feature = "test-faults")]
            faults: Faults {
                armed: Mutex::new(None),
                crashed: watch::channel(None).0,
                resume: tokio::sync::Notify::new(),
                stop: Arc::clone(&stop),
                corrupt_external: std::sync::atomic::AtomicBool::new(false),
                commits: Mutex::new(Vec::new()),
                messages: Mutex::new(Vec::new()),
            },
        });
        spawn(
            &shared,
            read_events(Arc::clone(&shared), gateway_events, answered),
        );
        spawn(&shared, acknowledge(Arc::clone(&shared)));
        spawn(&shared, leaf_timer(Arc::clone(&shared)));
        spawn(&shared, relay(Arc::clone(&shared), events));
        (Self { shared, stop }, received)
    }

    /// Stops the engine and waits for every one of its tasks.
    pub(crate) async fn stop(self) {
        stop_and_wait(&self.shared, &self.stop).await;
    }

    /// Tests: the engine stops at `point` the next time it gets there.
    #[cfg(feature = "test-faults")]
    pub(crate) fn crash_at(&self, point: CrashPoint) {
        *lock(&self.shared.faults.armed) = Some((point, false));
    }

    /// Tests: the step that gets to `point` next waits there until
    /// [`Engine::resume`].
    #[cfg(feature = "test-faults")]
    pub(crate) fn pause_at(&self, point: CrashPoint) {
        *lock(&self.shared.faults.armed) = Some((point, true));
    }

    /// Tests: ends a pause.
    #[cfg(feature = "test-faults")]
    pub(crate) fn resume(&self) {
        self.shared.faults.resume.notify_one();
    }

    /// Tests: waits until the engine stopped at a crash point.
    #[cfg(feature = "test-faults")]
    pub(crate) async fn crashed(&self) -> CrashPoint {
        let mut crashed = self.shared.faults.crashed.subscribe();
        loop {
            if let Some(point) = *crashed.borrow_and_update() {
                return point;
            }
            if crashed.changed().await.is_err() {
                std::future::pending::<()>().await;
            }
        }
    }

    /// Tests: each send of a pending commit so far.
    #[cfg(feature = "test-faults")]
    pub(crate) fn commits_sent(&self) -> Vec<CommitSent> {
        lock(&self.shared.faults.commits).clone()
    }

    /// Tests: each send of a message so far.
    #[cfg(feature = "test-faults")]
    pub(crate) fn messages_sent(&self) -> Vec<MessageSent> {
        lock(&self.shared.faults.messages).clone()
    }

    /// Tests: the next external commit is kept with a byte changed.
    #[cfg(feature = "test-faults")]
    pub(crate) fn corrupt_next_external_commit(&self) {
        self.shared
            .faults
            .corrupt_external
            .store(true, Ordering::Release);
    }

    /// Whether the steps of `conversation` fail locally again and again
    /// (they are still tried).
    pub(crate) fn stalled(&self, conversation: Uuid) -> bool {
        lock(&self.shared.stalled).contains(&conversation)
    }

    /// Whether a participant of `conversation` has no identity key this
    /// device trusts: the conversation waits, read only.
    pub(crate) fn keys_unavailable(&self, conversation: Uuid) -> bool {
        lock(&self.shared.keys_unavailable).contains(&conversation)
    }

    /// The user asks to try again the creation of `conversation`, which
    /// could not be made ([`Conversation::creation_failed`]).
    pub(crate) fn retry_creation(&self, conversation: Uuid) {
        self.shared
            .send(conversation, Input::Trigger(Trigger::RetryCreation));
    }

    /// The user retries a conversation broken by its resyncs: one resync,
    /// counted, past the bounds this one time (task 10c, decision 4).
    pub(crate) fn retry_conversation(&self, conversation: Uuid) {
        self.shared
            .send(conversation, Input::Trigger(Trigger::RetryResync));
    }

    /// The user asks for the recreation of a conversation whose retry
    /// failed (task 10c, decision 4).
    pub(crate) fn recreate_conversation(&self, conversation: Uuid) {
        self.shared
            .send(conversation, Input::Trigger(Trigger::RecreateRequested));
    }

    /// The user lifted the alarms of `conversation` that a plain lifting
    /// lifts (task 11, D3'): refused by the transition while one that only
    /// keeping the pinned key lifts is open.
    pub(crate) fn lift_alarm(&self, conversation: Uuid) {
        self.shared
            .send(conversation, Input::Trigger(Trigger::AlarmLifted));
    }

    /// The user keeps the pinned key of `user` for the alarms of `cause`
    /// in `conversation` (task 11, C1): its changes kept for the whole
    /// account, the alarms of that user and cause lifted in this
    /// conversation, and its group recreated with the pinned keys.
    pub(crate) fn keep_pinned(&self, conversation: Uuid, user: Uuid, cause: AlarmCause) {
        self.shared.send(
            conversation,
            Input::Trigger(Trigger::KeptPinned { user, cause }),
        );
    }

    /// This device reserved `conversation` (`POST /v1/conversations`) with
    /// these `members`, and it has no group: it creates it at once.
    pub(crate) fn reserved(&self, conversation: Uuid, members: &[Uuid]) {
        lock(&self.shared.members).insert(
            conversation,
            Members(members.iter().map(|user| *user.as_bytes()).collect()),
        );
        // Before the first connection the instance's minor is unknown: the
        // reservation waits for it, never lost (a creation refused under
        // minor 9 only once the minor is known).
        if self.shared.minor() == 0 {
            lock(&self.shared.reserved_early).insert(conversation);
            if self.shared.minor() == 0 {
                return;
            }
            lock(&self.shared.reserved_early).remove(&conversation);
        }
        self.shared
            .send(conversation, Input::Trigger(Trigger::Reserved));
    }

    /// Whether the instance is too old for the engine (gateway minor below
    /// 9): it reads, and neither commits nor sends. Unknown before the first
    /// connection.
    /// The message retention the instance announced in `Ready`, in
    /// milliseconds; `None` before the first connection.
    pub(crate) fn retention_ms(&self) -> Option<u64> {
        match self.shared.retention.load(Ordering::Acquire) {
            0 => None,
            days => Some(u64::from(days) * state::DAY_MS),
        }
    }

    pub(crate) fn instance_too_old(&self) -> bool {
        let minor = self.shared.minor();
        minor != 0 && minor < 9
    }

    /// Queues `body` to send in `conversation`; returns its local id, which
    /// is its place in the conversation until the instance numbers it. Sent
    /// at the engine's pace, kept across restarts (invariant 6).
    pub(crate) async fn send_text(
        &self,
        conversation: Uuid,
        body: Vec<u8>,
    ) -> Result<i64, Failure> {
        let now_ms = (self.shared.now)();
        let (id, target) = self
            .shared
            .store
            .transaction(move |transaction| {
                // A DM continued after a restore: its continuation sends it
                // (M4).
                let target = kept::continued_by(transaction, conversation)?.unwrap_or(conversation);
                let id = kept::queue_message(transaction, target, Uuid::new_v4(), &body, now_ms)?;
                Ok::<_, LocalStoreError>((id, target))
            })
            .await?;
        self.shared.tell(SyncEvent::Conversation(conversation));
        if target != conversation {
            self.shared.tell(SyncEvent::Conversation(target));
        }
        self.shared.send(target, Input::Flush);
        Ok(id)
    }

    /// The rows of `conversation` of `page`, at most `limit`.
    pub(crate) async fn messages(
        &self,
        conversation: Uuid,
        page: kept::Page,
        limit: u32,
    ) -> Result<Vec<MessageRow>, Failure> {
        Ok(self
            .shared
            .store
            .transaction(move |transaction| kept::messages(transaction, conversation, page, limit))
            .await?)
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
    known: Known,
    now_ms: u64,
    trigger: Trigger,
) -> Result<Context, LocalStoreError> {
    // The user's lifting (task 11; review of plan v2, Im4): what stays open.
    let alarms_left = match trigger {
        Trigger::AlarmLifted => kept::open_alarms(transaction, conversation)?
            .iter()
            .any(|(cause, _)| cause.kept_only()),
        Trigger::KeptPinned { user, cause } => kept::open_alarms(transaction, conversation)?
            .iter()
            .any(|open| *open != (cause, Some(user))),
        _ => false,
    };
    Ok(Context {
        alarms_left,
        minor: known.minor,
        instance_generation: known.instance_generation,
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

/// What the engine knows of the instance from the last `Connected`: its
/// gateway minor version, and its instance generation (review of the plan
/// of 10c, C: from the event, never from the store).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Known {
    pub(crate) minor: u32,
    pub(crate) instance_generation: u64,
}

/// One transition, in the caller's transaction: the transaction of the
/// operation that causes it (invariant 3; review of a19dd6d..a8b802d, 1).
/// Writes the new state and what is written with it: the pending commit
/// dropped (OpenMLS's pending state with it), a resync or an alarm
/// recorded, Welcomes dropped, the local group deleted, an accepted commit
/// merged or its number recorded. Returns the conversation before it and
/// the step, whose other actions the caller does once the transaction is
/// committed ([`perform`]).
fn transition(
    transaction: &rusqlite::Transaction<'_>,
    id: Uuid,
    trigger: Trigger,
    known: Known,
    now_ms: u64,
) -> Result<(Conversation, Step), Failure> {
    let context = context_in(transaction, id, known, now_ms, trigger)?;
    let current = kept::conversation(transaction, id)?
        .unwrap_or_else(|| Conversation::new(id, State::NoGroup, now_ms));
    let pending = kept::pending_commit(transaction, id)?;
    // An external commit refused: its tries are counted at the epoch it was
    // built for (3 per epoch).
    let mut counted = current.clone();
    if let (Trigger::CommitAnswered(state::Answer::Refused { .. }), Some(pending)) =
        (trigger, &pending)
        && matches!(pending.kind, CommitKind::Join | CommitKind::Resync)
        && counted.tries.map(|(epoch, _)| epoch) != Some(pending.epoch)
    {
        counted.tries = Some((pending.epoch, 0));
    }
    let step = state::step(
        &counted,
        pending.as_ref().map(|pending| pending.kind),
        context,
        trigger,
    );
    kept::put_conversation(transaction, &step.conversation, now_ms)?;
    let provider = Provider::new(SqlStorage::new(transaction));
    for action in &step.actions {
        match *action {
            Action::DropPendingCommit => {
                if let Some(pending) = &pending
                    && pending.kind == CommitKind::Member
                    && let Some(mut group) = load_group(&provider, &current)?
                    && let Err(error) = group.discard_pending_commit(&provider)
                {
                    local(error)?;
                }
                kept::drop_pending_commit(transaction, id)?;
            }
            Action::DeleteGroup => {
                if let Some(group) = load_group(&provider, &current)?
                    && let Err(error) = group.delete(&provider)
                {
                    local(error)?;
                }
            }
            Action::MergePendingCommit { .. } => {
                let Some(mut group) = load_group(&provider, &step.conversation)? else {
                    // Accepted, but no state of the group to merge it into
                    // (review of a8b802d..da59e63, minor 5): a state it
                    // cannot use, so a resync, never a local failure tried
                    // again forever. The commit is spent.
                    kept::drop_pending_commit(transaction, id)?;
                    let (_, resync) = transition(transaction, id, Trigger::NoState, known, now_ms)?;
                    return Ok((current, resync));
                };
                group.merge_pending_commit(&provider).or_else(local)?;
                kept::drop_pending_commit(transaction, id)?;
            }
            Action::AcknowledgePending { seq } => {
                kept::pending_commit_acknowledged(transaction, id, seq)?;
            }
            // The numbers between the earlier cursor and the external
            // commit's were never read: a visible gap.
            Action::WriteGap => {
                let seq = step.conversation.cursor;
                if seq > current.cursor + 1 {
                    kept::store_gap(transaction, id, current.cursor + 1, seq - 1, now_ms)?;
                }
            }
            Action::RecordResync => kept::record_resync(transaction, id, now_ms)?,
            Action::RecordAlarm {
                cause,
                device,
                user,
            } => {
                // One open alarm by cause, user and device: raised again, it
                // is the same (task 11, I1).
                kept::record_alarm(
                    transaction,
                    Some(id),
                    &AlarmRecord {
                        cause,
                        device,
                        user,
                        at_ms: now_ms,
                        lifted: false,
                    },
                )?;
            }
            Action::LiftAlarms => {
                kept::lift_alarms(transaction, id, now_ms)?;
            }
            Action::KeepPinned { user, cause } => {
                kept::keep_pinned(transaction, id, user, cause, now_ms)?;
            }
            Action::DropWelcomes => {
                for welcome in kept::waiting_welcomes(transaction)? {
                    if welcome.conversation == id {
                        kept::settle_welcome(transaction, welcome.welcome_id)?;
                    }
                }
            }
            // Its own group at its recreation's target, lost or abandoned
            // (review of the plan of 10c, A).
            Action::DeleteTarget => {
                if let Some(recreation) = current.recreation {
                    let mut target = current.clone();
                    target.generation = recreation.target;
                    if let Some(group) = load_group(&provider, &target)?
                        && let Err(error) = group.delete(&provider)
                    {
                        local(error)?;
                    }
                }
            }
            Action::GenerationLine {
                seq,
                generation,
                cause,
            } => kept::put_generation_line(transaction, id, generation, seq, cause, now_ms)?,
            _ => {}
        }
    }
    Ok((current, step))
}

/// An MLS error of an operation that only fails locally: the step's
/// failure; any other is ignored, the state saying what to do.
fn local(error: MlsError) -> Result<(), Failure> {
    match classify(error) {
        MlsOutcome::Local(failure) => Err(failure),
        _ => Ok(()),
    }
}

/// The local group of `conversation`, at its generation; a state it cannot
/// use is none.
fn load_group(
    provider: &Provider<SqlStorage<'_>>,
    conversation: &Conversation,
) -> Result<Option<Group>, Failure> {
    match Group::load(provider, identity(conversation)) {
        Ok(group) => Ok(group),
        Err(error) => {
            local(error)?;
            Ok(None)
        }
    }
}

impl<I: Instance> Shared<I> {
    fn stopped(&self) -> bool {
        *self.stop.borrow() || self.went_back.load(Ordering::Acquire)
    }

    /// Tests (`test-faults`): at the point armed, the engine stops at once
    /// and does nothing more, as after a crash.
    #[cfg(feature = "test-faults")]
    async fn crash_point(&self, point: CrashPoint) {
        let hit = {
            let mut armed = lock(&self.faults.armed);
            match *armed {
                Some((armed_point, pause)) if armed_point == point => {
                    *armed = None;
                    Some(pause)
                }
                _ => None,
            }
        };
        match hit {
            Some(true) => {
                tracing::warn!(?point, "test fault: the engine pauses here");
                let resumed = self.faults.resume.notified();
                self.faults.crashed.send_replace(Some(point));
                resumed.await;
                self.faults.crashed.send_replace(None);
            }
            Some(false) => {
                tracing::warn!(?point, "test fault: the engine stops here");
                let _ = self.faults.stop.send(true);
                self.faults.crashed.send_replace(Some(point));
                std::future::pending::<()>().await;
            }
            None => {}
        }
    }

    #[cfg(not(feature = "test-faults"))]
    #[expect(clippy::unused_async, reason = "a crash point only in tests")]
    async fn crash_point(&self, _point: CrashPoint) {}

    fn minor(&self) -> u32 {
        self.minor.load(Ordering::Acquire)
    }

    fn known(&self) -> Known {
        Known {
            minor: self.minor(),
            instance_generation: self.instance_generation.load(Ordering::Acquire),
        }
    }

    /// A request, at its turn; `RATE_LIMITED` holds every request.
    async fn request(
        &self,
        priority: Priority,
        payload: ClientPayload,
    ) -> Result<ServerPayload, RequestError> {
        if !self.instance.is_connected() || self.went_back.load(Ordering::Acquire) {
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

    /// Forgets the identity keys read and the users waiting on a change, of
    /// `user` (all if `None`): read again at their next use. A decision of
    /// trust does it in its own step (task 11, C and invariant 8; mid-way
    /// review, point 3), so that a user whose changed key was kept is
    /// never taken for one still waiting on it.
    fn forget_trust(&self, user: Option<Uuid>) {
        let mut keys = lock(&self.keys);
        self.trust_epoch.fetch_add(1, Ordering::AcqRel);
        let mut pending = lock(&self.pending);
        match user {
            Some(user) => {
                keys.0.remove(user.as_bytes());
                pending.remove(&user);
            }
            None => {
                keys.0.clear();
                pending.clear();
            }
        }
    }

    fn send(self: &Arc<Self>, conversation: Uuid, input: Input) {
        if let Some(actor) = self.actor(conversation) {
            let _ = actor.send(input);
        }
    }

    /// The instance's external sender key; `None` if it cannot be read now,
    /// and then `again` is handed to the actor of `id` later and later
    /// while connected: a need is never lost to a transient failure (review
    /// of the plan of 10c, the CI failure of `out_of_sync_twice`).
    async fn external_sender(
        self: &Arc<Self>,
        id: Uuid,
        again: Input,
    ) -> Option<[u8; PUBLIC_KEY_LEN]> {
        match self.instance.external_sender().await {
            Ok(key) => Some(key),
            Err(error) => {
                tracing::warn!(%error, "cannot read the instance's external sender key");
                self.retry(id, Retry::Commit, again);
                None
            }
        }
    }

    /// The identity keys of `members`, as [`Shared::roster`] reads them;
    /// `None` if a key is unavailable (the conversation waits) or if they
    /// cannot be read now, and then `again` is handed to the actor of `id`
    /// later and later while connected.
    async fn keys_or_retry(
        self: &Arc<Self>,
        id: Uuid,
        members: &Members,
        kind: Retry,
        again: Input,
    ) -> Option<Keys> {
        match self.roster(id, members).await {
            Keyring::Keys(keys) => Some(keys),
            Keyring::Unavailable | Keyring::MembersUnknown | Keyring::Alarmed => None,
            Keyring::Unreadable => {
                self.retry(id, kind, again);
                None
            }
        }
    }

    /// The identity keys of `members`, read once; none while the
    /// conversation's members are not known.
    async fn roster(self: &Arc<Self>, id: Uuid, members: &Members) -> Keyring {
        if !lock(&self.members).contains_key(&id) {
            return Keyring::MembersUnknown;
        }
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
            let epoch = self.trust_epoch.load(Ordering::Acquire);
            match self.instance.identity_keys(missing.clone()).await {
                Ok(found) => {
                    if found.account_alarm {
                        self.tell(SyncEvent::Account);
                    }
                    // Kept only if nothing made them stale meanwhile (a
                    // decision of trust): a user kept waiting in memory
                    // would raise its alarm again and again.
                    let stale = {
                        let mut keys = lock(&self.keys);
                        let stale = self.trust_epoch.load(Ordering::Acquire) != epoch;
                        if !stale {
                            keys.0.extend(found.keys.0);
                            let mut pending = lock(&self.pending);
                            for user in &missing {
                                pending.remove(user);
                            }
                            pending.extend(found.pending.iter().copied());
                        }
                        stale
                    };
                    // A key changed (review of 10b, important 1; task 11,
                    // Im2): at its insertion, an alarm in every
                    // conversation of that user, the pinned key kept.
                    for user in found.changed {
                        tracing::warn!("an identity key changed: alarm");
                        for conversation in self.conversations_of(user) {
                            self.send(conversation, Input::Trigger(identity_changed(user)));
                        }
                    }
                    // Its served key the pinned one again: a change of
                    // circumstances for a recreation given up (Im6).
                    for user in found.restored {
                        for conversation in self.conversations_of(user) {
                            self.send(conversation, Input::Trigger(Trigger::CircumstancesChanged));
                            self.send(conversation, Input::Trigger(Trigger::RecreationDue));
                        }
                    }
                    // Read again, as things stand now.
                    if stale {
                        return Box::pin(self.roster(id, members)).await;
                    }
                }
                Err(error) => {
                    tracing::warn!(%error, "cannot read the identity keys");
                    return Keyring::Unreadable;
                }
            }
        }
        // A member waiting on a change of key (task 11, m6): the alarm in
        // this conversation too, listed after the change was recorded.
        let waiting: Vec<Uuid> = {
            let pending = lock(&self.pending);
            members
                .0
                .iter()
                .map(|user| Uuid::from_bytes(*user))
                .filter(|user| pending.contains(user))
                .collect()
        };
        if !waiting.is_empty() {
            for user in waiting {
                self.send(id, Input::Trigger(identity_changed(user)));
            }
            return Keyring::Alarmed;
        }
        let keys = {
            let keys = lock(&self.keys);
            Keys(
                members
                    .0
                    .iter()
                    .filter_map(|user| keys.0.get(user).map(|key| (*user, *key)))
                    .collect(),
            )
        };
        // A participant without a key this device trusts (never pinned, no
        // longer a friend): the key is unavailable, and the conversation
        // waits; never an alarm (review of 10b, minor 3).
        let unavailable = keys.0.len() < members.0.len();
        let changed = if unavailable {
            lock(&self.keys_unavailable).insert(id)
        } else {
            lock(&self.keys_unavailable).remove(&id)
        };
        if changed {
            self.tell(SyncEvent::Conversation(id));
        }
        if unavailable {
            Keyring::Unavailable
        } else {
            Keyring::Keys(keys)
        }
    }

    /// Hands `event` to the application without waiting for it: a
    /// conversation's change once until it is taken, a gateway event in
    /// order. Beyond [`RELAY_LIMIT`] waiting events, they are all dropped
    /// for one [`SyncEvent::Reload`], and the connection is replayed so
    /// that the next `Ready` gives again what was dropped: once, until the
    /// application emptied the queue, and never for a `Connected`, which
    /// is itself what a reload stands for (review of a8b802d..da59e63, 1).
    fn tell(&self, event: SyncEvent) {
        let mut outgoing = lock(&self.outgoing);
        let mut replay = false;
        match event {
            SyncEvent::Conversation(id) => {
                if !outgoing.conversations.contains(&id) {
                    outgoing.conversations.push(id);
                }
            }
            SyncEvent::Gateway(event) if outgoing.gateway.len() >= RELAY_LIMIT => {
                outgoing.gateway.clear();
                outgoing.gateway.push_back(SyncEvent::Reload);
                if matches!(event, GatewayEvent::Connected { .. }) {
                    outgoing.gateway.push_back(SyncEvent::Gateway(event));
                } else if !outgoing.replay_asked {
                    outgoing.replay_asked = true;
                    replay = true;
                }
            }
            event => outgoing.gateway.push_back(event),
        }
        drop(outgoing);
        if replay {
            tracing::warn!("the application is behind: the connection is replayed");
            if !self.instance.replay() {
                // Not taken: asked again at the next overflow (final review
                // of 10b, minor 5).
                lock(&self.outgoing).replay_asked = false;
            }
        }
        self.outgoing_ready.notify_one();
    }

    /// Hands `input` to the actor of `conversation` later and later while
    /// the gateway stays connected (not connected, the next pass does it):
    /// a request never sent, its queue full or its link slow, or one sent
    /// without an answer (review of a8b802d..da59e63, 2 and minor 6).
    fn retry(self: &Arc<Self>, conversation: Uuid, kind: Retry, input: Input) {
        if !self.instance.is_connected() {
            return;
        }
        // One try waits at a time for each kind: another failure meanwhile
        // makes the next wait longer, and its input joins the waiting one.
        let key = (conversation, kind);
        let wait = {
            let mut retries = lock(&self.retries);
            let count = retries.entry(key).or_insert(0);
            *count = count.saturating_add(1);
            let mut waits = lock(&self.waits);
            if let Some(waiting) = waits.get_mut(&key) {
                join_waits(kind, waiting, input);
                return;
            }
            waits.insert(key, input);
            backoff(*count)
        };
        let again = Arc::clone(self);
        spawn(self, async move {
            tokio::time::sleep(wait).await;
            let input = lock(&again.waits).remove(&key);
            if let Some(input) = input {
                again.send(conversation, input);
            }
        });
    }

    /// An answer came: the next try of `kind` waits from the start again.
    fn answered(&self, conversation: Uuid, kind: Retry) {
        lock(&self.retries).remove(&(conversation, kind));
    }

    /// Marks `conversation` as stalled or not, and says so.
    fn stall(&self, conversation: Uuid, stalled: bool) {
        let changed = if stalled {
            lock(&self.stalled).insert(conversation)
        } else {
            lock(&self.stalled).remove(&conversation)
        };
        if changed {
            self.tell(SyncEvent::Conversation(conversation));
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
async fn relay<I: Instance>(shared: Arc<Shared<I>>, events: mpsc::Sender<SyncEvent>) {
    loop {
        let next = {
            let mut outgoing = lock(&shared.outgoing);
            match outgoing.gateway.pop_front() {
                Some(event) => {
                    if outgoing.gateway.is_empty() {
                        // The application caught up: a replay may be asked
                        // again.
                        outgoing.replay_asked = false;
                    }
                    Some(event)
                }
                None if !outgoing.conversations.is_empty() => {
                    Some(SyncEvent::Conversation(outgoing.conversations.remove(0)))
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
    // Before the first connection's pass: a report whose answer never came
    // is sent again (the crash point "a report to send").
    if let Err(error) = shared
        .store
        .transaction(|transaction| kept::unanswered_reports_to_send(transaction))
        .await
    {
        tracing::warn!(%error, "cannot take up the reports left unanswered");
    }
    // Another version of the client than the one that found a certificate
    // it could not read (issue #13, D6): what waited is taken up again.
    let version = shared.client_version;
    match shared
        .store
        .transaction(move |transaction| kept::client_changed(transaction, version))
        .await
    {
        Ok(updated) => {
            for conversation in updated {
                shared.send(conversation, Input::Trigger(Trigger::ClientUpdated));
            }
        }
        Err(error) => tracing::warn!(%error, "cannot compare the version of the client"),
    }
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
                // Welcomes missing: whether one is still to come is unknown
                // until the replay gives them again; that connection's pass
                // sends its own barriers.
                if shared.instance.welcomes_dropped() {
                    tracing::debug!("a barrier left unconcluded: Welcomes missing");
                    continue;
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
                shared.send(conversation, Input::Flush);
                // What waits for an update of the client, tried again
                // (issue #13, m4).
                shared.send(conversation, Input::Trigger(Trigger::OutdatedRetry));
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
                shared.crash_point(CrashPoint::WelcomeKept).await;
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
            GatewayEvent::Connected {
                protocol_minor,
                message_retention_days,
                instance_generation,
                ..
            } => {
                shared.minor.store(protocol_minor, Ordering::Release);
                shared
                    .instance_generation
                    .store(instance_generation, Ordering::Release);
                let early: Vec<Uuid> = lock(&shared.reserved_early).drain().collect();
                for conversation in early {
                    shared.send(conversation, Input::Trigger(Trigger::Reserved));
                }
                shared
                    .retention
                    .store(message_retention_days, Ordering::Release);
                // The identity keys are compared again with what the
                // instance serves, once per connection; this account's
                // devices are read again.
                shared.forget_trust(None);
                *lock(&shared.own_devices) = None;
                shared.welcomes_replay_asked.store(false, Ordering::Release);
                // This account's own key compared with what `me` serves, at
                // each connection (task 11, S): the alarm of the account.
                let own = Arc::clone(shared);
                spawn(shared, async move {
                    match own.instance.identity_keys(vec![own.instance.user()]).await {
                        Ok(found) if found.account_alarm => own.tell(SyncEvent::Account),
                        Ok(_) => {}
                        Err(error) => {
                            tracing::warn!(%error, "cannot compare this account's identity key");
                        }
                    }
                });
                let pass = Arc::clone(shared);
                spawn(shared, async move { full_pass(pass).await });
                shared.tell(SyncEvent::Gateway(event));
            }
            GatewayEvent::WelcomesMissed => {
                tracing::warn!("Welcomes dropped: replayed once those kept are acknowledged");
                shared.acks.notify_one();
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
                shared.tell(SyncEvent::Gateway(event));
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
                // A friend again: a key unavailable may be trusted now. A
                // recreation's conditions are checked again (review of the
                // plan of 10c, minor 6), the list read for a read-only flag
                // lifted.
                shared.forget_trust(Some(user_id));
                *lock(&shared.own_devices) = None;
                // A missing DM refused with them is created again.
                lock(&shared.missing_dms_refused).remove(&user_id);
                // Its devices may have changed: its packages kept are
                // claimed again.
                for kept in lock(&shared.claimed).values_mut() {
                    kept.remove(user_id.as_bytes());
                }
                if matches!(event, GatewayEvent::FriendshipChanged { .. }) {
                    let again = Arc::clone(shared);
                    spawn(shared, async move {
                        list(&again).await;
                    });
                }
                for conversation in shared.conversations_of(user_id) {
                    shared.send(conversation, Input::Trigger(Trigger::CircumstancesChanged));
                    shared.send(conversation, Input::Trigger(Trigger::RecreationDue));
                    if lock(&shared.keys_unavailable).contains(&conversation) {
                        shared.send(conversation, Input::Read);
                        shared.send(conversation, Input::Flush);
                    }
                }
                shared.tell(SyncEvent::Gateway(event));
            }
            // A friendship ended, or a block: the list says which DM is read
            // only now, on both sides, before anything is written there
            // (manual check of task 12).
            GatewayEvent::FriendshipChanged { .. } => {
                let again = Arc::clone(shared);
                spawn(shared, async move {
                    list(&again).await;
                });
                shared.tell(SyncEvent::Gateway(event));
            }
            // Nothing more of this instance is taken in (task 10c, M2).
            GatewayEvent::InstanceWentBack { .. } => {
                shared.went_back.store(true, Ordering::Release);
                shared.tell(SyncEvent::Gateway(event));
                return false;
            }
            GatewayEvent::SessionEnded(_) => {
                shared.tell(SyncEvent::Gateway(event));
                // The engine ends with the session; its owner stops it
                // and waits for it before closing the store.
                return false;
            }
            other => shared.tell(SyncEvent::Gateway(other)),
        }
    }
    true
}

/// The pass of a connection: the list, then the barrier, then each
/// conversation reads (invariant 5). Done at each `Connected`, even without
/// a `Disconnected` before it.
async fn full_pass<I: Instance>(shared: Arc<Shared<I>>) {
    // The list, then the barrier: its answer comes after every event the
    // instance queued before it, the Welcomes it replays included; the
    // reader concludes it, and each conversation then reads. Either fails
    // while the gateway stays connected: tried again later and later (review
    // of a8b802d..da59e63, 2); not connected any more: the next `Connected`
    // does it again.
    let mut attempt = 0;
    while !(list(&shared).await && shared.barrier(None).await) {
        if !shared.instance.is_connected() || shared.stopped() {
            return;
        }
        attempt += 1;
        tokio::time::sleep(backoff(attempt)).await;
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
    // The continuations of DMs, linked before the rows of unknown
    // conversations are made (L).
    let me = shared.instance.user();
    let pairs: Vec<(Uuid, Option<Uuid>)> = conversations
        .iter()
        .map(|listed| {
            let peer = listed.members.iter().find(|user| **user != me).copied();
            (listed.conversation_id, peer)
        })
        .collect();
    let now_ms = (shared.now)();
    let missing = match shared
        .store
        .transaction(move |transaction| link_dms(transaction, &pairs, now_ms))
        .await
    {
        Ok(missing) => missing,
        Err(error) => {
            tracing::warn!(%error, "cannot link the continued DMs");
            None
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
        lock(&shared.listed).insert(listed.conversation_id, row);
        shared.send(listed.conversation_id, Input::Listed(row, members));
    }
    if let Some(missing) = missing
        && !missing.is_empty()
    {
        let again = Arc::clone(shared);
        spawn(shared, async move {
            create_missing_dms(&again, missing).await;
        });
    }
    true
}

/// The DMs of the list, `pairs` (each with its other user), and this
/// device's: each DM's other user kept; a DM listed again whose
/// continuation is not loses its link (minor 4); an unknown DM of a pair
/// whose earlier DM is missing from the list linked to it (L). Returns the
/// DMs still missing, with their other user, when they are to be created
/// again (after a restore; `None` otherwise: each is only logged).
fn link_dms(
    transaction: &rusqlite::Transaction<'_>,
    pairs: &[(Uuid, Option<Uuid>)],
    now_ms: u64,
) -> Result<Option<Vec<(Uuid, Uuid)>>, LocalStoreError> {
    let listed: Vec<Uuid> = pairs.iter().map(|(id, _)| *id).collect();
    for (id, peer) in pairs {
        if let Some(peer) = peer {
            kept::put_dm_peer(transaction, *id, *peer)?;
        }
        kept::unlink_continuation(transaction, *id, &listed)?;
    }
    for (id, peer) in pairs {
        let missing = kept::dms_missing(transaction, &listed)?;
        if let Some(peer) = peer
            && let Some((earlier, _)) = missing.iter().find(|(_, of)| of == peer)
        {
            kept::link_continuation(transaction, *id, *earlier, now_ms)?;
        }
    }
    // Never created again while the list has a DM of that pair (review of
    // 361a116..c5b2ee7, I1): it is that pair's DM.
    let listed_peers: Vec<Uuid> = pairs.iter().filter_map(|(_, peer)| *peer).collect();
    let missing: Vec<(Uuid, Uuid)> = kept::dms_missing(transaction, &listed)?
        .into_iter()
        .filter(|(_, peer)| !listed_peers.contains(peer))
        .collect();
    if !kept::missing_dms_due(transaction, missing.is_empty())? {
        for (id, _) in &missing {
            tracing::info!(conversation = %id, "a DM the instance no longer lists");
        }
        return Ok(None);
    }
    Ok(Some(missing))
}

/// After a restore, creates again each DM the instance no longer has (L),
/// at this device's turn (rule D, among the pair's users and its account's
/// active devices): `POST /v1/conversations`, which gives the same DM to
/// every device of the pair; linked at once, then its group created. A
/// refusal `NOT_FRIENDS` waits for the friendship to change, never in a
/// loop (minor 4); any other failure tries again later.
async fn create_missing_dms<I: Instance>(shared: &Arc<Shared<I>>, missing: Vec<(Uuid, Uuid)>) {
    let me = shared.instance.user();
    let device = *shared.device.as_bytes();
    for (earlier, peer) in missing {
        if lock(&shared.missing_dms_refused).contains(&peer) {
            continue;
        }
        let now_ms = (shared.now)();
        let known = lock(&shared.missing_dms_after).get(&earlier).copied();
        let after = match known {
            Some(after) => after,
            None => {
                let own = own_active_devices(shared).await;
                let rank = rank_without_group(
                    earlier,
                    (*me.as_bytes(), device),
                    &[*me.as_bytes(), *peer.as_bytes()],
                    own,
                    false,
                );
                let step = RECREATION_RANK_MS
                    + u64::from(Uuid::new_v4().as_u128() as u16) % RECREATION_JITTER_MS;
                let after = now_ms.saturating_add(rank.saturating_mul(step));
                lock(&shared.missing_dms_after).insert(earlier, after);
                after
            }
        };
        if now_ms < after {
            list_later(shared, Duration::from_millis(after - now_ms));
            continue;
        }
        match shared.instance.create_dm(peer).await {
            Ok(created) => {
                let next = created.conversation_id;
                let linked = shared
                    .store
                    .transaction(move |transaction| {
                        kept::link_continuation(transaction, next, earlier, now_ms)
                    })
                    .await;
                if let Err(error) = linked {
                    tracing::warn!(%error, "cannot link a DM created again");
                }
                lock(&shared.members).insert(
                    next,
                    Members(
                        created
                            .members
                            .iter()
                            .map(|user| *user.as_bytes())
                            .collect(),
                    ),
                );
                if created.epoch.is_none() {
                    shared.send(next, Input::Trigger(Trigger::Reserved));
                }
                shared.tell(SyncEvent::Conversation(earlier));
                shared.tell(SyncEvent::Conversation(next));
            }
            Err(ClientError::Api {
                code: rest::ErrorCode::NotFriends | rest::ErrorCode::Blocked,
                ..
            }) => {
                lock(&shared.missing_dms_refused).insert(peer);
            }
            Err(error) => {
                tracing::warn!(%error, "cannot create a missing DM again");
                if shared.instance.is_connected() {
                    list_later(shared, RETRY_MAX);
                }
            }
        }
    }
}

/// How often each leaf's age is checked, whatever the connection.
const LEAF_CHECK_INTERVAL: Duration = Duration::from_secs(24 * 3600);

/// Checks each leaf's age every 24 hours, the first a day from now: due,
/// its update is built, and sent once connected (decision 3 of task 10c).
/// Each connection checks it too: the pass's `Flush` builds a member's
/// commit, an update when the leaf is due (`build`).
async fn leaf_timer<I: Instance>(shared: Arc<Shared<I>>) {
    let mut ticks = tokio::time::interval_at(
        tokio::time::Instant::now() + LEAF_CHECK_INTERVAL,
        LEAF_CHECK_INTERVAL,
    );
    ticks.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        ticks.tick().await;
        check_leaves(&shared).await;
    }
}

/// Each conversation where this device is a member checks its leaf's age:
/// due, its update is built (sent once connected).
async fn check_leaves<I: Instance>(shared: &Arc<Shared<I>>) {
    let joined = shared
        .store
        .transaction(|transaction| kept::conversations(transaction))
        .await;
    match joined {
        Ok(conversations) => {
            for conversation in conversations {
                if conversation.state == State::Joined {
                    shared.send(conversation.id, Input::Trigger(Trigger::LeafCheck));
                }
            }
        }
        Err(error) => tracing::warn!(%error, "cannot read the conversations to check the leaves"),
    }
}

/// Reads the list again after `wait`.
fn list_later<I: Instance>(shared: &Arc<Shared<I>>, wait: Duration) {
    let again = Arc::clone(shared);
    spawn(shared, async move {
        tokio::time::sleep(wait).await;
        let listing: std::pin::Pin<Box<dyn Future<Output = bool> + Send + '_>> =
            Box::pin(list(&again));
        listing.await;
    });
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
    if shared.went_back.load(Ordering::Acquire) {
        return Ok(());
    }
    tracing::debug!(conversation = %id, step = input.name(), "sync step");
    match input {
        Input::Listed(listed, members) => {
            lock(&shared.members).insert(id, members.clone());
            let current = conversation(shared, id, (shared.now)()).await?;
            // A recreation with the pinned keys given up (Im6) makes no MLS
            // step that would read the keys served: read here at each pass
            // (the keys are read again after each `Connected`), so that the
            // pinned key served again is a change of circumstances.
            if current.state == State::NeedsRecreation
                && current.recreate_pinned.is_some()
                && current.creation_failed()
            {
                shared.roster(id, members).await;
            }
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
            // Waiting for an update of the client (issue #13): a notification
            // reads nothing; the pass does.
            if current.client_outdated.is_some() {
                return Ok(());
            }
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
                if read_messages(shared, &current, std::slice::from_ref(message), false).await?
                    == Batch::KeysUnreadable
                {
                    shared.retry(id, Retry::Read, Input::Read);
                }
                return Ok(());
            }
            // Ahead of the cursor: the numbers between are fetched first.
            if catch_up(shared, id).await? == Reading::Short {
                shared.retry(id, Retry::Read, Input::Read);
            }
            Ok(())
        }
        Input::Read => {
            if catch_up(shared, id).await? == Reading::Short {
                shared.retry(id, Retry::Read, Input::Read);
            }
            Ok(())
        }
        Input::ReadThen(trigger) => match catch_up(shared, id).await? {
            Reading::End => apply(shared, id, *trigger).await,
            Reading::Stopped => Ok(()),
            Reading::Short => {
                shared.retry(id, Retry::ReadThen, Input::ReadThen(*trigger));
                Ok(())
            }
        },
        Input::CheckRemoval => check_removal(shared, id).await,
        Input::Create => create(shared, id).await,
        // Read first: a commit is built at the group's epoch, never at one
        // the sequence already passed (a build asked for before a reading).
        Input::Build => {
            if catch_up(shared, id).await? == Reading::Short {
                shared.retry(id, Retry::Read, Input::Read);
            }
            // Kept now, or one kept already whose resend waited behind this
            // `Build` (the same kind of retry): sent.
            if build(shared, id).await? || has_pending(shared, id).await? {
                flush(shared, id).await?;
            }
            Ok(())
        }
        Input::Flush => flush(shared, id).await,
        Input::ExpirePending => expire_pending(shared, id).await,
        Input::JoinByWelcome => join_by_welcome(shared, id).await,
        Input::External(kind) => external_commit(shared, id, *kind).await,
        Input::Report => report(shared, id).await,
        Input::ReadOld(after) => read_old(shared, id, *after).await,
        Input::Recreate => recreate(shared, id).await,
        Input::Outbox(ask) => screens::outbox_action(shared, id, ask).await,
    }
}

/// A try of `kind` while one waits already (review of 361a116..463d1e0,
/// minor 1): never dropped. A commit's or the outbox's wait hands over
/// `Flush` instead, which does whatever waits (a Welcome, the pending
/// commit, a first commit, a member's or an external commit, a
/// recreation, the outbox), unless both are the same; a reading's keeps
/// its own (`Flush` reads nothing).
fn join_waits(kind: Retry, waiting: &mut Input, new: Input) {
    if matches!(kind, Retry::Commit | Retry::Send) && waiting.name() != new.name() {
        *waiting = Input::Flush;
    }
}

/// Whether a commit of `id` waits.
async fn has_pending<I: Instance>(shared: &Arc<Shared<I>>, id: Uuid) -> Result<bool, Failure> {
    Ok(shared
        .store
        .transaction(move |transaction| {
            Ok::<_, LocalStoreError>(kept::pending_commit(transaction, id)?.is_some())
        })
        .await?)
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

/// How a reading of the sequence ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Reading {
    /// The instance has no more: the cursor is at the end.
    End,
    /// The state changed, or does not read.
    Stopped,
    /// Not sent, or no answer: the reading stopped short.
    Short,
}

/// Reads the sequence from the cursor, batch after batch, until the
/// instance has no more or reading stops.
async fn catch_up<I: Instance>(shared: &Arc<Shared<I>>, id: Uuid) -> Result<Reading, Failure> {
    loop {
        let current = conversation(shared, id, (shared.now)()).await?;
        if !reads(current.state) {
            return Ok(Reading::Stopped);
        }
        if let State::BeingRemoved { proposal } = current.state
            && current.cursor >= proposal
        {
            apply(shared, id, Trigger::RemovalReached).await?;
            return Ok(Reading::Stopped);
        }
        let request = ClientPayload::FetchMessages(proto::FetchMessages {
            conversation_id: id.as_bytes().to_vec(),
            after_seq: current.cursor,
            limit: FETCH_LIMIT,
        });
        let batch = match shared.request(Priority::Read, request).await {
            Ok(ServerPayload::MessageBatch(batch)) => {
                shared.answered(id, Retry::Read);
                shared.answered(id, Retry::ReadThen);
                batch
            }
            // Never a member of the conversation's group, or read up to its
            // removal: nothing more to read, it joins.
            Err(RequestError::Refused {
                code: proto::ErrorCode::NotAMember,
                ..
            }) => {
                shared.answered(id, Retry::Read);
                shared.answered(id, Retry::ReadThen);
                apply(shared, id, Trigger::RemovalReached).await?;
                return Ok(Reading::Stopped);
            }
            Err(RequestError::Refused {
                code: proto::ErrorCode::GroupRecreationRequired,
                ..
            }) => {
                shared.answered(id, Retry::Read);
                shared.answered(id, Retry::ReadThen);
                apply(shared, id, Trigger::Recreate).await?;
                return Ok(Reading::Stopped);
            }
            // Not sent, no answer, or another refusal: stopped short.
            Ok(_) | Err(_) => return Ok(Reading::Short),
        };
        if batch.messages.is_empty() {
            return Ok(Reading::End);
        }
        let before = current.cursor;
        if read_messages(shared, &current, &batch.messages, false).await? == Batch::KeysUnreadable {
            return Ok(Reading::Short);
        }
        let after = conversation(shared, id, (shared.now)()).await?;
        if after.state != current.state || after.cursor == before {
            return Ok(Reading::Stopped);
        }
        if !batch.more {
            return Ok(Reading::End);
        }
    }
}

/// What reading a batch came to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Batch {
    /// Read; in neutral mode, `ended` if a message of a later generation
    /// ends the old sequence.
    Read { ended: bool },
    /// The keys could not be read now: the caller tries again, as for a
    /// reading stopped short.
    KeysUnreadable,
    /// A key is unavailable: the conversation waits.
    KeyUnavailable,
}

/// One batch, in one transaction with the transition it stops on (review
/// of a19dd6d..a8b802d, 1); the acknowledgement is grouped. In neutral mode
/// (the old sequence, task 10c, B), nothing it finds but an alarm moves
/// the state.
async fn read_messages<I: Instance>(
    shared: &Arc<Shared<I>>,
    current: &Conversation,
    messages: &[proto::StoredMessage],
    neutral: bool,
) -> Result<Batch, Failure> {
    let id = current.id;
    let members = lock(&shared.members).get(&id).cloned().unwrap_or_default();
    let roster = match shared.roster(id, &members).await {
        Keyring::Keys(keys) => keys,
        // Both wait for the next pass, which reads the list first.
        Keyring::Unavailable | Keyring::MembersUnknown | Keyring::Alarmed => {
            return Ok(Batch::KeyUnavailable);
        }
        Keyring::Unreadable => return Ok(Batch::KeysUnreadable),
    };
    let before = current.cursor;
    let (current, messages) = (current.clone(), messages.to_vec());
    let (device, now_ms, minor) = (shared.device, (shared.now)(), shared.known());
    let me = shared.instance.user();
    let (read, sent, transitioned) = shared
        .store
        .transaction(move |transaction| {
            let pending = kept::pending_commit(transaction, id)?;
            let trust = Trust::read(transaction, &roster, me)?;
            let reader = read::Reader {
                device,
                user: me,
                expected: ExpectedGroup {
                    identity: identity(&current),
                    participants: &members.0,
                },
                roster: &trust,
                now_ms,
                neutral,
            };
            let read =
                read::read_batch(transaction, &reader, &current, pending.as_ref(), &messages)?;
            if read.merged_pending || read.superseded_pending {
                kept::drop_pending_commit(transaction, id)?;
            }
            // Its own commit merged: a commit with a path (an update, or
            // the server's removals), its leaf new (decision 3, m4).
            if read.merged_pending {
                kept::leaf_updated(transaction, id, now_ms)?;
            }
            // Its messages found in the sequence, their acknowledgement
            // lost: sent, counted (decision 3).
            let mut sent = Vec::new();
            if !neutral {
                for _ in 0..read.delivered {
                    sent.push(transition(
                        transaction,
                        id,
                        Trigger::MessageSent,
                        minor,
                        now_ms,
                    )?);
                }
            }
            // What stops the batch, or a commit to build again once the
            // batch is read (never in neutral mode), in its transaction.
            let trigger = read
                .stop
                .or((read.superseded_pending && !neutral).then_some(Trigger::CommitNeeded));
            let transitioned = match trigger {
                Some(trigger) => Some(transition(transaction, id, trigger, minor, now_ms)?),
                None => None,
            };
            Ok::<_, Failure>((read, sent, transitioned))
        })
        .await?;
    shared.crash_point(CrashPoint::BatchRead).await;
    for (before, step) in sent {
        perform(shared, id, &before, step);
    }
    if read.written > 0 || read.cursor > before {
        shared.tell(SyncEvent::Conversation(id));
        shared.acks.notify_one();
    }
    if let Some((before, step)) = transitioned {
        perform(shared, id, &before, step);
    }
    // Its pending commit merged: the outbox goes on.
    if read.merged_pending {
        shared.send(id, Input::Flush);
    }
    // The server's removal of another leaf: committed after a random delay,
    // unless another member commits it first (I10).
    if read.removal_proposed {
        let delay = Duration::from_millis(
            1 + u64::try_from(Uuid::new_v4().as_u128() % REMOVAL_DELAY_MS).unwrap_or(0),
        );
        later(shared, id, Input::Trigger(Trigger::CommitNeeded), delay);
    }
    Ok(Batch::Read { ended: read.ended })
}

/// What reading the old group's sequence came to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum OldSequence {
    /// Read to its end.
    Read,
    /// Not now: tried again later and later (not sent, unanswered, keys
    /// that cannot be read now), at the next pass (a key unavailable), or
    /// once the client is updated (a certificate of a later client).
    Later,
    /// An alarm stopped it: nothing follows.
    Stopped,
}

/// Reads the old group's sequence to its end in neutral mode (task 10c,
/// review of its plan, B), then what follows.
async fn read_old<I: Instance>(
    shared: &Arc<Shared<I>>,
    id: Uuid,
    after: AfterOldRead,
) -> Result<(), Failure> {
    // Still due (found by the end-to-end test of a restore, task 11): a
    // reading queued twice, the later generation entered by the first (its
    // cursor still the old one) or the recreation's old sequence read
    // already, never reads the later generation's sequence as the old one.
    let current = conversation(shared, id, (shared.now)()).await?;
    let due = match after {
        AfterOldRead::Adopt { generation, .. } => generation > current.generation,
        AfterOldRead::Schedule => {
            current.state == State::NeedsRecreation
                && current
                    .recreation
                    .is_some_and(|recreation| !recreation.old_read)
        }
    };
    if !due {
        return Ok(());
    }
    if read_to_end(shared, id, &|| Input::ReadOld(after)).await? != OldSequence::Read {
        return Ok(());
    }
    let trigger = match after {
        AfterOldRead::Schedule => Trigger::OldRead {
            not_before_ms: (shared.now)().saturating_add(recreation_wait(shared, id).await?),
        },
        AfterOldRead::Adopt { generation, joined } => Trigger::Adopt { generation, joined },
    };
    apply(shared, id, trigger).await
}

/// Reads the old group's sequence to its end in neutral mode: an empty
/// batch, or `NOT_A_MEMBER` (the sequence is gone), counts as its end; any
/// other refusal, not sent or unanswered, or keys that cannot be read now,
/// `again` is tried later and later; a key unavailable waits for the next
/// pass.
async fn read_to_end<I: Instance>(
    shared: &Arc<Shared<I>>,
    id: Uuid,
    again: &(dyn Fn() -> Input + Sync),
) -> Result<OldSequence, Failure> {
    loop {
        let current = conversation(shared, id, (shared.now)()).await?;
        let request = ClientPayload::FetchMessages(proto::FetchMessages {
            conversation_id: id.as_bytes().to_vec(),
            after_seq: current.cursor,
            limit: FETCH_LIMIT,
        });
        let batch = match shared.request(Priority::Read, request).await {
            Ok(ServerPayload::MessageBatch(batch)) => {
                shared.answered(id, Retry::ReadOld);
                batch
            }
            // The sequence is gone: its end. Any other refusal (its limits,
            // a failure on its side) is tried again, never taken for the end
            // (review of 361a116..463d1e0, I1).
            Err(RequestError::Refused {
                code: proto::ErrorCode::NotAMember,
                ..
            }) => {
                shared.answered(id, Retry::ReadOld);
                break;
            }
            Ok(_) | Err(_) => {
                shared.retry(id, Retry::ReadOld, again());
                return Ok(OldSequence::Later);
            }
        };
        if batch.messages.is_empty() {
            break;
        }
        match read_messages(shared, &current, &batch.messages, true).await? {
            Batch::KeysUnreadable => {
                shared.retry(id, Retry::ReadOld, again());
                return Ok(OldSequence::Later);
            }
            Batch::KeyUnavailable => return Ok(OldSequence::Later),
            Batch::Read { ended: true } => break,
            Batch::Read { ended: false } => {}
        }
        let read = conversation(shared, id, (shared.now)()).await?;
        if read.state != current.state {
            return Ok(OldSequence::Stopped);
        }
        // Stopped by a certificate of a later client (issue #13; mid-way
        // review of task 11, minor 4): not read to its end. Taken up again
        // once the client is updated, by the pass that follows.
        if read.client_outdated.is_some() {
            return Ok(OldSequence::Later);
        }
        if read.cursor == current.cursor || !batch.more {
            break;
        }
    }
    Ok(OldSequence::Read)
}

/// Whether this device's state of the group holds its own removal, which
/// the list or a refusal suggests: it then reads up to it (the proposal may
/// be behind the cursor) and joins again. Without a state, it resyncs.
async fn check_removal<I: Instance>(shared: &Arc<Shared<I>>, id: Uuid) -> Result<(), Failure> {
    let (now_ms, minor) = ((shared.now)(), shared.known());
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
    let (now_ms, minor) = ((shared.now)(), shared.known());
    let (before, step) = shared
        .store
        .transaction(move |transaction| transition(transaction, id, trigger, minor, now_ms))
        .await?;
    if matches!(trigger, Trigger::AlarmLifted | Trigger::KeptPinned { .. }) {
        shared.crash_point(CrashPoint::Decided).await;
    }
    perform(shared, id, &before, step);
    Ok(())
}

/// What a step does once its transaction is committed.
fn perform<I: Instance>(shared: &Arc<Shared<I>>, id: Uuid, before: &Conversation, step: Step) {
    tracing::debug!(
        target: "tavern_client_core::sync::transition",
        device = %shared.device,
        conversation = %id,
        from = ?before.state,
        to = ?step.conversation.state,
        actions = ?step.actions,
        "sync transition"
    );
    if *before != step.conversation {
        shared.tell(SyncEvent::Conversation(id));
    }
    if before.state != State::AwaitingWelcome && step.conversation.state == State::AwaitingWelcome {
        let last = shared.barriers.load(Ordering::Acquire);
        lock(&shared.awaiting).insert(id, last);
    }
    for action in step.actions.iter().copied() {
        match action {
            Action::Read => shared.send(id, Input::Read),
            Action::Create => shared.send(id, Input::Create),
            Action::RebuildPendingCommit | Action::UpdateDue => shared.send(id, Input::Build),
            Action::ResendPendingCommit => shared.retry(id, Retry::Commit, Input::Flush),
            // Merged in the transaction: the outbox goes on.
            Action::MergePendingCommit { .. } => {
                shared.answered(id, Retry::Commit);
                shared.send(id, Input::Flush);
            }
            Action::ReadThen(trigger) => shared.send(id, Input::ReadThen(trigger)),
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
            Action::JoinByWelcome => shared.send(id, Input::JoinByWelcome),
            Action::ExternalCommit(kind) => shared.send(id, Input::External(kind)),
            Action::SendReport => shared.send(id, Input::Report),
            Action::ResendAfter { wait_ms } => {
                let wait = Duration::from_millis(u64::from(wait_ms)).max(RETRY);
                later(shared, id, Input::Flush, wait);
            }
            Action::ReadOld(after) => shared.send(id, Input::ReadOld(after)),
            Action::Recreate => shared.send(id, Input::Recreate),
            Action::Flush => shared.send(id, Input::Flush),
            // Written in the transition's transaction.
            Action::DropPendingCommit
            | Action::WriteGap
            | Action::DeleteGroup
            | Action::DeleteTarget
            | Action::GenerationLine { .. }
            | Action::AcknowledgePending { .. }
            | Action::RecordResync
            | Action::RecordAlarm { .. }
            | Action::LiftAlarms
            | Action::DropWelcomes => {}
            // Kept in the transaction; the keys read of that user are
            // forgotten in the same step (task 11, invariant 8).
            Action::KeepPinned { user, .. } => shared.forget_trust(Some(user)),
            // The outbox sends only in `Joined` without a pending commit:
            // the state is the pause.
            Action::PauseOutbox => {}
        }
    }
    // A recreation's turn later (rule D): checked again when it comes.
    if step.conversation.state == State::NeedsRecreation
        && before.recreation != step.conversation.recreation
        && let Some(at) = step
            .conversation
            .recreation
            .and_then(|recreation| recreation.not_before_ms)
    {
        let now_ms = (shared.now)();
        if at > now_ms {
            later(
                shared,
                id,
                Input::Trigger(Trigger::RecreationDue),
                Duration::from_millis(at - now_ms),
            );
        }
    }
    // A report to send again later (`RATE_LIMITED`): when its time comes.
    if let kept::Report::RetryAt(at) = step.conversation.report
        && before.report != step.conversation.report
    {
        let wait = Duration::from_millis(at.saturating_sub((shared.now)()));
        later(shared, id, Input::Trigger(Trigger::ReportDue), wait);
    }
}

/// Hands `input` to the actor of `conversation` after `delay`.
fn later<I: Instance>(shared: &Arc<Shared<I>>, conversation: Uuid, input: Input, delay: Duration) {
    let again = Arc::clone(shared);
    spawn(shared, async move {
        tokio::time::sleep(delay).await;
        again.send(conversation, input);
    });
}

/// The wait before the `attempt`-th try (1, 2, 4... up to [`RETRY_MAX`]).
fn backoff(attempt: u32) -> Duration {
    RETRY
        .saturating_mul(1 << attempt.saturating_sub(1).min(6))
        .min(RETRY_MAX)
}

/// The refusals the transition table tells apart.
fn refusal(code: proto::ErrorCode) -> state::Refusal {
    use state::Refusal;
    match code {
        proto::ErrorCode::StaleEpoch => Refusal::StaleEpoch,
        proto::ErrorCode::InvalidCommit => Refusal::InvalidCommit,
        proto::ErrorCode::RemovalPending => Refusal::RemovalPending,
        proto::ErrorCode::NotAMember => Refusal::NotAMember,
        proto::ErrorCode::NotFriends => Refusal::NotFriends,
        proto::ErrorCode::Blocked => Refusal::Blocked,
        proto::ErrorCode::RateLimited => Refusal::RateLimited,
        proto::ErrorCode::GroupRecreationRequired => Refusal::GroupRecreationRequired,
        _ => Refusal::Other,
    }
}

/// Runs `work` with this device's signer and credential, the provider over
/// `transaction`.
fn signed<T>(
    signing: &Signing,
    transaction: &rusqlite::Transaction<'_>,
    work: impl FnOnce(
        &Provider<SqlStorage<'_>>,
        &DeviceSigner<'_>,
        tavern_crypto::mls::CredentialWithKey,
    ) -> T,
) -> T {
    let signer = DeviceSigner::new(&signing.key);
    let credential = for_device(&signing.certificate, &signing.key.public());
    let provider = Provider::new(SqlStorage::new(transaction));
    work(&provider, &signer, credential)
}

/// The expected group of `conversation`, its participants from the list.
fn expected<'a>(conversation: &Conversation, members: &'a Members) -> ExpectedGroup<'a> {
    ExpectedGroup {
        identity: identity(conversation),
        participants: &members.0,
    }
}

/// The group's first commit (`Creating` without a pending commit): the
/// KeyPackages of every participant's devices claimed, the group made and
/// its commit kept in one transaction, then sent. A claim refused or not
/// answered leaves it to the next pass; KeyPackages claimed then lost in a
/// crash are spent (invariant 12).
async fn create<I: Instance>(shared: &Arc<Shared<I>>, id: Uuid) -> Result<(), Failure> {
    let current = conversation(shared, id, (shared.now)()).await?;
    if current.state != State::Creating || shared.minor() < 9 {
        return Ok(());
    }
    if has_pending(shared, id).await? {
        return Box::pin(flush(shared, id)).await;
    }
    let members = lock(&shared.members).get(&id).cloned().unwrap_or_default();
    if members.0.is_empty() || !shared.instance.is_connected() {
        return Ok(());
    }
    if lock(&shared.claims_after)
        .get(&id)
        .is_some_and(|after| (shared.now)() < *after)
    {
        return Ok(());
    }
    // A key that cannot be read now, a claim or the external sender key
    // that fails: tried again with `Flush`, which takes up whatever the
    // state then needs, so that no wait hides another of the same kind.
    let Some(roster) = shared
        .keys_or_retry(id, &members, Retry::Commit, Input::Flush)
        .await
    else {
        return Ok(());
    };
    let claimed = match claim_all(shared, id, &members.0, &roster, &|| Input::Flush).await? {
        Claimed::Packages(claimed) => claimed,
        // Between users who are not friends (review of the plan of 10c,
        // I4): read-only, the creation left, never claimed again in a loop.
        Claimed::NotFriends => {
            return apply(
                shared,
                id,
                Trigger::CommitAnswered(state::Answer::Refused {
                    code: state::Refusal::NotFriends,
                    retry_after_ms: 0,
                }),
            )
            .await;
        }
        Claimed::Handled => return Ok(()),
    };
    let Some(sender) = shared.external_sender(id, Input::Flush).await else {
        return Ok(());
    };
    let again = Arc::clone(shared);
    let now_ms = (shared.now)();
    let made = shared
        .store
        .transaction(move |transaction| {
            let current = kept::conversation(transaction, id)?;
            let pending = kept::pending_commit(transaction, id)?;
            if current.as_ref().map(|current| current.state) != Some(State::Creating)
                || pending.is_some()
            {
                return Ok(false);
            }
            let current = current.unwrap_or_else(|| Conversation::new(id, State::Creating, now_ms));
            // Checked against the pins as they are now; the devices claimed
            // pinned with the creation (task 11, D4).
            let trust = Trust::read(transaction, &roster, again.instance.user())?;
            pin_claimed(transaction, &claimed, now_ms)?;
            let made = signed(
                &again.signing,
                transaction,
                |provider, signer, credential| {
                    Group::create(
                        provider,
                        signer,
                        credential,
                        &expected(&current, &members),
                        &sender,
                        &claimed,
                        &trust,
                    )
                },
            );
            let commit = match made {
                Ok((_, commit)) => commit,
                Err(error) => {
                    local(error)?;
                    tracing::warn!("a creation could not be built");
                    return Ok(false);
                }
            };
            keep(
                transaction,
                id,
                CommitKind::Creation,
                &current,
                0,
                commit,
                now_ms,
            )?;
            Ok::<_, Failure>(true)
        })
        .await?;
    if made {
        Box::pin(flush(shared, id)).await?;
    }
    Ok(())
}

/// What claiming the KeyPackages of a first commit came to.
enum Claimed {
    Packages(Vec<ClaimedKeyPackage>),
    /// Refused `FORBIDDEN`: the users are not friends (review of the plan
    /// of 10c, I4).
    NotFriends,
    /// Taken care of: tried again later (the limits, a transient failure),
    /// or an alarm.
    Handled,
}

/// Claims a KeyPackage of each active device of `users` (this device
/// excepted), checked against `roster`; `again` is tried later when the
/// instance says (its limits) or later and later (a transient failure),
/// with what was claimed so far kept for it (minor 3).
async fn claim_all<I: Instance>(
    shared: &Arc<Shared<I>>,
    id: Uuid,
    users: &[[u8; ID_LEN]],
    roster: &Keys,
    again: &(dyn Fn() -> Input + Sync),
) -> Result<Claimed, Failure> {
    // The pins, read now (task 11): the claim's packages are checked
    // against them, and pinned with the creation that uses them.
    let (keys, me) = (roster.clone(), shared.instance.user());
    let trust = shared
        .store
        .transaction(move |transaction| Trust::read(transaction, &keys, me))
        .await?;
    let mut kept = lock(&shared.claimed).remove(&id).unwrap_or_default();
    kept.retain(|user, _| users.contains(user));
    for user in users {
        if kept.contains_key(user) {
            continue;
        }
        match shared
            .instance
            .claim_key_packages(Uuid::from_bytes(*user), trust.clone())
            .await
        {
            Ok(packages) => {
                kept.insert(*user, packages);
            }
            // The limits per pair (3 an hour, 10 a day): tried again when
            // the instance says, never before.
            Err(ClientError::Api {
                code: rest::ErrorCode::RateLimited,
                retry_after_ms,
            }) => {
                let wait = Duration::from_millis(retry_after_ms.unwrap_or(60_000)).max(RETRY);
                let after = (shared.now)()
                    .saturating_add(u64::try_from(wait.as_millis()).unwrap_or(u64::MAX));
                lock(&shared.claims_after).insert(id, after);
                lock(&shared.claimed).insert(id, kept);
                later(shared, id, again(), wait);
                return Ok(Claimed::Handled);
            }
            Err(ClientError::Api {
                code: rest::ErrorCode::Forbidden,
                ..
            }) => return Ok(Claimed::NotFriends),
            // A package whose identity does not verify under the key this
            // device trusts (review of 10b, important 1): an alarm, and no
            // more claim for this conversation.
            Err(ClientError::UntrustedKeyMaterial) => {
                apply(
                    shared,
                    id,
                    Trigger::Alarm {
                        cause: AlarmCause::Leaf,
                        device: None,
                        user: Some(Uuid::from_bytes(*user)),
                    },
                )
                .await?;
                return Ok(Claimed::Handled);
            }
            // A device seen before with another key (task 11, P): recorded
            // once, and the alarm raised, in one transaction (mid-way
            // review of task 11, important): never a change noted without
            // its alarm, which later claims would leave out silently.
            Err(ClientError::DeviceKeyChanged { user, device, key }) => {
                let (now_ms, known) = ((shared.now)(), shared.known());
                let (before, step) = shared
                    .store
                    .transaction(move |transaction| {
                        let trigger = Found {
                            cause: AlarmCause::DeviceChanged,
                            user: Some(user),
                            changed: Some((device, key)),
                        }
                        .trigger(transaction, now_ms, None)?;
                        transition(transaction, id, trigger, known, now_ms)
                    })
                    .await?;
                shared.crash_point(CrashPoint::DeviceChangeRaised).await;
                perform(shared, id, &before, step);
                return Ok(Claimed::Handled);
            }
            // Not reached, failed on its side, or any other refusal: tried
            // again later and later while connected.
            Err(error) => {
                tracing::warn!(%error, "cannot claim the KeyPackages of a first commit");
                lock(&shared.claimed).insert(id, kept);
                shared.retry(id, Retry::Commit, again());
                return Ok(Claimed::Handled);
            }
        }
    }
    Ok(Claimed::Packages(
        users
            .iter()
            .filter_map(|user| kept.remove(user))
            .flatten()
            .collect(),
    ))
}

/// The wait of this device before it claims for a recreation (task 10c,
/// rule D): its rank, by SHA-256 of the conversation and the device, among
/// the devices it knows of the conversation (the leaves of its old group,
/// and itself), times 20 to 30 seconds; rank 0 at once. Without a local
/// group, it ranks after its own user's place among the participants and
/// its own place among its account's active devices; at rank 1 at least
/// if the group exists elsewhere (M1), or if its account's devices cannot
/// be read, once tried again (review of 361a116..463d1e0, minor 2). The
/// user's request goes at once.
async fn recreation_wait<I: Instance>(shared: &Arc<Shared<I>>, id: Uuid) -> Result<u64, Failure> {
    let current = conversation(shared, id, (shared.now)()).await?;
    if current
        .recreation
        .is_some_and(|recreation| recreation.cause == kept::RecreationCause::UserRequest)
    {
        return Ok(0);
    }
    let held = current.clone();
    let leaves: Vec<[u8; ID_LEN]> = shared
        .store
        .transaction(move |transaction| {
            let provider = Provider::new(SqlStorage::new(transaction));
            Ok::<_, Failure>(
                load_group(&provider, &held)?
                    .map(|group| {
                        group
                            .devices()
                            .into_iter()
                            .map(|leaf| leaf.device_id)
                            .collect()
                    })
                    .unwrap_or_default(),
            )
        })
        .await?;
    let device = *shared.device.as_bytes();
    let rank = if leaves.is_empty() {
        let members = lock(&shared.members).get(&id).cloned().unwrap_or_default();
        let own = match own_active_devices(shared).await {
            Some(own) => Some(own),
            None => {
                tokio::time::sleep(RETRY).await;
                own_active_devices(shared).await
            }
        };
        let elsewhere = lock(&shared.listed)
            .get(&id)
            .is_some_and(|listed| listed.group.is_some());
        rank_without_group(
            id,
            (*shared.instance.user().as_bytes(), device),
            &members.0,
            own,
            elsewhere,
        )
    } else {
        let mut known = leaves;
        if !known.contains(&device) {
            known.push(device);
        }
        place_in(id, &device, &known)
    };
    let step =
        RECREATION_RANK_MS + u64::from(Uuid::new_v4().as_u128() as u16) % RECREATION_JITTER_MS;
    Ok(rank.saturating_mul(step))
}

/// The rank of device `me.1` of user `me.0` without a local group (rule
/// D): its user's place among the participants, plus its own among its
/// account's active devices `own`; at 1 at least if the group exists
/// elsewhere (M1), or if `own` is unknown (never 0 for every device).
fn rank_without_group(
    conversation: Uuid,
    (user, device): ([u8; ID_LEN], [u8; ID_LEN]),
    participants: &[[u8; ID_LEN]],
    own: Option<Vec<[u8; ID_LEN]>>,
    elsewhere: bool,
) -> u64 {
    let unknown = own.is_none();
    let mut own = own.unwrap_or_default();
    if !own.contains(&device) {
        own.push(device);
    }
    let rank = place_in(conversation, &user, participants) + place_in(conversation, &device, &own);
    if elsewhere || unknown {
        rank.max(1)
    } else {
        rank
    }
}

/// The place of `of` among `among` (a user among the participants, a
/// device among devices) by SHA-256(conversation ‖ id): an order of its own
/// for each conversation, so that the same user or device is not the one
/// designated in all of them (after a restore, it would make every claim).
fn place_in(conversation: Uuid, of: &[u8; ID_LEN], among: &[[u8; ID_LEN]]) -> u64 {
    let key = |id: &[u8; ID_LEN]| {
        tavern_crypto::token::hash(&[conversation.as_bytes().as_slice(), id.as_slice()].concat())
    };
    let mine = key(of);
    u64::try_from(among.iter().filter(|other| key(other) < mine).count()).unwrap_or(u64::MAX)
}

/// The active devices of this device's account, this one included, from
/// `GET /v1/devices` (kept for the connection): seen within the retention,
/// which the inactivity limit never exceeds (review of the plan of 10c,
/// minor 3). `None` if they cannot be read now.
async fn own_active_devices<I: Instance>(shared: &Arc<Shared<I>>) -> Option<Vec<[u8; ID_LEN]>> {
    let cached = lock(&shared.own_devices).clone();
    let devices = match cached {
        Some(devices) => devices,
        None => match shared.instance.own_devices().await {
            Ok(devices) => {
                *lock(&shared.own_devices) = Some(devices.clone());
                devices
            }
            Err(error) => {
                tracing::warn!(%error, "cannot read this account's devices");
                return None;
            }
        },
    };
    let retention_ms = u64::from(shared.retention.load(Ordering::Acquire)) * state::DAY_MS;
    let now_ms = (shared.now)();
    Some(
        devices
            .into_iter()
            .filter(|device| {
                device.current
                    || now_ms.saturating_sub(
                        device
                            .last_seen_at_ms
                            .unwrap_or(device.created_at_ms)
                            .max(device.created_at_ms),
                    ) <= retention_ms
            })
            .map(|device| *device.device_id.as_bytes())
            .collect(),
    )
}

/// Claims KeyPackages and builds this device's recreation of the group
/// (task 10c): its turn come (rule D), the old sequence read, writable;
/// just before claiming, no Welcome of the target waiting and the list
/// showing no generation as late (else the list decides); a claim for its
/// own user only with another active device of it. The commit kept and
/// the old group deleted in one transaction (review of the plan of 10c,
/// I3), then sent.
async fn recreate<I: Instance>(shared: &Arc<Shared<I>>, id: Uuid) -> Result<(), Failure> {
    let now_ms = (shared.now)();
    let current = conversation(shared, id, now_ms).await?;
    let Some(recreation) = current.recreation else {
        return Ok(());
    };
    if current.state != State::NeedsRecreation
        || !recreation.old_read
        || current.read_only
        || current.creation_failed()
        || recreation.not_before_ms.is_none_or(|at| now_ms < at)
        || shared.minor() < 9
        || !shared.instance.is_connected()
        || lock(&shared.claims_after)
            .get(&id)
            .is_some_and(|after| now_ms < *after)
    {
        return Ok(());
    }
    // Rule D: another device may have been first.
    if shared
        .store
        .transaction(move |transaction| welcome_waits(transaction, id))
        .await?
    {
        shared.send(id, Input::JoinByWelcome);
        return Ok(());
    }
    let listed = match shared.instance.conversations().await {
        Ok(listed) => listed,
        Err(error) => {
            tracing::warn!(%error, "cannot read the list before a recreation");
            shared.retry(id, Retry::Commit, Input::Recreate);
            return Ok(());
        }
    };
    let Some(row) = listed.iter().find(|row| row.conversation_id == id) else {
        return Ok(());
    };
    // A recreation the user asks for is not one the list shows.
    let listed_asks =
        row.needs_recreation || recreation.cause == kept::RecreationCause::UserRequest;
    if !listed_asks
        || row
            .generation
            .is_some_and(|generation| u64::from(generation) >= recreation.target)
    {
        let again = Arc::clone(shared);
        spawn(shared, async move {
            list(&again).await;
        });
        return Ok(());
    }
    let members = lock(&shared.members).get(&id).cloned().unwrap_or_default();
    if members.0.is_empty() {
        return Ok(());
    }
    let Some(roster) = shared
        .keys_or_retry(id, &members, Retry::Commit, Input::Recreate)
        .await
    else {
        return Ok(());
    };
    let Some(own) = own_active_devices(shared).await else {
        shared.retry(id, Retry::Commit, Input::Recreate);
        return Ok(());
    };
    let me = *shared.instance.user().as_bytes();
    let device = *shared.device.as_bytes();
    let others_of_mine = own.iter().any(|other| *other != device);
    let users: Vec<[u8; ID_LEN]> = members
        .0
        .iter()
        .filter(|user| **user != me || others_of_mine)
        .copied()
        .collect();
    let claimed = match claim_all(shared, id, &users, &roster, &|| Input::Recreate).await? {
        Claimed::Packages(claimed) => claimed,
        Claimed::NotFriends => return apply(shared, id, Trigger::ClaimRefused).await,
        Claimed::Handled => return Ok(()),
    };
    let Some(sender) = shared.external_sender(id, Input::Recreate).await else {
        return Ok(());
    };
    let (again, known) = (Arc::clone(shared), shared.known());
    let transitioned = shared
        .store
        .transaction(move |transaction| {
            let Some(current) = kept::conversation(transaction, id)? else {
                return Ok(None);
            };
            if current.state != State::NeedsRecreation
                || current.recreation.map(|r| r.target) != Some(recreation.target)
                || kept::pending_commit(transaction, id)?.is_some()
            {
                return Ok(None);
            }
            let mut target = current.clone();
            target.generation = recreation.target;
            // Checked against the pins as they are now; the devices claimed
            // pinned with the creation (task 11, D4).
            let trust = Trust::read(transaction, &roster, again.instance.user())?;
            pin_claimed(transaction, &claimed, now_ms)?;
            let made = signed(
                &again.signing,
                transaction,
                |provider, signer, credential| {
                    // The old group, read to its end, can no longer be used
                    // (review of the plan of 10c, I3).
                    if let Some(old) = Group::load(provider, identity(&current))? {
                        old.delete(provider)?;
                    }
                    Group::create(
                        provider,
                        signer,
                        credential,
                        &expected(&target, &members),
                        &sender,
                        &claimed,
                        &trust,
                    )
                },
            );
            let commit = match made {
                Ok((_, commit)) => commit,
                Err(error) => {
                    local(error)?;
                    tracing::warn!("a recreation could not be built");
                    return Ok(None);
                }
            };
            keep(
                transaction,
                id,
                CommitKind::Creation,
                &target,
                0,
                commit,
                now_ms,
            )?;
            Ok::<_, Failure>(Some(transition(
                transaction,
                id,
                Trigger::RecreationKept,
                known,
                now_ms,
            )?))
        })
        .await?;
    if let Some((before, step)) = transitioned {
        perform(shared, id, &before, step);
        Box::pin(flush(shared, id)).await?;
    }
    Ok(())
}

/// Keeps `commit` as the pending commit of `id`, built at `epoch`.
fn keep(
    transaction: &rusqlite::Transaction<'_>,
    id: Uuid,
    kind: CommitKind,
    conversation: &Conversation,
    epoch: u64,
    commit: Commit,
    now_ms: u64,
) -> Result<(), LocalStoreError> {
    kept::keep_pending_commit(
        transaction,
        id,
        &PendingCommit {
            kind,
            generation: conversation.generation,
            epoch,
            commit_hash: tavern_crypto::token::hash(&commit.commit),
            commit: commit.commit,
            welcome: commit.welcome,
            group_info: commit.group_info,
            seq: None,
            first_sent: None,
        },
        now_ms,
    )
}

/// What building a member's commit came to.
enum Built {
    /// Built at this epoch.
    Commit(u64, Commit),
    /// None needed (or this device is being removed: it commits nothing).
    Nothing,
    /// The state must change.
    Trigger(Trigger),
}

/// A member's commit, if one is needed and none waits (invariant 4): the
/// server's removals stored, and the leaf's update when the leaf still is
/// its KeyPackage's (invariant 7), in one commit. Returns whether one was
/// kept.
async fn build<I: Instance>(shared: &Arc<Shared<I>>, id: Uuid) -> Result<bool, Failure> {
    let members = lock(&shared.members).get(&id).cloned().unwrap_or_default();
    // The keys cannot be read now: the need is not lost, `Build` comes
    // again (the CI failure of `out_of_sync_twice`, found by the review of
    // the plan of 10c).
    let Some(roster) = shared
        .keys_or_retry(id, &members, Retry::Commit, Input::Build)
        .await
    else {
        return Ok(false);
    };
    let (now_ms, minor) = ((shared.now)(), shared.known());
    let again = Arc::clone(shared);
    let (built, transitioned) = shared
        .store
        .transaction(move |transaction| {
            let Some(current) = kept::conversation(transaction, id)? else {
                return Ok((false, None));
            };
            if current.state != State::Joined
                || current.read_only
                || minor.minor < 9
                || kept::pending_commit(transaction, id)?.is_some()
            {
                return Ok((false, None));
            }
            let roster = Trust::read(transaction, &roster, again.instance.user())?;
            let made = signed(&again.signing, transaction, |provider, signer, _| {
                let Some(mut group) = Group::load(provider, identity(&current))? else {
                    return Ok(Built::Trigger(Trigger::NoState));
                };
                if group.being_removed() {
                    return Ok(Built::Nothing);
                }
                let epoch = group.epoch();
                // A leaf made from a KeyPackage, or due (decision 3 of
                // task 10c): updated, with the removals that wait.
                let commit =
                    if group.own_leaf_from_key_package() || state::leaf_due(&current, now_ms) {
                        group.self_update(provider, signer, &roster).map(Some)
                    } else {
                        group.commit_pending_proposals(provider, signer, &roster)
                    };
                match commit {
                    Ok(Some(commit)) => Ok(Built::Commit(epoch, commit)),
                    Ok(None) | Err(MlsError::BeingRemoved) => Ok(Built::Nothing),
                    Err(error) => Err(error),
                }
            });
            let trigger = match made {
                Ok(Built::Commit(epoch, commit)) => {
                    keep(
                        transaction,
                        id,
                        CommitKind::Member,
                        &current,
                        epoch,
                        commit,
                        now_ms,
                    )?;
                    return Ok((true, None));
                }
                Ok(Built::Nothing) => return Ok((false, None)),
                Ok(Built::Trigger(trigger)) => trigger,
                Err(error) => match classify(error) {
                    MlsOutcome::Local(failure) => return Err(failure),
                    MlsOutcome::Alarm(found) => found.trigger(transaction, now_ms, None)?,
                    MlsOutcome::ClientOutdated => Trigger::ClientOutdated { from_ms: None },
                    _ => Trigger::OutOfSync,
                },
            };
            Ok::<_, Failure>((
                false,
                Some(transition(transaction, id, trigger, minor, now_ms)?),
            ))
        })
        .await?;
    if let Some((before, step)) = transitioned {
        perform(shared, id, &before, step);
    }
    Ok(built)
}

/// Sends what waits in `id`: its pending commit (sent again as the same
/// bytes until answered), else, in `Joined`, a member's commit if one is
/// needed, else the outbox.
async fn flush<I: Instance>(shared: &Arc<Shared<I>>, id: Uuid) -> Result<(), Failure> {
    if !shared.instance.is_connected() || shared.minor() < 9 {
        return Ok(());
    }
    let (current, pending) = shared
        .store
        .transaction(move |transaction| {
            Ok::<_, LocalStoreError>((
                kept::conversation(transaction, id)?,
                kept::pending_commit(transaction, id)?,
            ))
        })
        .await?;
    let Some(current) = current else {
        return Ok(());
    };
    // A Welcome waits: the rules of the inbox say what to do with it.
    let waiting = shared
        .store
        .transaction(move |transaction| welcome_waits(transaction, id))
        .await?;
    if waiting && !matches!(current.state, State::Creating) {
        shared.send(id, Input::Trigger(Trigger::Welcome));
    }
    match pending {
        Some(pending) => send_pending(shared, id, pending).await,
        None if current.state == State::Creating => create(shared, id).await,
        // An external commit to build (after a restart, or a Welcome that
        // failed), unless it waits for another epoch.
        None if matches!(current.state, State::Resyncing | State::Joining)
            && current.failed_epoch.is_none() =>
        {
            let kind = if current.state == State::Resyncing {
                CommitKind::Resync
            } else {
                CommitKind::Join
            };
            Box::pin(external_commit(shared, id, kind)).await
        }
        // A recreation whose time may have come (it checks).
        None if current.state == State::NeedsRecreation => Box::pin(recreate(shared, id)).await,
        // A report still to send.
        None if current.state == State::Unjoinable
            && matches!(
                current.report,
                kept::Report::ToSend | kept::Report::RetryAt(_)
            ) =>
        {
            apply(shared, id, Trigger::ReportDue).await
        }
        None if current.state == State::Joined => {
            if build(shared, id).await? {
                return Box::pin(flush(shared, id)).await;
            }
            send_outbox(shared, id).await
        }
        None => Ok(()),
    }
}

/// Sends the pending commit, the same bytes each time (invariant 4).
async fn send_pending<I: Instance>(
    shared: &Arc<Shared<I>>,
    id: Uuid,
    pending: PendingCommit,
) -> Result<(), Failure> {
    let (now_ms, retention) = ((shared.now)(), shared.retention.load(Ordering::Acquire));
    if retention == 0 {
        return Ok(());
    }
    // Accepted already, its number known: merged when the reading gets
    // there, never sent again (invariant 4).
    if pending.seq.is_some() {
        shared.send(id, Input::Read);
        return Ok(());
    }
    if kept::past_retention(pending.first_sent, retention, now_ms) {
        // Never sent again blindly (review of v2, minor 2): a member's
        // commit is looked for in the sequence first.
        if pending.kind == CommitKind::Member {
            shared.send(id, Input::Read);
            shared.send(id, Input::ExpirePending);
            return Ok(());
        }
        return apply(shared, id, Trigger::PendingExpired).await;
    }
    // A member's commit sent once already, its outcome unknown (no answer,
    // or a restart before the answer was written): sent again only after
    // a reading of the sequence that got to its end. The instance may have
    // taken it: found there by its hash, it is merged and never sent again
    // (row 9 of the crash points, its reading stopped short at a restart).
    if pending.kind == CommitKind::Member && pending.first_sent.is_some() {
        match catch_up(shared, id).await? {
            Reading::End => {}
            // Tried again, reading first again: never sent before a
            // reading got to its end.
            Reading::Short => {
                shared.retry(id, Retry::Commit, Input::Flush);
                return Ok(());
            }
            Reading::Stopped => return Ok(()),
        }
        let hash = pending.commit_hash;
        let still = shared
            .store
            .transaction(move |transaction| kept::pending_commit(transaction, id))
            .await?;
        if !still.is_some_and(|still| still.seq.is_none() && still.commit_hash == hash) {
            return Ok(());
        }
    }
    shared
        .store
        .transaction(move |transaction| {
            kept::pending_commit_sent(transaction, id, now_ms, retention)
        })
        .await?;
    let kind = pending.kind;
    shared
        .crash_point(CrashPoint::CommitKept(kind.into()))
        .await;
    let answer = shared
        .request(
            Priority::Write,
            ClientPayload::SubmitCommit(proto::SubmitCommit {
                conversation_id: id.as_bytes().to_vec(),
                epoch: pending.epoch,
                mls_commit: pending.commit,
                mls_welcome: pending.welcome.unwrap_or_default(),
                mls_group_info: pending.group_info,
                external: matches!(pending.kind, CommitKind::Join | CommitKind::Resync),
            }),
        )
        .await;
    let answer = match answer {
        Ok(ServerPayload::CommitAck(ack)) => {
            shared
                .crash_point(CrashPoint::CommitAccepted(kind.into()))
                .await;
            shared.answered(id, Retry::Commit);
            state::Answer::Accepted { seq: ack.seq }
        }
        Err(RequestError::Refused {
            code,
            retry_after_ms,
            ..
        }) => state::Answer::Refused {
            code: refusal(code),
            retry_after_ms,
        },
        // Never sent: the instance knows nothing of it. Sent again later
        // and later while connected (its queue full, a slow link), else at
        // the next pass (review of a8b802d..da59e63, 2).
        Err(RequestError::NotSent) => {
            shared.retry(id, Retry::Commit, Input::Flush);
            state::Answer::NotSent
        }
        Ok(_) | Err(_) => state::Answer::Unknown,
    };
    tracing::debug!(conversation = %id, ?kind, ?answer, "pending commit sent");
    #[cfg(feature = "test-faults")]
    lock(&shared.faults.commits).push(CommitSent {
        kind: kind.into(),
        hash: pending.commit_hash,
        outcome: match answer {
            state::Answer::Accepted { .. } => "accepted".to_owned(),
            state::Answer::NotSent => "not_sent".to_owned(),
            state::Answer::Unknown => "unknown".to_owned(),
            state::Answer::Refused { code, .. } => format!("{code:?}"),
        },
    });
    apply(shared, id, Trigger::CommitAnswered(answer)).await
}

/// The member's pending commit past the retention, the sequence read: if
/// it is still there (not found in the sequence), abandoned.
async fn expire_pending<I: Instance>(shared: &Arc<Shared<I>>, id: Uuid) -> Result<(), Failure> {
    let (now_ms, minor, retention) = (
        (shared.now)(),
        shared.known(),
        shared.retention.load(Ordering::Acquire),
    );
    let transitioned = shared
        .store
        .transaction(
            move |transaction| match kept::pending_commit(transaction, id)? {
                Some(pending)
                    if pending.kind == CommitKind::Member
                        && kept::past_retention(pending.first_sent, retention, now_ms) =>
                {
                    Ok::<_, Failure>(Some(transition(
                        transaction,
                        id,
                        Trigger::PendingExpired,
                        minor,
                        now_ms,
                    )?))
                }
                _ => Ok(None),
            },
        )
        .await?;
    if let Some((before, step)) = transitioned {
        perform(shared, id, &before, step);
    }
    Ok(())
}

/// What a message of the outbox comes to before it is sent.
enum Prepared {
    /// Sent with this ciphertext.
    Send(OutboxEntry),
    /// Nothing to send now.
    Wait,
}

/// Sends the outbox in order (invariant 6), one message at a time: each
/// encrypted for the current epoch and kept before it is sent, the same
/// ciphertext and id sent again until answered. Paused in any state but
/// `Joined` without a pending commit, and while the server's removals wait
/// for their commit.
async fn send_outbox<I: Instance>(shared: &Arc<Shared<I>>, id: Uuid) -> Result<(), Failure> {
    loop {
        let (now_ms, retention, minor) = (
            (shared.now)(),
            shared.retention.load(Ordering::Acquire),
            shared.known(),
        );
        if retention == 0 || !shared.instance.is_connected() {
            return Ok(());
        }
        let again = Arc::clone(shared);
        let (prepared, transitioned, retry_at) = shared
            .store
            .transaction(move |transaction| {
                let current = kept::conversation(transaction, id)?;
                let Some(current) =
                    current.filter(|current| current.state == State::Joined && !current.read_only)
                else {
                    return Ok((Prepared::Wait, None, None));
                };
                if kept::pending_commit(transaction, id)?.is_some() {
                    return Ok((Prepared::Wait, None, None));
                }
                let waiting: Vec<OutboxEntry> = kept::outbox(transaction, id)?
                    .into_iter()
                    .filter(|entry| entry.status == OutboxStatus::Waiting)
                    .collect();
                let mut next = None;
                for mut entry in waiting {
                    // Past the retention since its first send: never sent
                    // again, it may have been stored already.
                    if kept::past_retention(entry.first_sent, retention, now_ms) {
                        entry.status = OutboxStatus::Expired;
                        kept::update_outbox(transaction, &entry)?;
                        continue;
                    }
                    if let Some(at) = entry.next_attempt_at_ms
                        && at > now_ms
                    {
                        return Ok((Prepared::Wait, None, Some(at)));
                    }
                    next = Some(entry);
                    break;
                }
                let Some(mut entry) = next else {
                    return Ok((Prepared::Wait, None, None));
                };
                let encrypted = signed(&again.signing, transaction, |provider, signer, _| {
                    let Some(mut group) = Group::load(provider, identity(&current))? else {
                        return Ok(None);
                    };
                    let place = (current.generation, group.epoch());
                    if let Some((ciphertext, generation, epoch)) = &entry.ciphertext
                        && (*generation, *epoch) == place
                    {
                        return Ok(Some((ciphertext.clone(), place)));
                    }
                    let ciphertext = group.encrypt(provider, signer, &entry.body)?;
                    Ok::<_, MlsError>(Some((ciphertext, place)))
                });
                let trigger = match encrypted {
                    Ok(Some((ciphertext, (generation, epoch)))) => {
                        entry.ciphertext = Some((ciphertext, generation, epoch));
                        if entry.first_sent.is_none() {
                            entry.first_sent = Some((now_ms, retention));
                        }
                        kept::update_outbox(transaction, &entry)?;
                        return Ok((Prepared::Send(entry), None, None));
                    }
                    // The server's removals wait for their commit.
                    Err(MlsError::ProposalsPending) => {
                        return Ok((Prepared::Wait, None, None));
                    }
                    Ok(None) => Trigger::NoState,
                    Err(error) => match classify(error) {
                        MlsOutcome::Local(failure) => return Err(failure),
                        MlsOutcome::Alarm(found) => found.trigger(transaction, now_ms, None)?,
                        MlsOutcome::ClientOutdated => Trigger::ClientOutdated { from_ms: None },
                        _ => Trigger::OutOfSync,
                    },
                };
                Ok::<_, Failure>((
                    Prepared::Wait,
                    Some(transition(transaction, id, trigger, minor, now_ms)?),
                    None,
                ))
            })
            .await?;
        if let Some((before, step)) = transitioned {
            perform(shared, id, &before, step);
            return Ok(());
        }
        let entry = match prepared {
            Prepared::Send(entry) => entry,
            Prepared::Wait => {
                if let Some(at) = retry_at {
                    later(
                        shared,
                        id,
                        Input::Flush,
                        Duration::from_millis(at.saturating_sub(now_ms)),
                    );
                }
                return Ok(());
            }
        };
        shared.tell(SyncEvent::Conversation(id));
        shared.crash_point(CrashPoint::MessageKept).await;
        let Some((ciphertext, _, _)) = entry.ciphertext.clone() else {
            return Ok(());
        };
        #[cfg(feature = "test-faults")]
        let ciphertext_hash = tavern_crypto::token::hash(&ciphertext);
        let answer = shared
            .request(
                Priority::Write,
                ClientPayload::SendMessage(proto::SendMessage {
                    conversation_id: id.as_bytes().to_vec(),
                    client_message_id: entry.client_message_id.as_bytes().to_vec(),
                    mls_message: ciphertext,
                }),
            )
            .await;
        #[cfg(feature = "test-faults")]
        lock(&shared.faults.messages).push(MessageSent {
            client_message_id: entry.client_message_id,
            ciphertext_hash,
            outcome: match &answer {
                Ok(ServerPayload::SendMessageAck(ack)) => format!("accepted {}", ack.seq),
                Err(RequestError::Refused { code, .. }) => format!("{code:?}"),
                Err(RequestError::NotSent) => "not_sent".to_owned(),
                Ok(_) | Err(_) => "unknown".to_owned(),
            },
        });
        if !sent(shared, id, entry, answer, now_ms).await? {
            return Ok(());
        }
    }
}

/// What the answer to a message means (decision 3); returns whether the
/// next one may be sent now.
async fn sent<I: Instance>(
    shared: &Arc<Shared<I>>,
    id: Uuid,
    mut entry: OutboxEntry,
    answer: Result<ServerPayload, RequestError>,
    now_ms: u64,
) -> Result<bool, Failure> {
    use proto::ErrorCode as E;
    let device = shared.device;
    if matches!(
        answer,
        Ok(ServerPayload::SendMessageAck(_)) | Err(RequestError::Refused { .. })
    ) {
        shared.answered(id, Retry::Send);
    }
    match answer {
        Ok(ServerPayload::SendMessageAck(ack)) => {
            shared.crash_point(CrashPoint::MessageAccepted).await;
            let local = entry.id;
            let (now_ms, minor) = ((shared.now)(), shared.known());
            let me = shared.instance.user();
            let sent = shared
                .store
                .transaction(move |transaction| {
                    // Found in the sequence meanwhile, it is there already
                    // (and counted then).
                    if kept::outbox_entry(transaction, local)?.is_none() {
                        return Ok(None);
                    }
                    kept::deliver_outbox(
                        transaction,
                        local,
                        ack.seq,
                        device,
                        me,
                        ack.server_time_ms,
                    )?;
                    // Counted for the leaf's update (decision 3).
                    Ok::<_, Failure>(Some(transition(
                        transaction,
                        id,
                        Trigger::MessageSent,
                        minor,
                        now_ms,
                    )?))
                })
                .await?;
            if let Some((before, step)) = sent {
                perform(shared, id, &before, step);
            }
            shared.tell(SyncEvent::Conversation(id));
            Ok(true)
        }
        Err(RequestError::Refused { code, .. }) => match code {
            // Definitive: failed at once.
            E::InvalidArgument | E::PayloadTooLarge => {
                entry.status = OutboxStatus::Failed;
                entry.failure = Some(kept::OutboxFailure::RefusedPermanently);
                update(shared, entry).await?;
                shared.tell(SyncEvent::Conversation(id));
                Ok(true)
            }
            // Of state: nothing counted. The sequence read at once, so that
            // the message is encrypted again for the new epoch before any
            // other try sends the old ciphertext again.
            E::StaleEpoch => {
                if catch_up(shared, id).await? == Reading::Short {
                    shared.retry(id, Retry::Read, Input::Read);
                    return Ok(false);
                }
                Ok(true)
            }
            E::RemovalPending => {
                shared.send(id, Input::Read);
                shared.send(id, Input::Trigger(Trigger::CommitNeeded));
                Ok(false)
            }
            E::NotAMember => {
                apply(shared, id, Trigger::NotAMember).await?;
                Ok(false)
            }
            E::GroupRecreationRequired => {
                apply(shared, id, Trigger::Recreate).await?;
                Ok(false)
            }
            E::NotFriends | E::Blocked => {
                let again = Arc::clone(shared);
                spawn(shared, async move {
                    list(&again).await;
                });
                Ok(false)
            }
            // Transient: counted; failed at the third.
            _ => {
                entry.failures = entry.failures.saturating_add(1);
                if entry.failures >= SEND_FAILURES {
                    entry.status = OutboxStatus::Failed;
                    entry.failure = Some(kept::OutboxFailure::FailedTransient);
                    entry.next_attempt_at_ms = None;
                } else {
                    let wait = backoff(entry.failures);
                    entry.next_attempt_at_ms = Some(
                        now_ms.saturating_add(u64::try_from(wait.as_millis()).unwrap_or(u64::MAX)),
                    );
                    later(shared, id, Input::Flush, wait);
                }
                update(shared, entry).await?;
                shared.tell(SyncEvent::Conversation(id));
                Ok(false)
            }
        },
        // Never sent: nothing spent. Sent without an answer: the same id
        // and bytes again, nothing counted; the instance keeps one. Either
        // way later and later while connected, else at the next pass
        // (review of a8b802d..da59e63, 2 and minor 6).
        Err(RequestError::NotSent) | Ok(_) | Err(_) => {
            shared.retry(id, Retry::Send, Input::Flush);
            Ok(false)
        }
    }
}

async fn update<I: Instance>(shared: &Arc<Shared<I>>, entry: OutboxEntry) -> Result<(), Failure> {
    Ok(shared
        .store
        .transaction(move |transaction| kept::update_outbox(transaction, &entry))
        .await?)
}

/// What processing a Welcome came to, in its transaction.
enum Welcomed {
    /// Joined.
    Joined { last_resort_used: bool },
    /// Dropped, the storage untouched (an older generation, or the one
    /// joined; another conversation's; unreadable).
    Dropped,
    /// Waits for an outcome (its own creation, an external commit).
    Waits,
}

/// Why processing a Welcome failed: rolled back whole.
enum JoinFailure {
    Local(Failure),
    Refused(MlsError),
}

impl From<LocalStoreError> for JoinFailure {
    fn from(error: LocalStoreError) -> Self {
        Self::Local(Failure::Store(error))
    }
}

impl From<Failure> for JoinFailure {
    fn from(failure: Failure) -> Self {
        Self::Local(failure)
    }
}

/// Processes the Welcomes of `id` waiting in the inbox, by the rules of the
/// inbox (review of v2, d; review of a19dd6d..a8b802d, 5): (a) the group it
/// is for read before anything is deleted, in a transaction rolled back
/// (OpenMLS spends a one-time KeyPackage's key reading it); (b) the
/// generation joined or an older one, or another conversation's: dropped,
/// the storage untouched; (c) a later one, or the same in a state that
/// waits for it: the earlier local group deleted, the Welcome staged and
/// the group made in one transaction with the transition (the cursor is
/// its `joined_seq`), rolled back whole on any failure; (d) the group
/// joined must be the one read first.
async fn join_by_welcome<I: Instance>(shared: &Arc<Shared<I>>, id: Uuid) -> Result<(), Failure> {
    // An instance too old: its Welcomes have no `joined_seq`. They wait in
    // the inbox for it to be updated, never joined in a degraded mode
    // (final review of 10b, minor 2).
    if shared.minor() < 9 {
        return Ok(());
    }
    let members = lock(&shared.members).get(&id).cloned().unwrap_or_default();
    // Tried again with `Flush`, which hands a waiting Welcome to the rules
    // of the inbox.
    let Some(roster) = shared
        .keys_or_retry(id, &members, Retry::Commit, Input::Flush)
        .await
    else {
        return Ok(());
    };
    let Some(sender) = shared.external_sender(id, Input::Flush).await else {
        return Ok(());
    };
    let waiting: Vec<kept::InboxEntry> = shared
        .store
        .transaction(move |transaction| {
            Ok::<_, LocalStoreError>(
                kept::waiting_welcomes(transaction)?
                    .into_iter()
                    .filter(|welcome| welcome.conversation == id)
                    .collect(),
            )
        })
        .await?;
    for welcome in waiting {
        let Some(payload) = welcome.payload.clone() else {
            continue;
        };
        let read = payload.clone();
        let peeked = shared
            .store
            .run(move |connection| {
                let transaction = connection
                    .transaction()
                    .map_err(|error| LocalStoreError::Database(error.to_string()))?;
                let identity = {
                    let provider = Provider::new(SqlStorage::new(&transaction));
                    Group::welcome_identity(&provider, &read)
                };
                // Rolled back: the KeyPackage's key is still there.
                transaction
                    .rollback()
                    .map_err(|error| LocalStoreError::Database(error.to_string()))?;
                Ok(identity)
            })
            .await?;
        let peeked = match peeked {
            Ok(identity) if identity.conversation_id == *id.as_bytes() => Some(identity),
            Ok(_) => None,
            Err(error) => match classify(error) {
                MlsOutcome::Local(failure) => return Err(failure),
                _ => None,
            },
        };
        // The Welcome of a later generation (task 10c, rule G): the old
        // group's sequence is read to its end first, so that nothing sent
        // before the recreation is passed over; it waits meanwhile.
        if let Some(identity) = peeked {
            let current = conversation(shared, id, (shared.now)()).await?;
            if u64::from(identity.generation) > current.generation
                && matches!(
                    current.state,
                    State::Joined
                        | State::BeingRemoved { .. }
                        | State::NeedsRecreation
                        | State::Broken(kept::BrokenCause::ResyncBounds)
                )
                && read_to_end(shared, id, &|| Input::JoinByWelcome).await? != OldSequence::Read
            {
                return Ok(());
            }
        }
        let (members, roster) = (members.clone(), roster.clone());
        let me = shared.instance.user();
        let listed_group = lock(&shared.listed)
            .get(&id)
            .is_some_and(|listed| listed.group.is_some());
        let (now_ms, minor, welcome_id, joined_seq, received_at_ms) = (
            (shared.now)(),
            shared.known(),
            welcome.welcome_id,
            welcome.joined_seq,
            welcome.received_at_ms,
        );
        let outcome = shared
            .store
            .transaction(move |transaction| {
                let current = kept::conversation(transaction, id)?
                    .unwrap_or_else(|| Conversation::new(id, State::NoGroup, now_ms));
                let pending = kept::pending_commit(transaction, id)?;
                match current.state {
                    State::Creating => return Ok((Welcomed::Waits, None)),
                    State::Resyncing | State::Joining if pending.is_some() => {
                        return Ok((Welcomed::Waits, None));
                    }
                    _ => {}
                }
                let drop_it = |transaction: &rusqlite::Transaction<'_>| {
                    kept::settle_welcome(transaction, welcome_id)?;
                    Ok::<_, JoinFailure>((Welcomed::Dropped, None))
                };
                let Some(identity) = peeked else {
                    // Unreadable, or another conversation's: dropped. A
                    // device that counts on it resyncs (review of
                    // a8b802d..da59e63, minor 2).
                    if current.state == State::AwaitingWelcome
                        || (current.state == State::NoGroup && listed_group)
                    {
                        kept::settle_welcome(transaction, welcome_id)?;
                        let failed =
                            transition(transaction, id, Trigger::WelcomeFailed, minor, now_ms)?;
                        return Ok((Welcomed::Dropped, Some(failed)));
                    }
                    return drop_it(transaction);
                };
                let generation = u64::from(identity.generation);
                // The generation joined is dropped too while the device reads
                // up to its removal: its group is still the one it reads
                // with (review of a8b802d..da59e63, minor 3).
                // A generation up to the one at which the user kept the
                // pinned keys is never joined again (task 11; review of plan
                // v2, Im5): its group holds the key the user refused.
                if current.state == State::Broken(kept::BrokenCause::Alarm)
                    || current
                        .recreate_pinned
                        .is_some_and(|kept| generation <= kept)
                    || generation < current.generation
                    || (generation == current.generation
                        && matches!(current.state, State::Joined | State::BeingRemoved { .. }))
                {
                    return drop_it(transaction);
                }
                let provider = Provider::new(SqlStorage::new(transaction));
                for earlier in [current.generation, generation] {
                    let earlier = GroupIdentity {
                        conversation_id: *id.as_bytes(),
                        generation: u32::try_from(earlier).unwrap_or(u32::MAX),
                    };
                    match Group::load(&provider, earlier) {
                        Ok(Some(group)) => group.delete(&provider).map_err(JoinFailure::Refused)?,
                        Ok(None) => {}
                        Err(error) => return Err(JoinFailure::Refused(error)),
                    }
                }
                let expected = ExpectedGroup {
                    identity,
                    participants: &members.0,
                };
                // Every leaf checked against the pins as they are now, and
                // the devices pinned with the join (task 11).
                let trust = Trust::read(transaction, &roster, me)?;
                let joined = Group::join(&provider, &payload, &expected, &trust, &sender)
                    .map_err(JoinFailure::Refused)?;
                if joined.group.identity().map_err(JoinFailure::Refused)? != identity {
                    return Err(JoinFailure::Refused(MlsError::UnexpectedGroup));
                }
                pin_group_devices(transaction, &joined.group, now_ms)?;
                kept::settle_welcome(transaction, welcome_id)?;
                let transitioned = transition(
                    transaction,
                    id,
                    Trigger::WelcomeJoined {
                        joined_seq,
                        generation,
                    },
                    minor,
                    now_ms,
                )?;
                Ok((
                    Welcomed::Joined {
                        last_resort_used: joined.last_resort_used,
                    },
                    Some(transitioned),
                ))
            })
            .await;
        match outcome {
            Ok((Welcomed::Joined { last_resort_used }, transitioned)) => {
                shared.crash_point(CrashPoint::WelcomeJoined).await;
                if last_resort_used {
                    shared.instance.upkeep_key_packages();
                }
                if let Some((before, step)) = transitioned {
                    perform(shared, id, &before, step);
                }
                shared.acks.notify_one();
            }
            Ok((Welcomed::Dropped, transitioned)) => {
                if let Some((before, step)) = transitioned {
                    perform(shared, id, &before, step);
                }
                shared.acks.notify_one();
            }
            Ok((Welcomed::Waits, _)) => return Ok(()),
            Err(JoinFailure::Local(failure)) => return Err(failure),
            // Refused: dropped, and the state says what follows.
            Err(JoinFailure::Refused(error)) => {
                let outcome = classify(error);
                let outdated = matches!(outcome, MlsOutcome::ClientOutdated);
                let found = match outcome {
                    MlsOutcome::Local(failure) => return Err(failure),
                    MlsOutcome::Alarm(found) => Some(found),
                    _ => None,
                };
                // A device of a later client in the group (issue #13): the
                // Welcome kept in the inbox, tried again at each pass and
                // once the client is updated; the messages after it wait on
                // the instance for the retention from its arrival.
                let (now_ms, minor) = ((shared.now)(), shared.known());
                let (before, step) = shared
                    .store
                    .transaction(move |transaction| {
                        let trigger = match found {
                            _ if outdated => Trigger::ClientOutdated {
                                from_ms: Some(received_at_ms),
                            },
                            Some(found) => found.trigger(transaction, now_ms, None)?,
                            None => Trigger::WelcomeFailed,
                        };
                        if !outdated {
                            kept::settle_welcome(transaction, welcome_id)?;
                        }
                        transition(transaction, id, trigger, minor, now_ms)
                    })
                    .await?;
                perform(shared, id, &before, step);
                shared.acks.notify_one();
            }
        }
    }
    Ok(())
}

/// An external commit (`Resyncing` or `Joining`, as the same device): the
/// GroupInfo the instance keeps, the earlier local state of the group
/// deleted in the transaction that builds and keeps the commit (review of
/// v2, f), then sent; its epoch counts the tries (3 per epoch).
async fn external_commit<I: Instance>(
    shared: &Arc<Shared<I>>,
    id: Uuid,
    kind: CommitKind,
) -> Result<(), Failure> {
    let wanted = if kind == CommitKind::Resync {
        State::Resyncing
    } else {
        State::Joining
    };
    let current = conversation(shared, id, (shared.now)()).await?;
    if current.state != wanted
        || current.failed_epoch.is_some()
        || shared.minor() < 9
        || !shared.instance.is_connected()
    {
        return Ok(());
    }
    let answer = shared
        .request(
            Priority::Write,
            ClientPayload::FetchGroupInfo(proto::FetchGroupInfo {
                conversation_id: id.as_bytes().to_vec(),
            }),
        )
        .await;
    let group_info = match answer {
        Ok(ServerPayload::GroupInfo(group_info)) => group_info,
        Err(RequestError::Refused {
            code,
            retry_after_ms,
            ..
        }) => match code {
            proto::ErrorCode::RateLimited | proto::ErrorCode::Internal => {
                let wait = Duration::from_millis(u64::from(retry_after_ms)).max(RETRY);
                later(shared, id, Input::External(kind), wait);
                return Ok(());
            }
            code => {
                return apply(
                    shared,
                    id,
                    Trigger::CommitAnswered(state::Answer::Refused {
                        code: refusal(code),
                        retry_after_ms,
                    }),
                )
                .await;
            }
        },
        // Not sent, or no answer: tried again later and later while
        // connected, else at the next pass.
        Err(RequestError::NotSent) | Ok(_) | Err(_) => {
            shared.retry(id, Retry::Commit, Input::External(kind));
            return Ok(());
        }
    };
    // A GroupInfo of a generation up to the one at which the user kept the
    // pinned keys (task 11; review of plan v2, Im5): never joined; the list
    // decides (a later generation, or the recreation with the pinned keys).
    let of = tavern_crypto::mls::group_info_group(&group_info.mls_group_info)
        .ok()
        .filter(|of| of.conversation_id == *id.as_bytes());
    if let (Some(kept), Some(of)) = (current.recreate_pinned, of)
        && u64::from(of.generation) <= kept
    {
        return apply(
            shared,
            id,
            Trigger::KeptGeneration {
                epoch: group_info.epoch,
            },
        )
        .await;
    }
    // A GroupInfo of a later generation (task 10c, I8): the device enters it
    // first, then the external commit is built at it, never refused as of
    // another group.
    if let Some(of) = of
        && u64::from(of.generation) > current.generation
    {
        return apply(
            shared,
            id,
            Trigger::LaterGroupInfo {
                generation: u64::from(of.generation),
            },
        )
        .await;
    }
    let members = lock(&shared.members).get(&id).cloned().unwrap_or_default();
    let Some(roster) = shared
        .keys_or_retry(id, &members, Retry::Commit, Input::External(kind))
        .await
    else {
        return Ok(());
    };
    let Some(sender) = shared.external_sender(id, Input::External(kind)).await else {
        return Ok(());
    };
    let (again, now_ms, minor) = (Arc::clone(shared), (shared.now)(), shared.known());
    let (built, transitioned) = shared
        .store
        .transaction(move |transaction| {
            let Some(current) = kept::conversation(transaction, id)? else {
                return Ok((false, None));
            };
            if current.state != wanted || kept::pending_commit(transaction, id)?.is_some() {
                return Ok((false, None));
            }
            // Every leaf checked against the pins as they are now (task 11).
            let trust = Trust::read(transaction, &roster, again.instance.user())?;
            let made = signed(
                &again.signing,
                transaction,
                |provider, signer, credential| {
                    // The earlier state of the group, deleted in this very
                    // transaction (review of v2, f).
                    if let Some(earlier) = Group::load(provider, identity(&current))? {
                        earlier.delete(provider)?;
                    }
                    Group::join_by_external_commit(
                        provider,
                        signer,
                        credential,
                        &group_info.mls_group_info,
                        &expected(&current, &members),
                        &trust,
                        &sender,
                    )
                },
            );
            let trigger = match made {
                Ok((group, commit, _)) => {
                    // The devices of the group it joins, pinned (task 11).
                    pin_group_devices(transaction, &group, now_ms)?;
                    #[cfg(feature = "test-faults")]
                    let commit = corrupted(&again.faults, commit);
                    // Its epoch, kept with it, counts the tries.
                    keep(
                        transaction,
                        id,
                        kind,
                        &current,
                        group_info.epoch,
                        commit,
                        now_ms,
                    )?;
                    return Ok((true, None));
                }
                Err(error) => match classify(error) {
                    MlsOutcome::Local(failure) => return Err(failure),
                    MlsOutcome::Alarm(found) => found.trigger(transaction, now_ms, None)?,
                    // A device of a later client in the group (issue #13):
                    // tried again at each pass.
                    MlsOutcome::ClientOutdated => Trigger::ClientOutdated { from_ms: None },
                    // A group it cannot join (a leaf outlived its
                    // KeyPackage, or a GroupInfo refused): unjoinable.
                    _ => Trigger::JoinExpired,
                },
            };
            Ok::<_, Failure>((
                false,
                Some(transition(transaction, id, trigger, minor, now_ms)?),
            ))
        })
        .await?;
    if let Some((before, step)) = transitioned {
        perform(shared, id, &before, step);
    }
    if built {
        Box::pin(flush(shared, id)).await?;
    }
    Ok(())
}

/// Tests: `commit` with its last byte changed, if the fault is set.
#[cfg(feature = "test-faults")]
fn corrupted(faults: &Faults, mut commit: Commit) -> Commit {
    if faults.corrupt_external.swap(false, Ordering::AcqRel)
        && let Some(last) = commit.commit.last_mut()
    {
        *last ^= 0x01;
    }
    commit
}

/// `ReportUnjoinable`, to an instance of gateway minor 8 or more: its
/// answer to the transition table (one send, one more on `RATE_LIMITED`).
async fn report<I: Instance>(shared: &Arc<Shared<I>>, id: Uuid) -> Result<(), Failure> {
    if shared.minor() < 8 {
        return Ok(());
    }
    shared.crash_point(CrashPoint::ReportMarked).await;
    let answer = shared
        .request(
            Priority::Write,
            ClientPayload::ReportUnjoinable(proto::ReportUnjoinable {
                conversation_id: id.as_bytes().to_vec(),
            }),
        )
        .await;
    let answer = match answer {
        Ok(ServerPayload::Ack(_)) => state::Answer::Accepted { seq: 0 },
        Err(RequestError::Refused {
            code,
            retry_after_ms,
            ..
        }) => state::Answer::Refused {
            code: refusal(code),
            retry_after_ms,
        },
        Err(RequestError::NotSent) => {
            shared.retry(id, Retry::Report, Input::Trigger(Trigger::ReportDue));
            state::Answer::NotSent
        }
        Ok(_) | Err(_) => state::Answer::Unknown,
    };
    if answer != state::Answer::NotSent {
        shared.answered(id, Retry::Report);
    }
    apply(shared, id, Trigger::Reported(answer)).await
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
    // Welcomes dropped at this connection: once every Welcome kept is
    // acknowledged (its row gone), the connection is replayed, once, so
    // that `Ready` gives the others (final review of 10b).
    if shared.instance.welcomes_dropped()
        && shared.instance.is_connected()
        && shared
            .store
            .transaction(|transaction| kept::unacknowledged_welcomes(transaction))
            .await?
            .is_empty()
        && !shared.welcomes_replay_asked.swap(true, Ordering::AcqRel)
    {
        tracing::warn!("the Welcomes kept acknowledged: the connection is replayed");
        if !shared.instance.replay() {
            shared.welcomes_replay_asked.store(false, Ordering::Release);
            let again = Arc::clone(shared);
            spawn(shared, async move {
                tokio::time::sleep(RETRY).await;
                again.acks.notify_one();
            });
        }
    }
    Ok(())
}

#[cfg(test)]
#[path = "engine_tests.rs"]
mod engine_tests;

#[cfg(test)]
#[path = "send_tests.rs"]
mod send_tests;

#[cfg(test)]
#[path = "decision_tests.rs"]
mod decision_tests;
#[cfg(test)]
#[path = "join_tests.rs"]
mod join_tests;
#[cfg(test)]
#[path = "trust_tests.rs"]
mod trust_tests;

#[cfg(test)]
#[path = "recreate_tests.rs"]
mod recreate_tests;

#[cfg(test)]
#[path = "restore_tests.rs"]
mod restore_tests;

#[cfg(test)]
#[path = "screens_tests.rs"]
mod screens_tests;
