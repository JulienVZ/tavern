// SPDX-License-Identifier: AGPL-3.0-or-later

//! The engine on the real instance (ADR 0019, task 10b, commit 6a): the
//! gateway's requests and state, the list of conversations, the identity
//! keys this device trusts, the claim of KeyPackages and their upkeep; and
//! what the application sees of it, [`SyncEngine`].

use std::sync::Arc;

use tavern_crypto::identity::{IdentityPublicKey, PUBLIC_KEY_LEN};
use tavern_crypto::mls::ClaimedKeyPackage;
use tavern_crypto::mls::safety_number::{self, Party};
use tavern_protocol::gateway::v1::client_frame::Payload as ClientPayload;
use tavern_protocol::gateway::v1::server_frame::Payload as ServerPayload;
use tavern_protocol::rest;
use tokio::sync::OnceCell;
use uuid::Uuid;

use super::screens::{
    Kept, MAX_TEXT_BYTES, OutboxAction, Window, listed, outgoing_status, text_fits,
};
use super::{Engine, Instance, Trust, TrustedKeys};
use crate::account::{Client, now_ms};
use crate::error::ClientError;
use crate::error::MessageRefusal;
use crate::error::TrustRefusal;
use crate::gateway::{Gateway, RequestError};
use crate::local::sync::{
    self as kept, AlarmCause, BrokenCause, MessageKind, MessageRow, OutboxFailure, Page, State,
};

/// The connection whose instance generation the client checked last (task
/// 10c, C): the transmitter sets it once that check passed, before it hands
/// `Connected` on.
#[derive(Debug, Default)]
pub(crate) struct Checked(std::sync::atomic::AtomicU64);

impl Checked {
    /// The connection numbered `connection` passed the check.
    pub(crate) fn passed(&self, connection: u64) {
        self.0
            .store(connection, std::sync::atomic::Ordering::Release);
    }

    /// Whether the connection up now, numbered `connection`, may be used:
    /// up, and checked (review of 361a116..c5b2ee7, minor 1: nothing goes to
    /// an instance gone back while a reconnection is checked).
    fn allows(&self, up: bool, connection: u64) -> bool {
        up && self.0.load(std::sync::atomic::Ordering::Acquire) == connection
    }
}

/// The instance, as the engine of a signed-in device uses it.
pub(crate) struct Live {
    client: Client,
    gateway: Gateway,
    checked: Arc<Checked>,
    external_sender: OnceCell<[u8; PUBLIC_KEY_LEN]>,
    /// Set when a Welcome was dropped since the connection began.
    welcomes_dropped: Arc<std::sync::atomic::AtomicBool>,
}

impl Live {
    pub(crate) fn new(
        client: Client,
        gateway: Gateway,
        checked: Arc<Checked>,
        welcomes_dropped: Arc<std::sync::atomic::AtomicBool>,
    ) -> Self {
        Self {
            client,
            gateway,
            checked,
            external_sender: OnceCell::new(),
            welcomes_dropped,
        }
    }
}

impl Instance for Live {
    fn is_connected(&self) -> bool {
        self.checked
            .allows(self.gateway.is_connected(), self.gateway.connection())
    }

    async fn request(&self, payload: ClientPayload) -> Result<ServerPayload, RequestError> {
        if !self.is_connected() {
            return Err(RequestError::NotSent);
        }
        self.gateway.request(payload).await
    }

    async fn conversations(&self) -> Result<Vec<rest::Conversation>, ClientError> {
        Ok(self.client.conversations().await?.conversations)
    }

    async fn create_dm(&self, user: Uuid) -> Result<rest::Conversation, ClientError> {
        self.client.create_dm(user).await
    }

    async fn identity_keys(&self, users: Vec<Uuid>) -> Result<TrustedKeys, ClientError> {
        trusted_identity_keys(&self.client, &users).await
    }

    fn replay(&self) -> bool {
        self.gateway.reconnect()
    }

    fn welcomes_dropped(&self) -> bool {
        self.welcomes_dropped
            .load(std::sync::atomic::Ordering::Acquire)
    }

    async fn claim_key_packages(
        &self,
        user: Uuid,
        roster: Trust,
    ) -> Result<Vec<ClaimedKeyPackage>, ClientError> {
        // Each package is checked under the identity key this device trusts
        // for its user, for the device the instance named, its lifetime
        // valid and not too long (`key_package::validate_claimed`), each on
        // its own: one that is merely invalid is left out (its device joins
        // later by external commit), one whose identity does not verify
        // fails the claim (an alarm).
        self.client.claim_key_packages(user, &roster).await
    }

    fn upkeep_key_packages(&self) {
        // The upkeep of task 10a, with a new last-resort KeyPackage: the
        // one the Welcome used is deleted.
        let client = self.client.clone();
        tokio::spawn(async move {
            if let Err(error) = client.maintain_key_packages(true).await {
                tracing::warn!(%error, "cannot keep the KeyPackages up");
            }
        });
    }

    fn user(&self) -> Uuid {
        self.client.user_id()
    }

    async fn own_devices(&self) -> Result<Vec<rest::DeviceInfo>, ClientError> {
        Ok(self.client.devices().await?.devices)
    }

    async fn external_sender(&self) -> Result<[u8; PUBLIC_KEY_LEN], ClientError> {
        self.external_sender
            .get_or_try_init(|| async {
                let version = crate::instance::fetch_version(self.client.instance_url()).await?;
                <[u8; PUBLIC_KEY_LEN]>::try_from(version.mls_external_sender_key.as_slice())
                    .map_err(|_| ClientError::UntrustedKeyMaterial)
            })
            .await
            .copied()
    }
}

/// The identity keys this device trusts for `users` (ADR 0019, section 10),
/// those pinned in its store. What the instance serves is read each time
/// (this account's own key from `me`, the friends' from the friend list)
/// and recorded (task 11): a user not pinned yet is pinned on first use; a
/// pinned key is never replaced, and one served differently is recorded as
/// a change, once (an alarm at its insertion, review of plan v2, Im2). For
/// this account's own key, a key served differently raises the alarm of the
/// account instead, never one of a conversation (Cr1). A user neither
/// pinned nor served (no longer a friend) has no key: unavailable, never an
/// alarm (review of 10b, minor 3).
pub(crate) async fn trusted_identity_keys(
    client: &Client,
    users: &[Uuid],
) -> Result<TrustedKeys, ClientError> {
    let store = client.local_store();
    let me = client.user_id();
    let mut served: Vec<(Uuid, Vec<u8>)> = Vec::new();
    if users.contains(&me) {
        served.push((me, client.me().await?.identity_key.0));
    }
    if users.iter().any(|user| *user != me) {
        for friend in client.friends().await?.friends {
            if users.contains(&friend.user_id) {
                served.push((friend.user_id, friend.identity_key.0));
            }
        }
    }
    let (now, wanted) = (now_ms(), users.to_vec());
    store
        .transaction(move |transaction| record_served(transaction, &served, &wanted, me, now))
        .await
        .map_err(Into::into)
}

/// Records what the instance serves (`served`), in one transaction, and
/// gives the keys this device trusts for `wanted` (task 11, I and S).
pub(crate) fn record_served(
    transaction: &rusqlite::Connection,
    served: &[(Uuid, Vec<u8>)],
    wanted: &[Uuid],
    me: Uuid,
    now: u64,
) -> Result<TrustedKeys, crate::local::LocalStoreError> {
    let mut trusted = TrustedKeys::default();
    for (user, key) in served {
        let seen = kept::see_identity_key(transaction, *user, key, now)?;
        if *user == me {
            // Its own key served differently: the alarm of the
            // account, raised once while open (task 11, S).
            if seen.inserted || seen.pending {
                trusted.account_alarm = true;
                kept::record_alarm(
                    transaction,
                    None,
                    &kept::AlarmRecord {
                        cause: kept::AlarmCause::OwnIdentityChanged,
                        device: None,
                        user: Some(me),
                        at_ms: now,
                        lifted: false,
                    },
                )?;
            }
            continue;
        }
        if seen.inserted {
            trusted.changed.push(*user);
        }
        if seen.pending {
            trusted.pending.push(*user);
        }
        if seen.restored {
            trusted.restored.push(*user);
        }
    }
    for (user, key) in kept::pinned_identity_keys(transaction, wanted)? {
        if let Ok(key) = IdentityPublicKey::from_bytes(&key) {
            trusted.keys.0.insert(*user.as_bytes(), key);
        }
    }
    Ok(trusted)
}

/// Messaging on this device: the sync engine, which owns the gateway
/// (ADR 0019, task 10b). Started by [`Client::start_sync`]. Stop it with
/// [`SyncEngine::stop`] before the local store closes (signing out), before
/// erasing the device, and when the session ended.
///
/// A clone is another handle on the same engine (task 12: the shell takes
/// one and releases its session before any network wait); stopping one
/// stops the engine.
#[derive(Clone)]
pub struct SyncEngine {
    engine: Engine<Live>,
    live: Arc<Live>,
}

/// Where a conversation stands on this device.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConversationState {
    /// No group yet: one of its devices creates it.
    NoGroup,
    /// This device's creation of the group waits for its outcome.
    Creating,
    /// This device is in the group; its Welcome is awaited.
    AwaitingWelcome,
    /// A member: it reads and sends.
    Joined,
    /// Joining again after its state was lost or found out of sync.
    Resyncing,
    /// Joining from outside the group.
    Joining,
    /// Outside the group (a read-only DM, or waiting for another epoch).
    Outside,
    /// Removed from the group, reading up to its removal.
    BeingRemoved,
    /// Neither a Welcome nor an external commit can join: waiting.
    Unjoinable,
    /// The group must be recreated.
    NeedsRecreation,
    /// A security alarm: a member or a commit broke the rules.
    BrokenByAlarm,
    /// Too many resyncs.
    BrokenByResyncs,
}

impl From<State> for ConversationState {
    fn from(state: State) -> Self {
        match state {
            State::NoGroup => Self::NoGroup,
            State::Creating => Self::Creating,
            State::AwaitingWelcome => Self::AwaitingWelcome,
            State::Joined => Self::Joined,
            State::Resyncing => Self::Resyncing,
            State::Joining => Self::Joining,
            State::Outside => Self::Outside,
            State::BeingRemoved { .. } => Self::BeingRemoved,
            State::Unjoinable => Self::Unjoinable,
            State::NeedsRecreation => Self::NeedsRecreation,
            State::Broken(BrokenCause::Alarm) => Self::BrokenByAlarm,
            State::Broken(BrokenCause::ResyncBounds) => Self::BrokenByResyncs,
        }
    }
}

/// A conversation, as this device keeps it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConversationView {
    pub conversation_id: Uuid,
    pub state: ConversationState,
    /// A DM after unfriending or a block: read only.
    pub read_only: bool,
    /// The instance runs a version too old for messaging (gateway minor
    /// below 9): read only, "instance too old".
    pub instance_too_old: bool,
    /// The group could not be created: tried again after a change of
    /// circumstances, or with [`SyncEngine::retry_creation`].
    pub creation_failed: bool,
    /// Its steps fail on this device again and again (they are still
    /// tried).
    pub stalled: bool,
    /// A participant has no identity key this device trusts (no longer a
    /// friend, never pinned): it waits, read only; never an alarm.
    pub keys_unavailable: bool,
    /// Its messages not yet in the sequence, in order.
    pub outgoing: Vec<OutgoingView>,
    /// The earlier DM of the same pair this one continues, after a
    /// restored backup: its history stays there (task 10c).
    pub continuation_of: Option<Uuid>,
    /// The DM that continues this one after a restored backup: this one is
    /// read only, what is sent in it goes there.
    pub continued_by: Option<Uuid>,
    /// A device of a later client is in the conversation (issue #13): this
    /// client must be updated; since when.
    pub client_outdated_since_ms: Option<u64>,
    /// From when the messages this client cannot read yet are lost if it
    /// is not updated: when the first was sent (or its Welcome came), plus
    /// the retention the instance announced.
    pub messages_lost_from_ms: Option<u64>,
    /// The user's retry of a conversation broken by its resyncs (task 10c,
    /// decision 4): `None`, the retry is offered; `Failed`, the recreation.
    pub resync_retry: ResyncRetryView,
    /// The user kept the pinned keys: the group is recreated with them
    /// (with `creation_failed`, the instance still serves another key).
    pub recreate_pinned: bool,
    /// Which alarm the user answered by keeping them (a changed identity
    /// key, or a changed device key): that alarm is lifted, and no longer
    /// among the open ones. `None` when unknown.
    pub recreate_cause: Option<AlarmKind>,
    /// The kinds of the alarms open in the conversation, those that only
    /// keeping the pinned key lifts first.
    pub open_alarms: Vec<AlarmKind>,
    /// Its messages the user has not read on this device.
    pub unread: u64,
    /// For a DM, the other user.
    pub peer: Option<Uuid>,
    /// Their name and handle as the friend list last showed them (display
    /// only, never trust).
    pub peer_name: Option<UserNameView>,
    /// In `Joined`, how many devices each participant has in the group.
    pub member_devices: Option<Vec<(Uuid, u32)>>,
    /// This device was added after the start of the conversation: the
    /// messages before this number are not available here (ADR 0006); 0
    /// otherwise.
    pub history_from_seq: u64,
}

impl ConversationView {
    /// The participants with no device in the group (`Joined` only).
    pub fn members_without_device(&self) -> Vec<Uuid> {
        self.member_devices
            .iter()
            .flatten()
            .filter(|(_, count)| *count == 0)
            .map(|(user, _)| *user)
            .collect()
    }
}

/// The user's retry of a conversation broken by its resyncs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ResyncRetryView {
    /// Not tried: the retry is offered.
    None,
    /// Under way (the conversation resyncs).
    Trying,
    /// It failed: the recreation is offered.
    Failed,
}

/// A user's name and handle, as the friend list last showed them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UserNameView {
    pub handle: String,
    pub display_name: String,
}

/// A conversation in the list: its view, its last row, and its unread
/// messages with those of the DMs it continues.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConversationSummary {
    pub view: ConversationView,
    pub last: Option<MessageView>,
    pub unread: u64,
}

/// A device of a user, as pinned on this device.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PinnedDeviceView {
    pub device_id: Uuid,
    pub pinned_at_ms: u64,
    /// When another key was seen for it, oldest first.
    pub changes_seen_at_ms: Vec<u64>,
}

/// An event of trust with a user, as kept on this device.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrustEventView {
    IdentityPinned,
    /// The safety numbers compared on this device (the current mark only).
    Verified,
    IdentityChangeSeen,
    IdentityChangeKept,
    DeviceChangeSeen {
        device: Uuid,
    },
    DeviceChangeKept {
        device: Uuid,
    },
    DevicePinned {
        device: Uuid,
    },
}

/// Why a message of this device failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OutgoingFailure {
    /// Refused for good by the instance: not sent again as it is.
    RefusedPermanently,
    /// Three transient failures: it may be sent again.
    FailedTransient,
}

/// Where a message of this device not yet in the sequence stands.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OutgoingStatus {
    /// Sending, or waiting to be sent.
    Sending,
    /// Waiting: the conversation does not send now (not joined, read only).
    Waiting,
    /// Not sent: refused, or three transient failures.
    Failed,
    /// Past the retention since its first send: never sent again.
    Expired,
}

/// A message of this device not yet in the sequence.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OutgoingView {
    /// Its local id: its place until the instance numbers it.
    pub local_id: i64,
    pub text: String,
    pub status: OutgoingStatus,
    pub created_at_ms: u64,
    /// Why it failed, when it did and the cause is known.
    pub failure: Option<OutgoingFailure>,
}

/// What a row of a conversation holds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MessageContent {
    Text(String),
    /// A message this device could not decrypt.
    Unreadable,
    /// Messages missed, from the row's number up to this one: a resync, a
    /// return after a removal, or a purge.
    Gap {
        until: u64,
    },
    /// The conversation's group was recreated: this device entered a later
    /// generation of it at this row's number, and messages sent before it
    /// may be missing (task 10c, decision 5).
    Generation {
        generation: u64,
        cause: Option<GenerationCause>,
        /// For a restored backup: when the backup was taken, if known.
        backup_taken_at_ms: Option<u64>,
    },
}

/// Why a conversation's group was recreated.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GenerationCause {
    /// The instance was restored from a backup.
    Restore,
    /// No member of the group could commit any more.
    DeadGroup,
    /// The user asked, for a conversation broken by its resyncs.
    UserRequest,
}

impl From<crate::local::sync::RecreationCause> for GenerationCause {
    fn from(cause: crate::local::sync::RecreationCause) -> Self {
        use crate::local::sync::RecreationCause;
        match cause {
            RecreationCause::Restore => Self::Restore,
            RecreationCause::DeadGroup => Self::DeadGroup,
            RecreationCause::UserRequest => Self::UserRequest,
        }
    }
}

/// A row of a conversation, in the order of its sequence.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MessageView {
    pub seq: u64,
    pub sender_device: Option<Uuid>,
    pub sent_at_ms: u64,
    /// The local id of this device's own message.
    pub local_id: Option<i64>,
    /// The user who sent it, from the credential the engine verified (this
    /// account for its own); `None` when unknown.
    pub sender_user: Option<Uuid>,
    pub content: MessageContent,
}

/// What an alarm is about (ADR 0019, task 11).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AlarmKind {
    /// A leaf that is not a verified device of a participant.
    Leaf,
    /// A commit that breaks Tavern's policy.
    Policy,
    /// A commit that refers to a proposal this device does not have.
    UnknownProposal,
    /// A commit the instance should have refused.
    InvalidCommit,
    /// A device seen before shows up with another key.
    DeviceChanged,
    /// A user's identity key is served differently from the one pinned, or a
    /// leaf is certified by such a key.
    IdentityChanged,
    /// This account's own identity key is served, or was pinned,
    /// differently from the account's: an alarm of the account.
    OwnIdentityChanged,
}

impl AlarmKind {
    /// Whether only keeping the pinned key lifts it.
    pub fn kept_only(self) -> bool {
        AlarmCause::from(self).kept_only()
    }
}

impl From<AlarmCause> for AlarmKind {
    fn from(cause: AlarmCause) -> Self {
        match cause {
            AlarmCause::Leaf => Self::Leaf,
            AlarmCause::Policy => Self::Policy,
            AlarmCause::UnknownProposal => Self::UnknownProposal,
            AlarmCause::InvalidCommit => Self::InvalidCommit,
            AlarmCause::DeviceChanged => Self::DeviceChanged,
            AlarmCause::IdentityChanged => Self::IdentityChanged,
            AlarmCause::OwnIdentityChanged => Self::OwnIdentityChanged,
        }
    }
}

impl From<AlarmKind> for AlarmCause {
    fn from(kind: AlarmKind) -> Self {
        match kind {
            AlarmKind::Leaf => Self::Leaf,
            AlarmKind::Policy => Self::Policy,
            AlarmKind::UnknownProposal => Self::UnknownProposal,
            AlarmKind::InvalidCommit => Self::InvalidCommit,
            AlarmKind::DeviceChanged => Self::DeviceChanged,
            AlarmKind::IdentityChanged => Self::IdentityChanged,
            AlarmKind::OwnIdentityChanged => Self::OwnIdentityChanged,
        }
    }
}

/// An alarm, as this device keeps it: never erased, lifted by the user.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AlarmView {
    pub kind: AlarmKind,
    /// The user it is about, when known.
    pub user: Option<Uuid>,
    /// The device it is about, when known.
    pub device: Option<Uuid>,
    pub at_ms: u64,
    pub lifted: bool,
}

impl From<kept::AlarmRecord> for AlarmView {
    fn from(alarm: kept::AlarmRecord) -> Self {
        Self {
            kind: alarm.cause.into(),
            user: alarm.user,
            device: alarm.device,
            at_ms: alarm.at_ms,
            lifted: alarm.lifted,
        }
    }
}

/// Where this device stands with a user's identity key (task 11, V).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrustLevel {
    /// Pinned on first use; the safety numbers were not compared.
    Unverified,
    /// The user compared the safety numbers of the pinned key on this device.
    Verified,
    /// The instance serves another key than the pinned one, not kept: an
    /// alarm; "contact the instance's administrator".
    KeyChanged,
    /// Pinned again after this device's store was reset or set aside, not
    /// verified since: "the keys were pinned again, compare the safety
    /// numbers again" (I7).
    Repinned,
}

/// A user's identity key as this device trusts it: the safety number of
/// the two keys pinned on this device, and where it stands.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UserTrustView {
    pub user_id: Uuid,
    /// 60 digits, to compare with the user's.
    pub safety_number: String,
    /// What a QR code of the two keys holds (shown, not scanned, issue #19).
    pub qr_payload: Vec<u8>,
    pub level: TrustLevel,
}

/// Where this device stands with `user`'s key (task 11, V; review of plan
/// v2, Cr1): waiting on a change first; verified when the key marked is the
/// one pinned; pinned again after a reset of the store and not verified
/// since; else not verified.
pub(crate) fn trust_level(theirs: &kept::UserTrust, reset_at: Option<u64>) -> TrustLevel {
    if theirs.pending {
        TrustLevel::KeyChanged
    } else if theirs.verified.as_ref() == Some(&theirs.pinned) {
        TrustLevel::Verified
    } else if reset_at.is_some_and(|reset_at| theirs.pinned_at_ms >= reset_at) {
        TrustLevel::Repinned
    } else {
        TrustLevel::Unverified
    }
}

fn user_trust_view(
    me: Uuid,
    mine: &kept::UserTrust,
    user: Uuid,
    theirs: &kept::UserTrust,
    reset_at: Option<u64>,
) -> Result<UserTrustView, ClientError> {
    let key = |trust: &kept::UserTrust| {
        IdentityPublicKey::from_bytes(&trust.pinned).map_err(|_| ClientError::UntrustedKeyMaterial)
    };
    let (my_key, their_key) = (key(mine)?, key(theirs)?);
    let parties = (
        Party {
            user_id: me.as_bytes(),
            identity_key: &my_key,
        },
        Party {
            user_id: user.as_bytes(),
            identity_key: &their_key,
        },
    );
    Ok(UserTrustView {
        user_id: user,
        safety_number: safety_number::safety_number(parties.0, parties.1)
            .digits()
            .to_owned(),
        qr_payload: safety_number::qr_payload(parties.0, parties.1).to_vec(),
        level: trust_level(theirs, reset_at),
    })
}

fn text(body: &[u8]) -> String {
    String::from_utf8_lossy(body).into_owned()
}

fn message_view(row: MessageRow) -> MessageView {
    MessageView {
        seq: row.seq,
        sender_device: row.sender_device,
        sent_at_ms: row.sent_at_ms,
        local_id: row.outbox_id,
        sender_user: row.sender_user,
        content: match row.kind {
            MessageKind::Text(body) => MessageContent::Text(text(&body)),
            MessageKind::Unreadable => MessageContent::Unreadable,
            MessageKind::Gap { until } => MessageContent::Gap { until },
            MessageKind::Generation {
                generation,
                cause,
                backup_taken_at_ms,
            } => MessageContent::Generation {
                generation,
                cause: cause.map(GenerationCause::from),
                backup_taken_at_ms,
            },
        },
    }
}

impl SyncEngine {
    pub(crate) fn new(engine: Engine<Live>, live: Arc<Live>) -> Self {
        Self { engine, live }
    }

    /// Stops the engine and waits for its tasks; the gateway closes.
    pub async fn stop(self) {
        self.engine.stop().await;
        drop(self.live);
    }

    /// Queues `text` to send in `conversation`; returns its local id. Sent
    /// in order, at the engine's pace, kept across restarts. Refused past
    /// the content a message holds, in UTF-8 bytes (task 12).
    pub async fn send_text(&self, conversation: Uuid, text: &str) -> Result<i64, ClientError> {
        if !text_fits(text) {
            return Err(ClientError::MessageRefused(MessageRefusal::TooLong));
        }
        Ok(self
            .engine
            .send_text(conversation, text.as_bytes().to_vec())
            .await?)
    }

    /// The largest text a message holds, in UTF-8 bytes.
    pub const MAX_TEXT_BYTES: usize = MAX_TEXT_BYTES;

    /// The rows of `conversation` numbered before `before` (all if `None`),
    /// the latest `limit` of them, in order.
    pub async fn messages(
        &self,
        conversation: Uuid,
        before: Option<u64>,
        limit: u32,
    ) -> Result<Vec<MessageView>, ClientError> {
        Ok(self
            .engine
            .messages(conversation, Page::Before(before), limit)
            .await?
            .into_iter()
            .map(message_view)
            .collect())
    }

    /// The rows of `conversation` numbered after `after`, the first `limit`
    /// of them, in order (task 12, I3).
    pub async fn messages_after(
        &self,
        conversation: Uuid,
        after: u64,
        limit: u32,
    ) -> Result<Vec<MessageView>, ClientError> {
        Ok(self
            .engine
            .messages(conversation, Page::After(after), limit)
            .await?
            .into_iter()
            .map(message_view)
            .collect())
    }

    /// `conversation` as this device keeps it; `None` before it is known.
    pub async fn conversation(
        &self,
        conversation: Uuid,
    ) -> Result<Option<ConversationView>, ClientError> {
        Ok(self
            .engine
            .kept(conversation, None)
            .await?
            .map(|kept| self.view(kept).0))
    }

    /// `conversation` and the rows of a window of it, read in one
    /// transaction (task 12, minor 2): rows before `before` (the latest
    /// `limit`), or after `after` (the first `limit`). Never both. With the
    /// number of the conversation's last row, in the window or not: what
    /// tells that a message arrived past it.
    pub async fn conversation_window(
        &self,
        conversation: Uuid,
        before: Option<u64>,
        after: Option<u64>,
        limit: u32,
    ) -> Result<Option<(ConversationView, Vec<MessageView>, Option<u64>)>, ClientError> {
        let page = match (before, after) {
            (Some(_), Some(_)) => {
                return Err(ClientError::MessageRefused(MessageRefusal::BeforeAndAfter));
            }
            (_, Some(after)) => Page::After(after),
            (before, None) => Page::Before(before),
        };
        Ok(self
            .engine
            .kept(conversation, Some(Window { page, limit }))
            .await?
            .map(|kept| {
                let last_seq = kept.last.as_ref().map(|row| row.seq);
                let (view, rows) = self.view(kept);
                (view, rows.into_iter().map(message_view).collect(), last_seq)
            }))
    }

    /// The conversations to list, in no order: a DM continued after a
    /// restore is not listed, its continuation is, with the unread messages
    /// of both, and the last row of the earlier one while the continuation
    /// has none (task 12).
    pub async fn conversations(&self) -> Result<Vec<ConversationSummary>, ClientError> {
        let all = self.engine.all_kept().await?;
        Ok(listed(all)
            .into_iter()
            .map(|listed| {
                let (view, _) = self.view(listed.kept);
                ConversationSummary {
                    view,
                    last: listed.last.map(message_view),
                    unread: listed.unread,
                }
            })
            .collect())
    }

    /// The user read `conversation` up to `seq` on this device.
    pub async fn mark_read(&self, conversation: Uuid, seq: u64) -> Result<(), ClientError> {
        Ok(self.engine.mark_read(conversation, seq).await?)
    }

    /// Sends again the message `local_id` of `conversation` that failed
    /// (task 12, minor 3): its id and first send kept, its transient
    /// failures counted from zero. Refused past the retention, and for a
    /// message the instance refused for good.
    pub async fn retry_message(
        &self,
        conversation: Uuid,
        local_id: i64,
    ) -> Result<(), ClientError> {
        self.engine
            .outbox_action(conversation, local_id, OutboxAction::Retry)
            .await?
            .map_err(ClientError::MessageRefused)
    }

    /// Deletes the message `local_id` of `conversation`, one that failed or
    /// is past the retention.
    pub async fn discard_message(
        &self,
        conversation: Uuid,
        local_id: i64,
    ) -> Result<(), ClientError> {
        self.engine
            .outbox_action(conversation, local_id, OutboxAction::Discard)
            .await?
            .map_err(ClientError::MessageRefused)
    }

    /// The friend list, its names kept for the conversations of former
    /// friends (display only, task 12, D2a).
    pub async fn friends(&self) -> Result<rest::FriendList, ClientError> {
        let list = self.live.client.friends().await?;
        let names: Vec<kept::UserName> = list
            .friends
            .iter()
            .chain(&list.received)
            .chain(&list.sent)
            .chain(&list.blocked)
            .map(|user| kept::UserName {
                user_id: user.user_id,
                handle: user.handle.clone(),
                display_name: user.display_name.clone(),
            })
            .collect();
        let now = now_ms();
        self.live
            .client
            .local_store()
            .transaction(move |transaction| kept::see_user_names(transaction, &names, now))
            .await?;
        Ok(list)
    }

    /// The devices pinned for `user` on this device, oldest first.
    pub async fn user_devices(&self, user: Uuid) -> Result<Vec<PinnedDeviceView>, ClientError> {
        let devices = self
            .live
            .client
            .local_store()
            .transaction(move |transaction| kept::pinned_devices(transaction, user))
            .await?;
        Ok(devices
            .into_iter()
            .map(|device| PinnedDeviceView {
                device_id: device.device_id,
                pinned_at_ms: device.pinned_at_ms,
                changes_seen_at_ms: device.changes_seen_at_ms,
            })
            .collect())
    }

    /// The events of trust with `user` kept on this device, latest first.
    pub async fn trust_history(
        &self,
        user: Uuid,
    ) -> Result<Vec<(u64, TrustEventView)>, ClientError> {
        let events = self
            .live
            .client
            .local_store()
            .transaction(move |transaction| kept::trust_history(transaction, user))
            .await?;
        Ok(events
            .into_iter()
            .map(|(at, event)| {
                (
                    at,
                    match event {
                        kept::TrustEvent::IdentityPinned => TrustEventView::IdentityPinned,
                        kept::TrustEvent::Verified => TrustEventView::Verified,
                        kept::TrustEvent::IdentityChangeSeen => TrustEventView::IdentityChangeSeen,
                        kept::TrustEvent::IdentityChangeKept => TrustEventView::IdentityChangeKept,
                        kept::TrustEvent::DeviceChangeSeen { device } => {
                            TrustEventView::DeviceChangeSeen { device }
                        }
                        kept::TrustEvent::DeviceChangeKept { device } => {
                            TrustEventView::DeviceChangeKept { device }
                        }
                        kept::TrustEvent::DevicePinned { device } => {
                            TrustEventView::DevicePinned { device }
                        }
                    },
                )
            })
            .collect())
    }

    /// When this device's store replaced one it had, if the user has not
    /// acknowledged it yet (task 12): the keys of their friends were pinned
    /// again.
    pub async fn store_reset(&self) -> Result<Option<u64>, ClientError> {
        Ok(self
            .live
            .client
            .local_store()
            .transaction(|transaction| kept::store_reset_unseen(transaction))
            .await?)
    }

    /// The user acknowledged the store reset (the one recorded).
    pub async fn acknowledge_store_reset(&self) -> Result<(), ClientError> {
        Ok(self
            .live
            .client
            .local_store()
            .transaction(|transaction| kept::acknowledge_store_reset(transaction))
            .await?)
    }

    /// The view of a conversation kept, and the rows read with it.
    fn view(&self, kept: Kept) -> (ConversationView, Vec<MessageRow>) {
        conversation_view(&self.engine, kept)
    }

    /// Whether a participant of `conversation` has no identity key this
    /// device trusts (no longer a friend, never pinned): it waits.
    pub fn keys_unavailable(&self, conversation: Uuid) -> bool {
        self.engine.keys_unavailable(conversation)
    }

    /// Whether the steps of `conversation` fail on this device again and
    /// again (they are still tried).
    pub fn stalled(&self, conversation: Uuid) -> bool {
        self.engine.stalled(conversation)
    }

    /// The user asks to try again the creation of `conversation`'s group.
    pub fn retry_creation(&self, conversation: Uuid) {
        self.engine.retry_creation(conversation);
    }

    /// The user retries a conversation broken by its resyncs (task 10c,
    /// decision 4): one resync, past the bounds this one time; if it fails,
    /// the conversation offers its recreation.
    pub fn retry_conversation(&self, conversation: Uuid) {
        self.engine.retry_conversation(conversation);
    }

    /// The user asks for the recreation of a conversation whose retry
    /// failed (task 10c, decision 4).
    pub fn recreate_conversation(&self, conversation: Uuid) {
        self.engine.recreate_conversation(conversation);
    }

    /// The alarms of `conversation`, lifted or not, oldest first.
    pub async fn alarms(&self, conversation: Uuid) -> Result<Vec<AlarmView>, ClientError> {
        let kept = self
            .live
            .client
            .local_store()
            .transaction(move |transaction| kept::alarms(transaction, conversation))
            .await?;
        Ok(kept.into_iter().map(AlarmView::from).collect())
    }

    /// The user lifts the alarms of `conversation` that a plain lifting
    /// lifts (task 11, D3'; review of plan v2, Im4): those about a leaf, a
    /// policy, an unknown proposal or an invalid commit. Returns them.
    /// Refused while an alarm about a changed identity key or device key is
    /// open there: only keeping the pinned key lifts it.
    pub async fn lift_alarm(&self, conversation: Uuid) -> Result<Vec<AlarmView>, ClientError> {
        let open: Vec<AlarmView> = self
            .alarms(conversation)
            .await?
            .into_iter()
            .filter(|alarm| !alarm.lifted)
            .collect();
        if open.iter().any(|alarm| alarm.kind.kept_only()) {
            return Err(ClientError::TrustRefused(TrustRefusal::KeepThePinnedKey));
        }
        if open.is_empty() {
            return Err(ClientError::TrustRefused(TrustRefusal::NoSuchAlarm));
        }
        self.engine.lift_alarm(conversation);
        Ok(open)
    }

    /// The user keeps the pinned key of `user` against the alarm of `kind`
    /// (a changed identity key, or a changed device key) open in
    /// `conversation` (task 11, C1): the changes of that user's keys are
    /// kept for the whole account, never accepted; the alarms of that user
    /// and kind are lifted in this conversation only (each other
    /// conversation of that user asks for its own decision); the group is
    /// recreated with the pinned keys.
    pub async fn keep_pinned_key(
        &self,
        conversation: Uuid,
        user: Uuid,
        kind: AlarmKind,
    ) -> Result<(), ClientError> {
        let open = self
            .alarms(conversation)
            .await?
            .into_iter()
            .any(|alarm| !alarm.lifted && alarm.kind == kind && alarm.user == Some(user));
        if !open || !kind.kept_only() {
            return Err(ClientError::TrustRefused(TrustRefusal::NoSuchAlarm));
        }
        self.engine.keep_pinned(conversation, user, kind.into());
        Ok(())
    }

    /// The alarms of this account (its own identity key served differently
    /// from the one pinned, or this device's certificate not verifying under
    /// it), lifted or not, oldest first.
    pub async fn account_alarms(&self) -> Result<Vec<AlarmView>, ClientError> {
        let kept = self
            .live
            .client
            .local_store()
            .transaction(|transaction| kept::alarms(transaction, None))
            .await?;
        Ok(kept.into_iter().map(AlarmView::from).collect())
    }

    /// The user lifts the alarm of the account (task 11, m3): the key the
    /// instance serves for this account is read now, from `me`, and
    /// recorded as any reading of it (a key other than the pinned one keeps
    /// the alarm open, raising it again if it was lifted); then compared and
    /// the alarm lifted in one transaction, refused while the instance
    /// serves another key than the one pinned (final review of task 11).
    /// Offline, refused as such. Never pins another key.
    pub async fn lift_account_alarm(&self) -> Result<(), ClientError> {
        let client = &self.live.client;
        let me = client.user_id();
        let served = match client.me().await {
            Ok(account) => account.identity_key.0,
            Err(ClientError::Unreachable(_)) => {
                return Err(ClientError::TrustRefused(TrustRefusal::InstanceUnreachable));
            }
            Err(error) => return Err(error),
        };
        let now = now_ms();
        let lifted = client
            .local_store()
            .transaction(move |transaction| {
                record_served(transaction, &[(me, served)], &[], me, now)?;
                kept::lift_own_alarm(transaction, me, now)
            })
            .await?;
        // Lifted, or kept open (raised again if the key served differs).
        self.engine.account_changed();
        if lifted {
            Ok(())
        } else {
            Err(ClientError::TrustRefused(
                TrustRefusal::KeyServedDifferently,
            ))
        }
    }

    /// Where this device stands with `user`'s identity key (task 11, V):
    /// the safety number of the two keys pinned on this device, to compare
    /// with `user`'s, and its state.
    pub async fn trust(&self, user: Uuid) -> Result<UserTrustView, ClientError> {
        let me = self.live.client.user_id();
        let (mine, theirs, reset_at) = self
            .live
            .client
            .local_store()
            .transaction(move |transaction| {
                Ok::<_, crate::local::LocalStoreError>((
                    kept::user_trust(transaction, me)?,
                    kept::user_trust(transaction, user)?,
                    kept::store_reset_at(transaction)?,
                ))
            })
            .await?;
        let (Some(mine), Some(theirs)) = (mine, theirs) else {
            return Err(ClientError::TrustRefused(TrustRefusal::NoKeyPinned));
        };
        user_trust_view(me, &mine, user, &theirs, reset_at)
    }

    /// The user compared the safety numbers with `user` and they match
    /// (task 11, D5): the pinned key is marked verified on this device.
    pub async fn mark_verified(&self, user: Uuid) -> Result<(), ClientError> {
        let now = now_ms();
        let marked = self
            .live
            .client
            .local_store()
            .transaction(move |transaction| kept::mark_verified(transaction, user, now))
            .await?;
        if marked {
            Ok(())
        } else {
            Err(ClientError::TrustRefused(TrustRefusal::NoKeyPinned))
        }
    }

    /// Acknowledges the devices the user saw, as listed at connection.
    pub async fn ack_device_list(&self) -> Result<(), ClientError> {
        self.live.gateway.ack_device_list().await
    }

    /// Acknowledges the security notices the user saw.
    pub async fn ack_security_notices(&self, notice_ids: &[Uuid]) -> Result<(), ClientError> {
        self.live.gateway.ack_security_notices(notice_ids).await
    }

    /// Tests only: the gateway the engine owns, for requests beside it.
    #[cfg(feature = "test-faults")]
    pub fn gateway(&self) -> &Gateway {
        &self.live.gateway
    }

    /// Tests only: the engine stops at `point` the next time it gets there,
    /// as after a crash.
    #[cfg(feature = "test-faults")]
    pub fn crash_at(&self, point: super::CrashPoint) {
        self.engine.crash_at(point);
    }

    /// Tests only: the step that gets to `point` next waits there, the rest
    /// of the engine going on, until [`SyncEngine::resume`].
    #[cfg(feature = "test-faults")]
    pub fn pause_at(&self, point: super::CrashPoint) {
        self.engine.pause_at(point);
    }

    /// Tests only: ends a pause.
    #[cfg(feature = "test-faults")]
    pub fn resume(&self) {
        self.engine.resume();
    }

    /// Tests only: waits until the engine stopped, or paused, at a point.
    #[cfg(feature = "test-faults")]
    pub async fn crashed(&self) -> super::CrashPoint {
        self.engine.crashed().await
    }

    /// Tests only: each send of a pending commit so far, with its outcome.
    #[cfg(feature = "test-faults")]
    pub fn commits_sent(&self) -> Vec<super::CommitSent> {
        self.engine.commits_sent()
    }

    /// Tests only: each send of a message so far, with its outcome.
    #[cfg(feature = "test-faults")]
    pub fn messages_sent(&self) -> Vec<super::MessageSent> {
        self.engine.messages_sent()
    }

    /// Tests only: the next external commit is kept with a byte changed, so
    /// that the instance refuses it as invalid.
    #[cfg(feature = "test-faults")]
    pub fn corrupt_next_external_commit(&self) {
        self.engine.corrupt_next_external_commit();
    }

    /// Creates the DM with a friend, or returns it if it exists (one per
    /// pair of users); without a group, this device creates it at once.
    pub async fn create_dm(&self, user_id: Uuid) -> Result<rest::Conversation, ClientError> {
        let conversation = self.live.client.create_dm(user_id).await?;
        if conversation.epoch.is_none() {
            self.engine
                .reserved(conversation.conversation_id, &conversation.members);
        }
        Ok(conversation)
    }
}

/// The view of a conversation kept, and the rows read with it.
pub(crate) fn conversation_view<I: Instance>(
    engine: &Engine<I>,
    kept: Kept,
) -> (ConversationView, Vec<MessageRow>) {
    let conversation = kept.conversation.id;
    let view = ConversationView {
        conversation_id: conversation,
        state: kept.conversation.state.into(),
        read_only: kept.conversation.read_only,
        instance_too_old: engine.instance_too_old(),
        creation_failed: kept.conversation.creation_failed(),
        stalled: engine.stalled(conversation),
        keys_unavailable: engine.keys_unavailable(conversation),
        continuation_of: kept.conversation.continuation_of,
        continued_by: kept.continued_by,
        client_outdated_since_ms: kept
            .conversation
            .client_outdated
            .map(|outdated| outdated.since_ms),
        messages_lost_from_ms: super::messages_lost_from(
            kept.conversation.client_outdated,
            engine.retention_ms(),
        ),
        resync_retry: match kept.conversation.resync_retry {
            kept::ResyncRetry::None => ResyncRetryView::None,
            kept::ResyncRetry::Trying => ResyncRetryView::Trying,
            kept::ResyncRetry::Failed => ResyncRetryView::Failed,
        },
        recreate_pinned: kept.conversation.recreate_pinned.is_some(),
        recreate_cause: kept.conversation.recreate_cause.map(AlarmKind::from),
        open_alarms: kept
            .open_alarms
            .iter()
            .map(|(cause, _)| AlarmKind::from(*cause))
            .collect(),
        unread: kept.unread,
        peer: kept.peer,
        peer_name: kept.peer_name.map(|name| UserNameView {
            handle: name.handle,
            display_name: name.display_name,
        }),
        member_devices: kept.member_devices,
        history_from_seq: kept.conversation.history_from,
        outgoing: kept
            .outbox
            .into_iter()
            .map(|entry| OutgoingView {
                local_id: entry.id,
                text: text(&entry.body),
                status: outgoing_status(entry.status, &kept.conversation),
                created_at_ms: entry.created_at_ms,
                failure: entry.failure.map(|failure| match failure {
                    OutboxFailure::RefusedPermanently => OutgoingFailure::RefusedPermanently,
                    OutboxFailure::FailedTransient => OutgoingFailure::FailedTransient,
                }),
            })
            .collect(),
    };
    (view, kept.rows)
}

#[cfg(test)]
mod checked_tests {
    use super::Checked;

    /// Review of 361a116..c5b2ee7, minor 1: a connection is used only once
    /// its instance generation was checked, a reconnection included: up
    /// alone (the previous connection checked) is not enough.
    #[test]
    fn a_connection_is_used_once_checked() {
        let checked = Checked::default();
        assert!(!checked.allows(true, 1), "the first, not checked yet");
        checked.passed(1);
        assert!(checked.allows(true, 1));
        assert!(!checked.allows(false, 1), "down");
        assert!(!checked.allows(true, 2), "a reconnection, not checked yet");
        checked.passed(2);
        assert!(checked.allows(true, 2));
    }
}
