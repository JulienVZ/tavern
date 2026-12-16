// SPDX-License-Identifier: AGPL-3.0-or-later

//! The device's real-time connection to its instance.
//!
//! A background task keeps one WebSocket open: it authenticates with the
//! session token, sends heartbeats, turns server frames into
//! [`GatewayEvent`]s and reconnects with exponential backoff when the
//! connection drops. It stops for good when the instance says the session
//! ended; the user must then log in again.
//!
//! Frames from the instance are untrusted input: anything that does not
//! decode ends the connection, which is then re-established.

use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicU64, Ordering};
use std::time::Duration;

use futures_util::{SinkExt, StreamExt};
use prost::Message as _;
use tavern_crypto::token;
use tavern_protocol::gateway::v1 as proto;
use tavern_protocol::gateway::v1::client_frame::Payload as ClientPayload;
use tavern_protocol::gateway::v1::server_frame::Payload as ServerPayload;
use tavern_protocol::rest::B64;
use tavern_protocol::{
    DEFAULT_MAX_FRAME_BYTES, GATEWAY_HEARTBEAT_INTERVAL_MS, GATEWAY_HEARTBEAT_TIMEOUT_MS,
    GATEWAY_MINOR_VERSION, GATEWAY_SUBPROTOCOL, MAX_SECURITY_NOTICE_ACKS, close_code,
};
use tokio::net::TcpStream;
use tokio::sync::{mpsc, oneshot};
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::protocol::WebSocketConfig;
use tokio_tungstenite::{MaybeTlsStream, WebSocketStream};
use url::Url;
use uuid::Uuid;

use crate::error::ClientError;

const CONNECT_TIMEOUT: Duration = Duration::from_secs(15);
const READY_TIMEOUT: Duration = Duration::from_secs(15);
const BACKOFF_MIN: Duration = Duration::from_secs(1);
const BACKOFF_MAX: Duration = Duration::from_secs(60);
/// Events waiting for the client at most: room for a whole replay of
/// `Ready` (the Welcomes not acknowledged: the client's inbox holds 500);
/// past it, a Welcome is dropped ([`GatewayEvent::WelcomesMissed`]) and any
/// other event that cannot be dropped closes the connection.
pub(crate) const EVENT_QUEUE: usize = 1024;
/// Places of a queue that notifications of sequences may take at most: up
/// to 65 KiB of ciphertext each, they never fill a queue of events (final
/// review of 10b, minor 4).
pub(crate) const SEQUENCES_ROOM: usize = 256;
/// How long a request waits for its answer.
pub const REQUEST_TIMEOUT: Duration = Duration::from_secs(20);

type Socket = WebSocketStream<MaybeTlsStream<TcpStream>>;

/// Why the session of this device ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionEnd {
    /// The user signed out, or the device was revoked from another device.
    Revoked,
    /// The password was changed or recovered on another device.
    CredentialsChanged,
    /// An administrator disabled the account.
    AccountDisabled,
    /// The session is no longer valid (expired, or unknown to the instance).
    Invalid,
    /// Another connection of the same device took over.
    Replaced,
}

/// A device enrolled on the account while this device was away.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NewDevice {
    /// The device.
    pub device_id: Uuid,
    /// When it was enrolled, in milliseconds since the Unix epoch.
    pub created_at_ms: u64,
}

/// What a security notice reports.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SecurityNoticeKind {
    /// An administrator disabled TOTP on the account.
    TotpDisabledByAdmin,
    /// The password was changed.
    PasswordChanged,
    /// The account was recovered with the recovery key.
    AccountRecovered,
    /// A device of the account was revoked.
    DeviceRevoked,
    /// The recovery key was replaced.
    RecoveryKeyReplaced,
    /// The instance was restored from a backup: what the user changed after
    /// it ([`SecurityNotice::backup_taken_at_ms`]) is undone, and every
    /// device was signed out.
    InstanceRestored,
    /// The same restore, told to an administrator: what administrators did
    /// after the backup is undone, and every invitation was revoked.
    InstanceRestoredAdmin,
    /// A kind introduced by an instance newer than this client. Still shown:
    /// the user must know that something happened.
    Other,
}

/// Something security-relevant that happened to the account. The user must
/// be told, then [`Gateway::ack_security_notices`] called, on every device.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SecurityNotice {
    /// Identifies the notice when acknowledging it.
    pub notice_id: Uuid,
    /// What happened.
    pub kind: SecurityNoticeKind,
    /// When, in milliseconds since the Unix epoch.
    pub created_at_ms: u64,
    /// The notices of a restore: when the restored backup was
    /// taken, in milliseconds since the Unix epoch, if the instance knows.
    pub backup_taken_at_ms: Option<u64>,
}

impl SecurityNotice {
    /// `None` for a notice without a usable identifier: it could not be
    /// acknowledged, so it is not shown.
    fn from_proto(notice: &proto::SecurityNotice) -> Option<Self> {
        let kind = match proto::SecurityNoticeKind::try_from(notice.kind) {
            Ok(proto::SecurityNoticeKind::TotpDisabledByAdmin) => {
                SecurityNoticeKind::TotpDisabledByAdmin
            }
            Ok(proto::SecurityNoticeKind::PasswordChanged) => SecurityNoticeKind::PasswordChanged,
            Ok(proto::SecurityNoticeKind::AccountRecovered) => SecurityNoticeKind::AccountRecovered,
            Ok(proto::SecurityNoticeKind::DeviceRevoked) => SecurityNoticeKind::DeviceRevoked,
            Ok(proto::SecurityNoticeKind::RecoveryKeyReplaced) => {
                SecurityNoticeKind::RecoveryKeyReplaced
            }
            Ok(proto::SecurityNoticeKind::InstanceRestored) => SecurityNoticeKind::InstanceRestored,
            Ok(proto::SecurityNoticeKind::InstanceRestoredAdmin) => {
                SecurityNoticeKind::InstanceRestoredAdmin
            }
            Ok(proto::SecurityNoticeKind::Unspecified) | Err(_) => SecurityNoticeKind::Other,
        };
        Some(Self {
            notice_id: uuid(&notice.notice_id)?,
            kind,
            created_at_ms: notice.created_at_ms,
            backup_taken_at_ms: (matches!(
                kind,
                SecurityNoticeKind::InstanceRestored | SecurityNoticeKind::InstanceRestoredAdmin
            ) && notice.backup_taken_at_ms != 0)
                .then_some(notice.backup_taken_at_ms),
        })
    }
}

/// Where this user stands with another one (ADR 0020).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Relation {
    /// Nothing between them.
    None,
    /// This user sent a request.
    RequestSent,
    /// The other user sent a request.
    RequestReceived,
    /// Friends.
    Friends,
    /// This user blocks the other one.
    Blocked,
}

impl Relation {
    fn from_proto(state: i32) -> Option<Self> {
        match proto::FriendshipState::try_from(state).ok()? {
            proto::FriendshipState::None => Some(Self::None),
            proto::FriendshipState::RequestSent => Some(Self::RequestSent),
            proto::FriendshipState::RequestReceived => Some(Self::RequestReceived),
            proto::FriendshipState::Friends => Some(Self::Friends),
            proto::FriendshipState::Blocked => Some(Self::Blocked),
        }
    }
}

/// What the gateway tells the application.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GatewayEvent {
    /// Connected and authenticated. `new_devices` lists the devices enrolled
    /// since this device last acknowledged the list: the user must be told,
    /// then [`Gateway::ack_device_list`] called.
    Connected {
        /// Devices the user has not been told about yet.
        new_devices: Vec<NewDevice>,
        /// Every security notice this device has not acknowledged, including
        /// those already announced by [`GatewayEvent::SecurityNotice`].
        security_notices: Vec<SecurityNotice>,
        /// The instance generation: when it differs from the one seen last,
        /// the instance was restored from a backup, and the groups of the
        /// conversations are to be recreated (0 before gateway minor 7).
        instance_generation: u64,
        /// The one-time KeyPackages of this device the instance can still
        /// serve.
        key_packages_remaining: u32,
        /// The instance's clock at the connection, in milliseconds since the
        /// Unix epoch.
        server_time_ms: u64,
        /// The gateway minor version the instance speaks: what it can do
        /// (9: idempotent commits; 8: `ReportUnjoinable`).
        protocol_minor: u32,
        /// `TAVERN_MESSAGE_RETENTION_DAYS` of the instance, 0 when it does
        /// not say (minor below 9): nothing is sent again past it.
        message_retention_days: u32,
        /// The number of this connection, from 1 as the gateway starts: what
        /// the client checked of it (the instance generation, task 10c, C)
        /// is tied to it ([`Gateway::connection`]).
        connection: u64,
    },
    /// The instance's generation is lower than the one this device saw
    /// last: it went back to an earlier backup (task 10c, M2). Not told by
    /// the instance: the client sends it instead of `Connected`, and the
    /// sync stops, with no way out but resetting and enrolling this device
    /// again.
    InstanceWentBack {
        /// The generation this device saw last.
        seen: u64,
        /// The one the instance announces.
        announced: u64,
    },
    /// This device's clock is off by more than an hour from the instance's,
    /// which refuses its KeyPackages: the user must set the clock right.
    ClockSkew {
        /// The instance's clock minus this device's, in milliseconds.
        offset_ms: i64,
    },
    /// A message, commit or proposal of a conversation's sequence: a
    /// notification, not a reliable source (`protocol.md`, section 3). The
    /// sequence is read in the order of its numbers, gaps filled with
    /// [`Gateway::fetch_messages`].
    Sequenced(proto::StoredMessage),
    /// A Welcome for this device, sent again at each connection until
    /// [`Gateway::ack_welcome`].
    Welcome(proto::WelcomeEvent),
    /// A claim left this device fewer than 10 one-time KeyPackages.
    KeyPackagesLow {
        /// How many the instance can still serve.
        remaining: u32,
    },
    /// A device was just enrolled on the account. The user must be notified
    /// and offered to revoke it.
    DeviceAdded(Uuid),
    /// A device of the account was revoked.
    DeviceRemoved(Uuid),
    /// Something security-relevant just happened to the account.
    SecurityNotice(SecurityNotice),
    /// The relation with another user changed (ADR 0020). The friend list
    /// is to be read again.
    FriendshipChanged {
        /// The other user.
        user_id: Uuid,
        /// Where this user now stands with them.
        relation: Relation,
    },
    /// A conversation of this user was created; it has no MLS group yet.
    ConversationCreated {
        /// The conversation.
        conversation_id: Uuid,
        /// Its members.
        members: Vec<Uuid>,
    },
    /// This device is not in the MLS group of a conversation of its user,
    /// or the server is removing it: it joins by external commit (ADR 0019,
    /// sections 4 and 15; the sync engine of tasks 10 and 11).
    JoinConversation {
        /// The conversation.
        conversation_id: Uuid,
    },
    /// No member of a conversation's group can commit any more: an active
    /// device of a participant recreates it, at the next generation (ADR
    /// 0019, sections 3 and 17; task 10c).
    RecreateConversation {
        /// The conversation.
        conversation_id: Uuid,
    },
    /// A friend enrolled (`added`) or revoked a device.
    UserDevicesChanged {
        /// The friend.
        user_id: Uuid,
        /// The device.
        device_id: Uuid,
        /// `true` for an enrolment.
        added: bool,
    },
    /// Events were dropped because the application did not read them fast
    /// enough: it reads the sequence of every conversation again
    /// ([`Gateway::fetch_messages`]), as after a reconnection.
    EventsMissed,
    /// Welcomes were dropped because the client did not read them fast
    /// enough: the instance keeps them until they are acknowledged, and the
    /// next `Ready` gives them again (the engine asks for it once it
    /// acknowledged those it has; final review of 10b).
    WelcomesMissed,
    /// The connection dropped; the gateway is reconnecting.
    Disconnected,
    /// The session ended. The gateway stopped; the user must log in again.
    SessionEnded(SessionEnd),
}

/// A request of the gateway that got no usable answer.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum RequestError {
    /// The instance refused it.
    #[error("the instance refused the request ({code:?})")]
    Refused {
        /// Why.
        code: proto::ErrorCode,
        /// With `RATE_LIMITED`, how long to wait; 0 otherwise.
        retry_after_ms: u32,
        /// With `STALE_EPOCH`, the group's current epoch when known.
        current_epoch: u64,
    },
    /// Never sent, and never will be: the gateway was not connected, or the
    /// request waited too long to be sent. The instance knows nothing of it:
    /// it may be sent again as it is, and no attempt is spent.
    #[error("the request was not sent")]
    NotSent,
    /// Sent, and no answer came in time while connected. The result is
    /// unknown: the instance may have handled it. A message may be sent
    /// again (idempotent by `client_message_id`); a commit may not be taken
    /// for lost: the sequence says whether it was accepted (ADR 0019, task
    /// 10a).
    #[error("the instance did not answer in time")]
    TimedOut,
    /// Sent, and the connection dropped before the answer. The result is
    /// unknown, as for [`RequestError::TimedOut`].
    #[error("the connection dropped before the answer")]
    Disconnected,
    /// An answer of another kind than the request's.
    #[error("the instance gave an unexpected answer")]
    Unexpected,
}

type Reply = oneshot::Sender<Result<ServerPayload, RequestError>>;

/// Where a request is: waiting to be sent, sent, or abandoned by its caller
/// before it was sent (then it never is). One compare-and-swap decides
/// between the connection sending it and its caller giving up.
#[derive(Debug, Default)]
struct RequestState(AtomicU8);

impl RequestState {
    const QUEUED: u8 = 0;
    const SENT: u8 = 1;
    const ABANDONED: u8 = 2;

    /// The connection takes it to send: `false` if its caller gave up.
    fn send(&self) -> bool {
        self.0
            .compare_exchange(
                Self::QUEUED,
                Self::SENT,
                Ordering::AcqRel,
                Ordering::Acquire,
            )
            .is_ok()
    }

    /// Its caller gives up: `true` if it was not sent, and never will be.
    fn abandon(&self) -> bool {
        self.0
            .compare_exchange(
                Self::QUEUED,
                Self::ABANDONED,
                Ordering::AcqRel,
                Ordering::Acquire,
            )
            .is_ok()
    }

    fn was_sent(&self) -> bool {
        self.0.load(Ordering::Acquire) == Self::SENT
    }
}

#[derive(Debug)]
enum Command {
    /// Closes the connection, which reconnects with its backoff: the next
    /// `Ready` gives again what the application dropped.
    Reconnect,
    AckDeviceList,
    AckSecurityNotices(Vec<Uuid>),
    Request {
        payload: ClientPayload,
        reply: Reply,
        state: Arc<RequestState>,
    },
}

/// Tests (`test-faults`): until when the connection takes no request, as
/// if its writes were blocked (a slow link) while it stays connected.
#[derive(Debug, Clone, Default)]
struct Stall(
    #[cfg(feature = "test-faults")] Arc<std::sync::Mutex<Option<tokio::time::Instant>>>,
    /// Wakes the connection's loop when a stall is set.
    #[cfg(feature = "test-faults")]
    Arc<tokio::sync::Notify>,
);

impl Stall {
    /// The end of the stall, if one holds now.
    #[cfg_attr(
        not(feature = "test-faults"),
        expect(clippy::unused_self, reason = "a stall only in tests")
    )]
    fn until(&self) -> Option<tokio::time::Instant> {
        #[cfg(feature = "test-faults")]
        {
            let until = *self
                .0
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            until.filter(|until| *until > tokio::time::Instant::now())
        }
        #[cfg(not(feature = "test-faults"))]
        None
    }

    /// Resolves when a stall is set (never without `test-faults`).
    async fn set(&self) {
        #[cfg(feature = "test-faults")]
        self.1.notified().await;
        #[cfg(not(feature = "test-faults"))]
        std::future::pending::<()>().await;
    }
}

/// Handle to the background connection. Dropping it closes the connection.
#[derive(Debug)]
pub struct Gateway {
    commands: mpsc::Sender<Command>,
    connected: Arc<AtomicBool>,
    connections: Arc<AtomicU64>,
    request_timeout: Duration,
    task: tokio::task::JoinHandle<()>,
    #[cfg_attr(not(feature = "test-faults"), expect(dead_code, reason = "tests only"))]
    stall: Stall,
}

impl Drop for Gateway {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl Gateway {
    /// Starts the connection task. Events arrive on the returned receiver.
    #[cfg(test)]
    pub(crate) fn start(
        url: Url,
        session_token: B64,
    ) -> Result<(Self, mpsc::Receiver<GatewayEvent>), ClientError> {
        Self::start_with(
            url,
            session_token,
            REQUEST_TIMEOUT,
            EVENT_QUEUE,
            Arc::default(),
        )
    }

    /// [`Gateway::start`], requests waiting `request_timeout` at most,
    /// `queue` events at most waiting for the client, and
    /// `welcomes_dropped` set when a Welcome is dropped (cleared as each
    /// connection begins, before its `Connected`).
    pub(crate) fn start_with(
        url: Url,
        session_token: B64,
        request_timeout: Duration,
        queue: usize,
        welcomes_dropped: Arc<AtomicBool>,
    ) -> Result<(Self, mpsc::Receiver<GatewayEvent>), ClientError> {
        // One TLS provider for the whole client; a no-op if already installed.
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();

        let (commands, command_queue) = mpsc::channel(64);
        let (events, event_queue) = mpsc::channel(queue);
        let connected = Arc::new(AtomicBool::new(false));
        let connections = Arc::new(AtomicU64::new(0));
        let stall = Stall::default();
        let task = tokio::spawn(run(
            url,
            session_token,
            command_queue,
            events,
            Flags {
                up: Arc::clone(&connected),
                connections: Arc::clone(&connections),
                stall: stall.clone(),
                welcomes_dropped,
            },
        ));
        Ok((
            Self {
                commands,
                connected,
                connections,
                request_timeout,
                task,
                stall,
            },
            event_queue,
        ))
    }

    /// Whether the connection is up and authenticated.
    pub fn is_connected(&self) -> bool {
        self.connected.load(Ordering::Acquire)
    }

    /// The number of the last connection that came up (0 before the
    /// first), as its `Connected` says.
    pub(crate) fn connection(&self) -> u64 {
        self.connections.load(Ordering::Acquire)
    }

    /// Sends a request and waits for its answer: [`REQUEST_TIMEOUT`] at
    /// most in all, the wait to be sent included. Not sent while the gateway
    /// is not connected ([`RequestError::NotSent`]); a request its caller
    /// gave up on before it was sent is never sent.
    pub async fn request(&self, payload: ClientPayload) -> Result<ServerPayload, RequestError> {
        if !self.is_connected() {
            return Err(RequestError::NotSent);
        }
        let deadline = tokio::time::Instant::now() + self.request_timeout;
        let state = Arc::new(RequestState::default());
        let (reply, answer) = oneshot::channel();
        let command = Command::Request {
            payload,
            reply,
            state: Arc::clone(&state),
        };
        if tokio::time::timeout_at(deadline, self.commands.send(command))
            .await
            .map_or(true, |sent| sent.is_err())
        {
            return Err(RequestError::NotSent);
        }
        match tokio::time::timeout_at(deadline, answer).await {
            Ok(Ok(answer)) => answer,
            // Dropped by the connection: unsent (it was down), or sent and
            // then lost with it.
            Ok(Err(_)) => Err(if state.was_sent() {
                RequestError::Disconnected
            } else {
                RequestError::NotSent
            }),
            Err(_) => Err(if state.abandon() {
                RequestError::NotSent
            } else {
                RequestError::TimedOut
            }),
        }
    }

    /// Tests only: for `duration`, the connection takes no request, as if
    /// its writes were blocked, and stays connected: a request waiting
    /// longer than its deadline is never sent ([`RequestError::NotSent`]).
    #[cfg(feature = "test-faults")]
    pub fn stall_writes(&self, duration: Duration) {
        *self
            .stall
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) =
            Some(tokio::time::Instant::now() + duration);
        self.stall.1.notify_one();
    }

    /// Closes the connection, which reconnects with its usual backoff (the
    /// limit of `Hello` per minute holds), without waiting: the next
    /// `Ready` gives again everything this device did not acknowledge. For
    /// an application that fell behind and dropped events.
    pub(crate) fn reconnect(&self) -> bool {
        self.commands.try_send(Command::Reconnect).is_ok()
    }

    /// `SendMessage`: an application message for the group's current epoch.
    pub async fn send_message(
        &self,
        request: proto::SendMessage,
    ) -> Result<proto::SendMessageAck, RequestError> {
        match self.request(ClientPayload::SendMessage(request)).await? {
            ServerPayload::SendMessageAck(ack) => Ok(ack),
            _ => Err(RequestError::Unexpected),
        }
    }

    /// `SubmitCommit`: a commit for the group's current epoch, or a group's
    /// first commit.
    pub async fn submit_commit(
        &self,
        request: proto::SubmitCommit,
    ) -> Result<proto::CommitAck, RequestError> {
        match self.request(ClientPayload::SubmitCommit(request)).await? {
            ServerPayload::CommitAck(ack) => Ok(ack),
            _ => Err(RequestError::Unexpected),
        }
    }

    /// `FetchMessages`: the sequence of a conversation after `after_seq`.
    pub async fn fetch_messages(
        &self,
        request: proto::FetchMessages,
    ) -> Result<proto::MessageBatch, RequestError> {
        match self.request(ClientPayload::FetchMessages(request)).await? {
            ServerPayload::MessageBatch(batch) => Ok(batch),
            _ => Err(RequestError::Unexpected),
        }
    }

    /// `AckMessages`: everything up to a number is durably processed.
    pub async fn ack_messages(&self, request: proto::AckMessages) -> Result<(), RequestError> {
        match self.request(ClientPayload::AckMessages(request)).await? {
            ServerPayload::Ack(_) => Ok(()),
            _ => Err(RequestError::Unexpected),
        }
    }

    /// `AckWelcome`: a Welcome is processed, or ignored for good.
    pub async fn ack_welcome(&self, request: proto::AckWelcome) -> Result<(), RequestError> {
        match self.request(ClientPayload::AckWelcome(request)).await? {
            ServerPayload::Ack(_) => Ok(()),
            _ => Err(RequestError::Unexpected),
        }
    }

    /// `FetchGroupInfo`: the group's latest GroupInfo, to join it by
    /// external commit.
    pub async fn fetch_group_info(
        &self,
        request: proto::FetchGroupInfo,
    ) -> Result<proto::GroupInfo, RequestError> {
        match self.request(ClientPayload::FetchGroupInfo(request)).await? {
            ServerPayload::GroupInfo(info) => Ok(info),
            _ => Err(RequestError::Unexpected),
        }
    }

    /// `ReportUnjoinable`: this device cannot join the conversation's group
    /// (a Welcome or an external commit refused as `MlsError::Expired`).
    /// Sent once per refusal, never in a loop; the instance checks the
    /// group, and asks for its recreation if no member can commit.
    pub async fn report_unjoinable(&self, conversation_id: Uuid) -> Result<(), RequestError> {
        let request = proto::ReportUnjoinable {
            conversation_id: conversation_id.as_bytes().to_vec(),
        };
        match self
            .request(ClientPayload::ReportUnjoinable(request))
            .await?
        {
            ServerPayload::Ack(_) => Ok(()),
            _ => Err(RequestError::Unexpected),
        }
    }

    /// Tells the instance that the user has seen the current device list, so
    /// that already announced devices are not reported again.
    pub async fn ack_device_list(&self) -> Result<(), ClientError> {
        self.commands
            .send_timeout(Command::AckDeviceList, self.request_timeout)
            .await
            .map_err(|_| ClientError::Interrupted)
    }

    /// Tells the instance that the user dismissed these notices on this
    /// device, so that they are not listed at the next connection.
    pub async fn ack_security_notices(&self, notice_ids: &[Uuid]) -> Result<(), ClientError> {
        // One frame names a bounded number of notices.
        for chunk in notice_ids.chunks(MAX_SECURITY_NOTICE_ACKS) {
            self.commands
                .send_timeout(
                    Command::AckSecurityNotices(chunk.to_vec()),
                    self.request_timeout,
                )
                .await
                .map_err(|_| ClientError::Interrupted)?;
        }
        Ok(())
    }
}

/// How one connection ended.
enum Ended {
    /// Worth reconnecting.
    Dropped,
    /// The instance turned the `Hello` away (`RATE_LIMITED`): reconnecting
    /// after this long at the earliest. Never the end of the session.
    Wait(Duration),
    /// The session is over.
    Session(SessionEnd),
    /// Closed with 4003 without `SessionRevoked`: the session is over, its
    /// reason unknown. Connected again once, at once, to learn it from the
    /// answer to the `Hello` (minor 10); never more than once.
    Ask,
    /// The application dropped the gateway.
    Stopped,
}

/// What the connection's task shares with the handle and the engine.
struct Flags {
    /// Whether a connection is up and authenticated.
    up: Arc<AtomicBool>,
    /// The number of the last connection up, counted before `up` is set.
    connections: Arc<AtomicU64>,
    /// Tests: a stall of the writes.
    stall: Stall,
    /// Set when a Welcome is dropped, cleared as each connection begins.
    welcomes_dropped: Arc<AtomicBool>,
}

async fn run(
    url: Url,
    session_token: B64,
    mut commands: mpsc::Receiver<Command>,
    events: mpsc::Sender<GatewayEvent>,
    flags: Flags,
) {
    let mut backoff = BACKOFF_MIN;
    // Connecting again only to learn why the session ended (4003 without
    // its reason): once, never a loop.
    let mut asking = false;
    loop {
        let mut connected = false;
        let ended = connection(
            &url,
            &session_token,
            &mut commands,
            &events,
            &mut connected,
            &flags,
        )
        .await;
        flags.up.store(false, Ordering::Release);
        if connected {
            asking = false;
        }
        let ended = match ended {
            // The one connection that was to learn the reason did not:
            // the session is over all the same.
            Ended::Ask | Ended::Dropped | Ended::Wait(_) if asking => {
                Ended::Session(SessionEnd::Invalid)
            }
            other => other,
        };
        // Requests sent while it was down get no answer: they fail now.
        while let Ok(command) = commands.try_recv() {
            if let Command::Request { reply, state, .. } = command
                && state.abandon()
            {
                let _ = reply.send(Err(RequestError::NotSent));
            }
        }
        if connected {
            backoff = BACKOFF_MIN;
        }
        // Exponential backoff with jitter, so that the clients of an instance
        // do not all reconnect at the same instant after a restart.
        let jitter = u64::from(token::random_bytes::<1>()[0]) * 4;
        let wait = match ended {
            Ended::Wait(at_least) => backoff.max(at_least),
            _ => backoff,
        };
        let reconnect_at = tokio::time::Instant::now() + wait + Duration::from_millis(jitter);
        if matches!(ended, Ended::Ask) {
            asking = true;
            continue;
        }
        match ended {
            Ended::Stopped => return,
            // The task ends: nothing to keep alive while it waits.
            Ended::Session(reason) => {
                let _ = events.send(GatewayEvent::SessionEnded(reason)).await;
                return;
            }
            // Told while it waits to reconnect, never longer: an
            // application without room learns it from the next `Connected`,
            // which is never lost and tells everything again.
            Ended::Dropped if connected => {
                if let Ok(Err(_)) =
                    tokio::time::timeout_at(reconnect_at, events.send(GatewayEvent::Disconnected))
                        .await
                {
                    return;
                }
            }
            Ended::Dropped | Ended::Wait(_) | Ended::Ask => {}
        }
        tokio::time::sleep_until(reconnect_at).await;
        backoff = (backoff * 2).min(BACKOFF_MAX);
    }
}

fn encode(request_id: u64, payload: ClientPayload) -> Message {
    let frame = proto::ClientFrame {
        request_id,
        payload: Some(payload),
    };
    Message::Binary(frame.encode_to_vec().into())
}

/// Why the session of `session_token` ended, asked once with a `Hello`
/// (minor 10): the instance answers a session that ended for a reason it
/// keeps (a revoked device, a disabled account) with `SessionRevoked`.
/// `None` when it tells no reason, or cannot be reached. For a session the
/// REST API refused, which never says why.
pub async fn ended_session_reason(url: &Url, session_token: &B64) -> Option<SessionEnd> {
    let mut socket = open(url).await?;
    let hello = ClientPayload::Hello(proto::Hello {
        session_token: session_token.0.clone(),
        protocol_minor: GATEWAY_MINOR_VERSION,
        client_version: env!("CARGO_PKG_VERSION").to_owned(),
        client_platform: std::env::consts::OS.to_owned(),
    });
    socket.send(encode(1, hello)).await.ok()?;
    let reason = match next_frame(&mut socket, READY_TIMEOUT).await {
        Ok(proto::ServerFrame {
            payload: Some(ServerPayload::SessionRevoked(revoked)),
            ..
        }) => Some(session_end(revoked.reason)),
        _ => None,
    };
    let _ = socket.close(None).await;
    reason
}

async fn open(url: &Url) -> Option<Socket> {
    let mut request = url.as_str().into_client_request().ok()?;
    request
        .headers_mut()
        .insert("sec-websocket-protocol", GATEWAY_SUBPROTOCOL.parse().ok()?);
    let config = WebSocketConfig::default()
        .max_message_size(Some(DEFAULT_MAX_FRAME_BYTES as usize))
        .max_frame_size(Some(DEFAULT_MAX_FRAME_BYTES as usize));
    let attempt = tokio_tungstenite::connect_async_with_config(request, Some(config), false);
    match tokio::time::timeout(CONNECT_TIMEOUT, attempt).await {
        Ok(Ok((socket, _))) => Some(socket),
        _ => None,
    }
}

/// How a close ends the connection: 4002 ends the session, 4004 replaces
/// it, 4003 without `SessionRevoked` before it ends it for a reason to ask
/// ([`Ended::Ask`]); any other is worth reconnecting.
fn ended_by_close(code: Option<u16>) -> Ended {
    match code {
        Some(close_code::AUTHENTICATION_FAILED) => Ended::Session(SessionEnd::Invalid),
        Some(close_code::SESSION_REVOKED) => Ended::Ask,
        Some(close_code::REPLACED) => Ended::Session(SessionEnd::Replaced),
        _ => Ended::Dropped,
    }
}

/// Decodes the next server frame. `Err` says how the connection ended.
async fn next_frame(socket: &mut Socket, patience: Duration) -> Result<proto::ServerFrame, Ended> {
    loop {
        let message = match tokio::time::timeout(patience, socket.next()).await {
            Ok(Some(Ok(message))) => message,
            _ => return Err(Ended::Dropped),
        };
        match message {
            Message::Binary(bytes) => {
                return proto::ServerFrame::decode(bytes.as_ref()).map_err(|_| Ended::Dropped);
            }
            Message::Close(frame) => {
                let code = frame.map(|frame| u16::from(frame.code));
                return Err(ended_by_close(code));
            }
            Message::Ping(_) | Message::Pong(_) => {}
            // Text and raw frames are not part of the protocol.
            _ => return Err(Ended::Dropped),
        }
    }
}

fn uuid(bytes: &[u8]) -> Option<Uuid> {
    Uuid::from_slice(bytes).ok()
}

async fn connection(
    url: &Url,
    session_token: &B64,
    commands: &mut mpsc::Receiver<Command>,
    events: &mpsc::Sender<GatewayEvent>,
    connected: &mut bool,
    flags: &Flags,
) -> Ended {
    let Flags {
        up,
        connections,
        stall,
        welcomes_dropped,
    } = flags;
    let Some(mut socket) = open(url).await else {
        return Ended::Dropped;
    };

    let hello = ClientPayload::Hello(proto::Hello {
        session_token: session_token.0.clone(),
        protocol_minor: GATEWAY_MINOR_VERSION,
        client_version: env!("CARGO_PKG_VERSION").to_owned(),
        client_platform: std::env::consts::OS.to_owned(),
    });
    if socket.send(encode(1, hello)).await.is_err() {
        return Ended::Dropped;
    }
    let ready = match next_frame(&mut socket, READY_TIMEOUT).await {
        Ok(proto::ServerFrame {
            payload: Some(ServerPayload::Ready(ready)),
            ..
        }) => ready,
        // Too many `Hello`s: the session is still valid; reconnecting
        // later (task 10b: the device connects too often while it cannot
        // keep up, it must not end up signed out).
        Ok(proto::ServerFrame {
            payload: Some(ServerPayload::Error(error)),
            ..
        }) if error.code == proto::ErrorCode::RateLimited as i32 => {
            return Ended::Wait(Duration::from_millis(u64::from(error.retry_after_ms)));
        }
        // A session that ended for a reason the instance keeps (minor 10).
        Ok(proto::ServerFrame {
            payload: Some(ServerPayload::SessionRevoked(revoked)),
            ..
        }) => {
            return Ended::Session(session_end(revoked.reason));
        }
        // The instance answers an invalid session with an error, then closes.
        Ok(proto::ServerFrame {
            payload: Some(ServerPayload::Error(_)),
            ..
        }) => {
            return Ended::Session(SessionEnd::Invalid);
        }
        Ok(_) => return Ended::Dropped,
        Err(ended) => return ended,
    };

    let number = connections.fetch_add(1, Ordering::AcqRel) + 1;
    up.store(true, Ordering::Release);
    let new_devices = ready
        .new_devices
        .iter()
        .filter_map(|device| {
            Some(NewDevice {
                device_id: uuid(&device.device_id)?,
                created_at_ms: device.created_at_ms,
            })
        })
        .collect();
    let security_notices = ready
        .security_notices
        .iter()
        .filter_map(SecurityNotice::from_proto)
        .collect();
    // Never awaited either: if the application has no room for it, the
    // connection closes, and the next one, with its backoff, tells it all
    // again (`Ready`).
    // A new connection: its `Ready` gives every Welcome again.
    welcomes_dropped.store(false, Ordering::Release);
    let mut missed = Missed::noting(Arc::clone(welcomes_dropped));
    match deliver(
        events,
        GatewayEvent::Connected {
            new_devices,
            security_notices,
            instance_generation: ready.instance_generation,
            key_packages_remaining: ready.key_packages_remaining,
            server_time_ms: ready.server_time_ms,
            protocol_minor: ready.protocol_minor,
            message_retention_days: ready
                .limits
                .as_ref()
                .map_or(0, |limits| limits.message_retention_days),
            connection: number,
        },
        &mut missed,
    ) {
        Delivered::Yes => *connected = true,
        Delivered::Dropped | Delivered::Overflow => return Ended::Dropped,
        Delivered::Gone => return Ended::Stopped,
    }

    let interval = ready
        .limits
        .map_or(GATEWAY_HEARTBEAT_INTERVAL_MS, |limits| {
            limits.heartbeat_interval_ms
        })
        .clamp(1_000, GATEWAY_HEARTBEAT_INTERVAL_MS);
    let mut heartbeat = tokio::time::interval(Duration::from_millis(u64::from(interval)));
    heartbeat.tick().await;
    let patience = Duration::from_millis(GATEWAY_HEARTBEAT_TIMEOUT_MS);
    let mut request_id: u64 = 1;
    // Requests waiting for their answer. Dropped with the connection: their
    // callers get `Disconnected`.
    let mut pending: HashMap<u64, Reply> = HashMap::new();
    // `missed`: notifications of sequences and Welcomes dropped because the
    // client did not keep up; it is told as soon as there is room.

    loop {
        let stalled = stall.until();
        tokio::select! {
            // Tests: no request taken until the stall ends.
            () = tokio::time::sleep_until(stalled.unwrap_or_else(tokio::time::Instant::now)), if stalled.is_some() => {}
            () = stall.set(), if stalled.is_none() => {}
            _ = heartbeat.tick() => {
                // Requests whose callers stopped waiting: no answer will be
                // read for them.
                pending.retain(|_, reply| !reply.is_closed());
                // Events missed while the application had no room: told as
                // soon as it has, even if no other event comes.
                if missed.tell(events) == Delivered::Gone {
                    return Ended::Stopped;
                }
                request_id += 1;
                let frame = encode(request_id, ClientPayload::Heartbeat(proto::Heartbeat {}));
                if socket.send(frame).await.is_err() {
                    return Ended::Dropped;
                }
            }
            command = commands.recv(), if stalled.is_none() => {
                let payload = match command {
                    Some(Command::Request { payload, reply, state }) => {
                        // Its caller gave up before it could be sent: never.
                        if !state.send() {
                            continue;
                        }
                        request_id += 1;
                        if socket.send(encode(request_id, payload)).await.is_err() {
                            let _ = reply.send(Err(RequestError::Disconnected));
                            return Ended::Dropped;
                        }
                        pending.insert(request_id, reply);
                        continue;
                    }
                    Some(Command::Reconnect) => {
                        let _ = socket.close(None).await;
                        return Ended::Dropped;
                    }
                    Some(Command::AckDeviceList) => {
                        ClientPayload::AckDeviceList(proto::AckDeviceList {})
                    }
                    Some(Command::AckSecurityNotices(ids)) => {
                        ClientPayload::AckSecurityNotices(proto::AckSecurityNotices {
                            notice_ids: ids.iter().map(|id| id.as_bytes().to_vec()).collect(),
                        })
                    }
                    None => {
                        let _ = socket.close(None).await;
                        return Ended::Stopped;
                    }
                };
                request_id += 1;
                if socket.send(encode(request_id, payload)).await.is_err() {
                    return Ended::Dropped;
                }
            }
            frame = next_frame(&mut socket, patience) => {
                let frame = match frame {
                    Ok(frame) => frame,
                    Err(ended) => return ended,
                };
                if frame.request_id != 0
                    && let Some(reply) = pending.remove(&frame.request_id)
                {
                    let _ = reply.send(answer(frame.payload));
                    continue;
                }
                let event = match frame.payload {
                    Some(
                        ServerPayload::MessageEvent(proto::MessageEvent { message })
                        | ServerPayload::CommitEvent(proto::CommitEvent { message })
                        | ServerPayload::ProposalEvent(proto::ProposalEvent { message }),
                    ) => message.map(GatewayEvent::Sequenced),
                    Some(ServerPayload::WelcomeEvent(welcome)) => Some(GatewayEvent::Welcome(welcome)),
                    Some(ServerPayload::KeyPackagesLow(low)) => Some(GatewayEvent::KeyPackagesLow {
                        remaining: low.remaining,
                    }),
                    Some(ServerPayload::DeviceListChanged(change)) => {
                        uuid(&change.device_id).map(|device_id| {
                            if change.added {
                                GatewayEvent::DeviceAdded(device_id)
                            } else {
                                GatewayEvent::DeviceRemoved(device_id)
                            }
                        })
                    }
                    Some(ServerPayload::SecurityNotice(notice)) => {
                        SecurityNotice::from_proto(&notice).map(GatewayEvent::SecurityNotice)
                    }
                    Some(ServerPayload::FriendshipChanged(change)) => uuid(&change.user_id)
                        .zip(Relation::from_proto(change.state))
                        .map(|(user_id, relation)| GatewayEvent::FriendshipChanged {
                            user_id,
                            relation,
                        }),
                    Some(ServerPayload::ConversationCreated(created)) => {
                        let members: Option<Vec<Uuid>> =
                            created.member_user_ids.iter().map(|id| uuid(id)).collect();
                        uuid(&created.conversation_id).zip(members).map(
                            |(conversation_id, members)| GatewayEvent::ConversationCreated {
                                conversation_id,
                                members,
                            },
                        )
                    }
                    Some(ServerPayload::JoinConversation(join)) => uuid(&join.conversation_id)
                        .map(|conversation_id| GatewayEvent::JoinConversation { conversation_id }),
                    Some(ServerPayload::RecreateConversation(recreate)) => {
                        uuid(&recreate.conversation_id).map(|conversation_id| {
                            GatewayEvent::RecreateConversation { conversation_id }
                        })
                    }
                    Some(ServerPayload::UserDevicesChanged(change)) => uuid(&change.user_id)
                        .zip(uuid(&change.device_id))
                        .map(|(user_id, device_id)| GatewayEvent::UserDevicesChanged {
                            user_id,
                            device_id,
                            added: change.added,
                        }),
                    Some(ServerPayload::SessionRevoked(revoked)) => {
                        return Ended::Session(session_end(revoked.reason));
                    }
                    // Acks, heartbeat acks, errors and payloads this version
                    // does not know: nothing to tell the application.
                    _ => None,
                };
                if let Some(event) = event {
                    match deliver(events, event, &mut missed) {
                        Delivered::Yes | Delivered::Dropped => {}
                        // An event that cannot be read again otherwise: the
                        // connection closes; the next one's `Ready` gives
                        // it again, and the engine reads every sequence
                        // again, as after any reconnection.
                        Delivered::Overflow => {
                            tracing::warn!("the application did not keep up: reconnecting");
                            return Ended::Dropped;
                        }
                        Delivered::Gone => return Ended::Stopped,
                    }
                }
            }
        }
    }
}

/// What became of an event.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Delivered {
    Yes,
    /// Dropped (a notification of a sequence, or a Welcome), and its
    /// signal owed.
    Dropped,
    /// The queue was full, for an event that cannot be dropped: the
    /// connection must close.
    Overflow,
    /// The receiver is gone.
    Gone,
}

/// What a queue dropped and still owes the client a word of.
#[derive(Debug, Default)]
pub(crate) struct Missed {
    /// Notifications of sequences: [`GatewayEvent::EventsMissed`].
    sequences: bool,
    /// Welcomes: [`GatewayEvent::WelcomesMissed`].
    welcomes: bool,
    /// Set at once when a Welcome is dropped, read by the engine before it
    /// concludes a barrier: the signal may wait for room, this never does.
    dropped: Option<Arc<AtomicBool>>,
}

impl Missed {
    /// Owing nothing yet, `dropped` set when a Welcome is dropped.
    pub(crate) fn noting(dropped: Arc<AtomicBool>) -> Self {
        Self {
            dropped: Some(dropped),
            ..Self::default()
        }
    }

    /// Tells what is owed, as far as there is room; `Gone` if the receiver
    /// is.
    pub(crate) fn tell(&mut self, events: &mpsc::Sender<GatewayEvent>) -> Delivered {
        use mpsc::error::TrySendError;
        for (owed, signal) in [
            (&mut self.sequences, GatewayEvent::EventsMissed),
            (&mut self.welcomes, GatewayEvent::WelcomesMissed),
        ] {
            if *owed {
                match events.try_send(signal) {
                    Ok(()) => *owed = false,
                    Err(TrySendError::Full(_)) => {}
                    Err(TrySendError::Closed(_)) => return Delivered::Gone,
                }
            }
        }
        Delivered::Yes
    }

    /// Whether a signal is still owed.
    pub(crate) fn owed(&self) -> bool {
        self.sequences || self.welcomes
    }

    /// Drops `event` if its kind may be: a notification of a sequence,
    /// which `FetchMessages` reads again, or a Welcome, which the next
    /// `Ready` gives again. A closed list: every other kind, and any kind
    /// added later, is never dropped (problem A of the check of the review
    /// of task 10a).
    fn drop_if_may(&mut self, event: &GatewayEvent) -> Delivered {
        match event {
            GatewayEvent::Sequenced(_) => {
                self.sequences = true;
                Delivered::Dropped
            }
            GatewayEvent::Welcome(_) => {
                self.welcomes = true;
                if let Some(dropped) = &self.dropped {
                    dropped.store(true, Ordering::Release);
                }
                Delivered::Dropped
            }
            _ => Delivered::Overflow,
        }
    }
}

/// Hands an event to the client without ever waiting for it: the
/// connection's loop keeps reading answers and sending heartbeats whatever
/// the client does. A notification of a sequence takes at most
/// [`SEQUENCES_ROOM`] places of the queue; when it does not fit, it is
/// dropped and the client told with [`GatewayEvent::EventsMissed`]; a
/// Welcome that does not fit, with [`GatewayEvent::WelcomesMissed`]; any
/// other event closes the connection ([`Delivered::Overflow`]), whose next
/// `Ready` gives it again.
pub(crate) fn deliver(
    events: &mpsc::Sender<GatewayEvent>,
    event: GatewayEvent,
    missed: &mut Missed,
) -> Delivered {
    use mpsc::error::TrySendError;
    if missed.tell(events) == Delivered::Gone {
        return Delivered::Gone;
    }
    let used = events.max_capacity() - events.capacity();
    if matches!(event, GatewayEvent::Sequenced(_))
        && (missed.sequences || used >= SEQUENCES_ROOM.min(events.max_capacity()))
    {
        return missed.drop_if_may(&event);
    }
    if matches!(event, GatewayEvent::Welcome(_)) && missed.welcomes {
        // In order: once one is dropped, the next Welcomes wait for the
        // replay too.
        return missed.drop_if_may(&event);
    }
    match events.try_send(event) {
        Ok(()) => Delivered::Yes,
        Err(TrySendError::Full(event)) => missed.drop_if_may(&event),
        Err(TrySendError::Closed(_)) => Delivered::Gone,
    }
}

/// The answer to a request: its payload, or the instance's refusal.
fn answer(payload: Option<ServerPayload>) -> Result<ServerPayload, RequestError> {
    match payload {
        Some(ServerPayload::Error(error)) => Err(RequestError::Refused {
            code: proto::ErrorCode::try_from(error.code).unwrap_or(proto::ErrorCode::Unspecified),
            retry_after_ms: error.retry_after_ms,
            current_epoch: error.current_epoch,
        }),
        Some(payload) => Ok(payload),
        None => Err(RequestError::Unexpected),
    }
}

fn session_end(reason: i32) -> SessionEnd {
    match proto::RevocationReason::try_from(reason) {
        Ok(proto::RevocationReason::Revoked) => SessionEnd::Revoked,
        Ok(proto::RevocationReason::CredentialsChanged) => SessionEnd::CredentialsChanged,
        Ok(proto::RevocationReason::AccountDisabled) => SessionEnd::AccountDisabled,
        Ok(proto::RevocationReason::Replaced) => SessionEnd::Replaced,
        Ok(proto::RevocationReason::Unspecified) | Err(_) => SessionEnd::Invalid,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn close_codes_that_end_the_session_stop_reconnection() {
        assert!(matches!(
            ended_by_close(Some(4002)),
            Ended::Session(SessionEnd::Invalid)
        ));
        // Without `SessionRevoked` before it: asked once (minor 10).
        assert!(matches!(ended_by_close(Some(4003)), Ended::Ask));
        assert!(matches!(
            ended_by_close(Some(4004)),
            Ended::Session(SessionEnd::Replaced)
        ));
        // Timeouts, malformed frames and plain closes are worth a retry.
        for code in [
            None,
            Some(1000),
            Some(1006),
            Some(4001),
            Some(4006),
            Some(4008),
        ] {
            assert!(matches!(ended_by_close(code), Ended::Dropped), "{code:?}");
        }
    }

    /// A request while the gateway is not connected fails at once, with
    /// nothing sent: the caller may send it again later.
    #[tokio::test]
    async fn a_request_without_a_connection_fails_at_once() {
        // Nothing listens there: the gateway never connects.
        let url = Url::parse("ws://127.0.0.1:9/gateway/v1").unwrap();
        let (gateway, _events) = Gateway::start(url, B64(vec![0; 32])).unwrap();
        assert!(!gateway.is_connected());
        let answer = tokio::time::timeout(
            Duration::from_secs(1),
            gateway.request(ClientPayload::Heartbeat(proto::Heartbeat {})),
        )
        .await
        .expect("answered at once");
        assert_eq!(answer, Err(RequestError::NotSent));
    }

    /// What a fake instance does with each frame of the client after its
    /// `Ready`: the frames to send back, or `None` to close.
    type Script = Box<dyn FnMut(proto::ClientFrame) -> Option<Vec<proto::ServerFrame>> + Send>;

    fn server_frame(request_id: u64, payload: ServerPayload) -> proto::ServerFrame {
        proto::ServerFrame {
            request_id,
            payload: Some(payload),
        }
    }

    fn ack(request_id: u64) -> proto::ServerFrame {
        server_frame(request_id, ServerPayload::Ack(proto::Ack {}))
    }

    /// A fake instance on the loopback: answers `Hello` with `Ready`
    /// (heartbeats every second), then follows `script`. Returns the
    /// gateway's URL, and the frames the client sent.
    async fn fake_instance(
        script: Script,
    ) -> (Url, Arc<std::sync::Mutex<Vec<proto::ClientFrame>>>) {
        let (url, received, _) =
            fake_instance_with(Box::new(|_| proto::Ready::default()), script).await;
        (url, received)
    }

    /// The `Ready` of each connection, by its number from 0.
    type Readies = Box<dyn Fn(usize) -> proto::Ready + Send + Sync>;

    /// [`fake_instance`], accepting connection after connection, each with
    /// its `Ready` from `readies`, and counting them.
    #[expect(
        clippy::result_large_err,
        reason = "the handshake callback's type is tungstenite's"
    )]
    async fn fake_instance_with(
        readies: Readies,
        script: Script,
    ) -> (
        Url,
        Arc<std::sync::Mutex<Vec<proto::ClientFrame>>>,
        Arc<std::sync::atomic::AtomicUsize>,
    ) {
        use tokio_tungstenite::tungstenite::handshake::server::{Request, Response};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = Url::parse(&format!(
            "ws://{}/gateway/v1",
            listener.local_addr().unwrap()
        ))
        .unwrap();
        let received = Arc::new(std::sync::Mutex::new(Vec::new()));
        let log = Arc::clone(&received);
        let connections = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let count = Arc::clone(&connections);
        let script = Arc::new(std::sync::Mutex::new(script));
        let readies = Arc::new(readies);
        tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    return;
                };
                let number = count.fetch_add(1, Ordering::SeqCst);
                let (log, script, readies) =
                    (Arc::clone(&log), Arc::clone(&script), Arc::clone(&readies));
                tokio::spawn(async move {
                    let mut socket = tokio_tungstenite::accept_hdr_async(
                        stream,
                        |_: &Request, mut response: Response| {
                            response.headers_mut().insert(
                                "sec-websocket-protocol",
                                GATEWAY_SUBPROTOCOL.parse().unwrap(),
                            );
                            Ok(response)
                        },
                    )
                    .await
                    .unwrap();
                    let send =
                        |frame: proto::ServerFrame| Message::Binary(frame.encode_to_vec().into());
                    let Some(Ok(Message::Binary(hello))) = socket.next().await else {
                        return;
                    };
                    let hello = proto::ClientFrame::decode(hello.as_ref()).unwrap();
                    let ready = proto::Ready {
                        limits: Some(proto::Limits {
                            heartbeat_interval_ms: 1_000,
                            ..proto::Limits::default()
                        }),
                        ..readies(number)
                    };
                    socket
                        .send(send(server_frame(
                            hello.request_id,
                            ServerPayload::Ready(ready),
                        )))
                        .await
                        .unwrap();
                    while let Some(Ok(message)) = socket.next().await {
                        let Message::Binary(bytes) = message else {
                            continue;
                        };
                        let frame = proto::ClientFrame::decode(bytes.as_ref()).unwrap();
                        log.lock().unwrap().push(frame.clone());
                        let answer = (script.lock().unwrap())(frame);
                        match answer {
                            Some(frames) => {
                                for frame in frames {
                                    if socket.send(send(frame)).await.is_err() {
                                        return;
                                    }
                                }
                            }
                            None => return,
                        }
                    }
                });
            }
        });
        (url, received, connections)
    }

    /// Connects a gateway to `url`; requests wait `timeout` at most.
    async fn connected(url: Url, timeout: Duration) -> (Gateway, mpsc::Receiver<GatewayEvent>) {
        let (gateway, mut events) =
            Gateway::start_with(url, B64(vec![0; 32]), timeout, EVENT_QUEUE, Arc::default())
                .unwrap();
        assert!(matches!(
            events.recv().await.unwrap(),
            GatewayEvent::Connected { .. }
        ));
        (gateway, events)
    }

    fn is_heartbeat(frame: &proto::ClientFrame) -> bool {
        matches!(frame.payload, Some(ClientPayload::Heartbeat(_)))
    }

    /// Review of task 10a, point 16: a request gets its answer; an answer of
    /// another kind is `Unexpected`; an answer to an identifier nobody waits
    /// for is ignored.
    #[tokio::test]
    async fn answers_reach_their_request_and_nothing_else() {
        let (url, _) = fake_instance(Box::new(|frame| {
            Some(match frame.payload {
                Some(ClientPayload::FetchGroupInfo(_)) => vec![ack(frame.request_id)],
                Some(ClientPayload::FetchMessages(_)) => vec![
                    ack(999),
                    server_frame(
                        frame.request_id,
                        ServerPayload::MessageBatch(proto::MessageBatch::default()),
                    ),
                ],
                _ => Vec::new(),
            })
        }))
        .await;
        let (gateway, _events) = connected(url, REQUEST_TIMEOUT).await;
        assert_eq!(
            gateway
                .fetch_messages(proto::FetchMessages::default())
                .await,
            Ok(proto::MessageBatch::default())
        );
        assert_eq!(
            gateway
                .fetch_group_info(proto::FetchGroupInfo::default())
                .await,
            Err(RequestError::Unexpected)
        );
    }

    /// Review of task 10a, points 3 and 16: a request sent and left without
    /// an answer is `TimedOut` (its result unknown); one sent when the
    /// connection drops is `Disconnected`.
    #[tokio::test]
    async fn an_unanswered_request_times_out_and_a_lost_one_is_disconnected() {
        let (url, _) = fake_instance(Box::new(|frame| match frame.payload {
            Some(ClientPayload::FetchMessages(_)) => Some(Vec::new()),
            Some(ClientPayload::FetchGroupInfo(_)) => None,
            _ => Some(Vec::new()),
        }))
        .await;
        let (gateway, _events) = connected(url, Duration::from_millis(300)).await;
        assert_eq!(
            gateway
                .fetch_messages(proto::FetchMessages::default())
                .await,
            Err(RequestError::TimedOut)
        );
        assert_eq!(
            gateway
                .fetch_group_info(proto::FetchGroupInfo::default())
                .await,
            Err(RequestError::Disconnected)
        );
    }

    /// Review of task 10a, point 3: a request its caller gave up on before
    /// it could be sent is never sent.
    #[test]
    fn an_abandoned_request_is_never_sent() {
        let state = RequestState::default();
        assert!(state.abandon());
        assert!(!state.send());
        let state = RequestState::default();
        assert!(state.send());
        assert!(!state.abandon(), "sent first: its result is unknown");
        assert!(state.was_sent());
    }

    /// Review of task 10a, point 3, in the connection's loop: a request
    /// whose caller gave up while it waited in the queue is not sent; the
    /// next one is.
    #[tokio::test]
    async fn the_connection_skips_an_abandoned_request() {
        let (url, received) = fake_instance(Box::new(|frame| {
            Some(match frame.payload {
                Some(ClientPayload::FetchMessages(_)) => vec![server_frame(
                    frame.request_id,
                    ServerPayload::MessageBatch(proto::MessageBatch::default()),
                )],
                _ => Vec::new(),
            })
        }))
        .await;
        let (gateway, _events) = connected(url, REQUEST_TIMEOUT).await;
        let state = Arc::new(RequestState::default());
        assert!(state.abandon());
        let (reply, _answer) = oneshot::channel();
        gateway
            .commands
            .send(Command::Request {
                payload: ClientPayload::FetchGroupInfo(proto::FetchGroupInfo::default()),
                reply,
                state,
            })
            .await
            .unwrap();
        assert!(
            gateway
                .fetch_messages(proto::FetchMessages::default())
                .await
                .is_ok()
        );
        let sent = received.lock().unwrap().clone();
        assert!(
            sent.iter()
                .all(|frame| !matches!(frame.payload, Some(ClientPayload::FetchGroupInfo(_)))),
            "the abandoned request was sent"
        );
        assert!(
            sent.iter()
                .any(|frame| matches!(frame.payload, Some(ClientPayload::FetchMessages(_))))
        );
    }

    /// Review of task 10a, point 4, and problem A of its check: a burst of
    /// notifications of sequences the application does not read blocks
    /// neither the answers nor the heartbeats, and closes no connection;
    /// those that did not fit are dropped, and the application is told
    /// (`EventsMissed`).
    #[tokio::test]
    async fn a_burst_of_events_never_blocks_the_connection() {
        let (url, received, connections) = fake_instance_with(
            Box::new(|_| proto::Ready::default()),
            Box::new(|frame| {
                Some(match frame.payload {
                    Some(ClientPayload::FetchMessages(_)) => {
                        let burst = u64::try_from(EVENT_QUEUE).unwrap() + 300;
                        let mut frames: Vec<_> = (1..=burst)
                            .map(|seq| {
                                server_frame(
                                    0,
                                    ServerPayload::CommitEvent(proto::CommitEvent {
                                        message: Some(proto::StoredMessage {
                                            seq,
                                            ..proto::StoredMessage::default()
                                        }),
                                    }),
                                )
                            })
                            .collect();
                        frames.push(server_frame(
                            frame.request_id,
                            ServerPayload::MessageBatch(proto::MessageBatch::default()),
                        ));
                        frames
                    }
                    Some(ClientPayload::Heartbeat(_)) => vec![server_frame(
                        frame.request_id,
                        ServerPayload::HeartbeatAck(proto::HeartbeatAck::default()),
                    )],
                    _ => Vec::new(),
                })
            }),
        )
        .await;
        let (gateway, mut events) = connected(url, Duration::from_secs(5)).await;
        // Nobody reads the events meanwhile.
        assert!(
            gateway
                .fetch_messages(proto::FetchMessages::default())
                .await
                .is_ok()
        );
        let heartbeats = || {
            received
                .lock()
                .unwrap()
                .iter()
                .filter(|frame| is_heartbeat(frame))
                .count()
        };
        let before = heartbeats();
        tokio::time::sleep(Duration::from_millis(2_500)).await;
        assert!(heartbeats() > before, "the heartbeats went on");

        let mut sequenced = 0;
        while let Ok(event) = events.try_recv() {
            match event {
                GatewayEvent::Sequenced(_) => sequenced += 1,
                GatewayEvent::EventsMissed => {}
                other => panic!("unexpected {other:?}"),
            }
        }
        assert!(sequenced < EVENT_QUEUE + 300, "{sequenced}");
        // Room again: told what it missed, at the next heartbeat at most.
        let told = tokio::time::timeout(Duration::from_secs(3), async {
            loop {
                if events.recv().await == Some(GatewayEvent::EventsMissed) {
                    return;
                }
            }
        })
        .await;
        assert!(told.is_ok(), "never told of the missed events");
        assert_eq!(connections.load(Ordering::SeqCst), 1, "no reconnection");
    }

    /// Problem A of the check of the review of task 10a: an event that no
    /// request reads again (here `DeviceAdded`), which finds the queue full,
    /// is never dropped: the connection closes and opens again, with its
    /// backoff, and the next `Ready` gives the device again.
    #[tokio::test]
    async fn an_event_that_cannot_be_dropped_reconnects_instead() {
        const DEVICE: [u8; 16] = [7; 16];
        let (url, _, connections) = fake_instance_with(
            Box::new(|number| proto::Ready {
                // The instance lists the device not seen yet at every
                // connection after the first.
                new_devices: if number == 0 {
                    Vec::new()
                } else {
                    vec![proto::DeviceSummary {
                        device_id: DEVICE.to_vec(),
                        created_at_ms: 1,
                        ..proto::DeviceSummary::default()
                    }]
                },
                ..proto::Ready::default()
            }),
            Box::new(|frame| {
                Some(match frame.payload {
                    Some(ClientPayload::FetchMessages(_)) => {
                        let mut frames: Vec<_> = (1..=u64::try_from(EVENT_QUEUE).unwrap())
                            .map(|seq| {
                                server_frame(
                                    0,
                                    ServerPayload::MessageEvent(proto::MessageEvent {
                                        message: Some(proto::StoredMessage {
                                            seq,
                                            ..proto::StoredMessage::default()
                                        }),
                                    }),
                                )
                            })
                            .collect();
                        frames.push(server_frame(
                            0,
                            ServerPayload::DeviceListChanged(proto::DeviceListChanged {
                                device_id: DEVICE.to_vec(),
                                added: true,
                            }),
                        ));
                        frames
                    }
                    _ => Vec::new(),
                })
            }),
        )
        .await;
        let (gateway, mut events) = connected(url, Duration::from_secs(5)).await;
        // Nobody reads: the queue fills with notifications, then the device.
        let _ = gateway
            .fetch_messages(proto::FetchMessages::default())
            .await;
        let reconnected = tokio::time::timeout(Duration::from_secs(5), async {
            while connections.load(Ordering::SeqCst) < 2 {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await;
        assert!(reconnected.is_ok(), "the connection never closed");
        // The application reads again: the device comes with a `Connected`.
        let told = tokio::time::timeout(Duration::from_secs(10), async {
            loop {
                match events.recv().await {
                    Some(GatewayEvent::Connected { new_devices, .. })
                        if new_devices
                            .iter()
                            .any(|device| device.device_id == Uuid::from_bytes(DEVICE)) =>
                    {
                        return;
                    }
                    Some(_) => {}
                    None => panic!("the gateway stopped"),
                }
            }
        })
        .await;
        assert!(told.is_ok(), "the new device was never told");
    }

    /// Problem A and the final review of 10b: the events that may be
    /// dropped are a closed list, each with its own signal; a notification
    /// of a sequence never takes more than its room.
    #[test]
    fn only_sequences_and_welcomes_may_be_dropped_each_told() {
        let (events, mut queue) = mpsc::channel(4);
        let dropped = Arc::new(AtomicBool::new(false));
        let mut missed = Missed::noting(Arc::clone(&dropped));
        for _ in 0..4 {
            assert_eq!(
                deliver(&events, GatewayEvent::DeviceAdded(Uuid::nil()), &mut missed),
                Delivered::Yes
            );
        }
        assert_eq!(
            deliver(
                &events,
                GatewayEvent::Sequenced(proto::StoredMessage::default()),
                &mut missed
            ),
            Delivered::Dropped
        );
        assert_eq!(
            deliver(
                &events,
                GatewayEvent::Welcome(proto::WelcomeEvent::default()),
                &mut missed
            ),
            Delivered::Dropped
        );
        // Known at once, before its signal finds room.
        assert!(dropped.load(Ordering::Acquire));
        for event in [
            GatewayEvent::DeviceAdded(Uuid::nil()),
            GatewayEvent::KeyPackagesLow { remaining: 1 },
            GatewayEvent::JoinConversation {
                conversation_id: Uuid::nil(),
            },
            GatewayEvent::EventsMissed,
            GatewayEvent::Disconnected,
        ] {
            assert_eq!(
                deliver(&events, event.clone(), &mut missed),
                Delivered::Overflow,
                "{event:?}"
            );
        }
        // Room again: each signal told, apart.
        while queue.try_recv().is_ok() {}
        assert!(missed.owed());
        assert_eq!(missed.tell(&events), Delivered::Yes);
        assert_eq!(queue.try_recv().unwrap(), GatewayEvent::EventsMissed);
        assert_eq!(queue.try_recv().unwrap(), GatewayEvent::WelcomesMissed);
        assert!(!missed.owed());
    }

    /// A new connection clears what the previous one dropped: its `Ready`
    /// gives every Welcome again.
    #[tokio::test]
    async fn a_connection_clears_the_welcomes_dropped_before_it() {
        let (url, _) = fake_instance(Box::new(|_| Some(Vec::new()))).await;
        let dropped = Arc::new(AtomicBool::new(true));
        let (_gateway, mut events) = Gateway::start_with(
            url,
            B64(vec![0; 32]),
            Duration::from_secs(5),
            EVENT_QUEUE,
            Arc::clone(&dropped),
        )
        .unwrap();
        assert!(matches!(
            events.recv().await.unwrap(),
            GatewayEvent::Connected { .. }
        ));
        assert!(!dropped.load(Ordering::Acquire));
    }

    /// Final review of 10b, minor 4: notifications of sequences take at most
    /// their room of a queue, whatever room is left: past it they are
    /// dropped, while other events still fit.
    #[test]
    fn notifications_of_sequences_keep_to_their_room() {
        let (events, _queue) = mpsc::channel(SEQUENCES_ROOM + 10);
        let mut missed = Missed::default();
        for _ in 0..SEQUENCES_ROOM {
            assert_eq!(
                deliver(
                    &events,
                    GatewayEvent::Sequenced(proto::StoredMessage::default()),
                    &mut missed
                ),
                Delivered::Yes
            );
        }
        assert_eq!(
            deliver(
                &events,
                GatewayEvent::Sequenced(proto::StoredMessage::default()),
                &mut missed
            ),
            Delivered::Dropped
        );
        assert_eq!(
            deliver(&events, GatewayEvent::DeviceAdded(Uuid::nil()), &mut missed),
            Delivered::Yes
        );
    }

    /// An answer is the request's payload, or the instance's refusal with
    /// its code, its wait and the group's epoch.
    #[test]
    fn an_answer_is_a_payload_or_a_typed_refusal() {
        let ack = ServerPayload::Ack(proto::Ack {});
        assert_eq!(answer(Some(ack.clone())), Ok(ack));
        let refusal = ServerPayload::Error(proto::Error {
            code: proto::ErrorCode::StaleEpoch.into(),
            message: "for a past epoch".to_owned(),
            retry_after_ms: 0,
            current_epoch: 4,
        });
        assert_eq!(
            answer(Some(refusal)),
            Err(RequestError::Refused {
                code: proto::ErrorCode::StaleEpoch,
                retry_after_ms: 0,
                current_epoch: 4,
            })
        );
        assert_eq!(answer(None), Err(RequestError::Unexpected));
    }

    #[test]
    fn notices_of_an_unknown_kind_are_still_shown() {
        let id = Uuid::from_u128(3);
        let notice = |kind: i32| proto::SecurityNotice {
            kind,
            notice_id: id.as_bytes().to_vec(),
            created_at_ms: 42,
            backup_taken_at_ms: 0,
        };
        let kind = |value: i32| SecurityNotice::from_proto(&notice(value)).map(|n| n.kind);

        assert_eq!(kind(1), Some(SecurityNoticeKind::TotpDisabledByAdmin));
        assert_eq!(kind(2), Some(SecurityNoticeKind::PasswordChanged));
        assert_eq!(kind(3), Some(SecurityNoticeKind::AccountRecovered));
        assert_eq!(kind(4), Some(SecurityNoticeKind::DeviceRevoked));
        assert_eq!(kind(5), Some(SecurityNoticeKind::RecoveryKeyReplaced));
        assert_eq!(kind(6), Some(SecurityNoticeKind::InstanceRestored));
        assert_eq!(kind(7), Some(SecurityNoticeKind::InstanceRestoredAdmin));
        assert_eq!(kind(0), Some(SecurityNoticeKind::Other));
        assert_eq!(kind(99), Some(SecurityNoticeKind::Other));

        // A notice that cannot be acknowledged (an instance older than minor
        // 1 sends no identifier) is dropped rather than shown for ever.
        let unidentified = proto::SecurityNotice {
            kind: 1,
            notice_id: Vec::new(),
            created_at_ms: 0,
            backup_taken_at_ms: 0,
        };
        assert_eq!(SecurityNotice::from_proto(&unidentified), None);

        // The date of the backup, for a restore only; 0 is unknown.
        let restored = |backup_taken_at_ms| proto::SecurityNotice {
            kind: 6,
            backup_taken_at_ms,
            ..notice(6)
        };
        let backup = |notice: proto::SecurityNotice| {
            SecurityNotice::from_proto(&notice).map(|n| n.backup_taken_at_ms)
        };
        assert_eq!(backup(restored(1_700)), Some(Some(1_700)));
        assert_eq!(backup(restored(0)), Some(None));
        assert_eq!(
            backup(proto::SecurityNotice {
                backup_taken_at_ms: 1_700,
                ..notice(2)
            }),
            Some(None)
        );
    }

    #[test]
    fn unknown_revocation_reasons_still_end_the_session() {
        assert_eq!(session_end(1), SessionEnd::Revoked);
        assert_eq!(session_end(2), SessionEnd::CredentialsChanged);
        assert_eq!(session_end(3), SessionEnd::AccountDisabled);
        assert_eq!(session_end(4), SessionEnd::Replaced);
        assert_eq!(session_end(0), SessionEnd::Invalid);
        assert_eq!(session_end(99), SessionEnd::Invalid);
    }

    /// Task 10b: a `Hello` the instance turns away (`RATE_LIMITED`, too
    /// many connections in a minute) never ends the session: the device
    /// reconnects once the instance's wait is over.
    #[tokio::test]
    #[expect(
        clippy::result_large_err,
        reason = "the handshake callback's type is tungstenite's"
    )]
    async fn a_hello_turned_away_reconnects_after_the_wait() {
        use tokio_tungstenite::tungstenite::handshake::server::{Request, Response};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = Url::parse(&format!(
            "ws://{}/gateway/v1",
            listener.local_addr().unwrap()
        ))
        .unwrap();
        let times = Arc::new(std::sync::Mutex::new(Vec::new()));
        let seen = Arc::clone(&times);
        tokio::spawn(async move {
            for number in 0.. {
                let Ok((stream, _)) = listener.accept().await else {
                    return;
                };
                seen.lock().unwrap().push(tokio::time::Instant::now());
                let mut socket = tokio_tungstenite::accept_hdr_async(
                    stream,
                    |_: &Request, mut response: Response| {
                        response.headers_mut().insert(
                            "sec-websocket-protocol",
                            GATEWAY_SUBPROTOCOL.parse().unwrap(),
                        );
                        Ok(response)
                    },
                )
                .await
                .unwrap();
                let Some(Ok(Message::Binary(hello))) = socket.next().await else {
                    return;
                };
                let hello = proto::ClientFrame::decode(hello.as_ref()).unwrap();
                let payload = if number == 0 {
                    ServerPayload::Error(proto::Error {
                        code: proto::ErrorCode::RateLimited as i32,
                        message: "connecting too often".to_owned(),
                        retry_after_ms: 1_500,
                        current_epoch: 0,
                    })
                } else {
                    ServerPayload::Ready(proto::Ready::default())
                };
                let frame = server_frame(hello.request_id, payload);
                socket
                    .send(Message::Binary(frame.encode_to_vec().into()))
                    .await
                    .unwrap();
                if number == 0 {
                    let _ = socket.close(None).await;
                } else {
                    // Kept open until the test ends.
                    tokio::spawn(async move { while socket.next().await.is_some() {} });
                }
            }
        });
        let (_gateway, mut events) = Gateway::start(url, B64(vec![0; 32])).unwrap();
        let first = tokio::time::timeout(Duration::from_secs(10), events.recv())
            .await
            .unwrap()
            .unwrap();
        assert!(matches!(first, GatewayEvent::Connected { .. }), "{first:?}");
        let times = times.lock().unwrap().clone();
        assert_eq!(times.len(), 2);
        assert!(times[1] - times[0] >= Duration::from_millis(1_500));
    }

    /// How a fake instance answers each `Hello`, in turn.
    #[derive(Clone, Copy)]
    enum Turn {
        /// `Ready`, then 4003 without `SessionRevoked` at the first request.
        ReadyThenBareClose,
        /// `SessionRevoked` (revoked device), then 4003 (minor 10).
        Revoked,
        /// 4003 without anything before it.
        BareClose,
    }

    /// A fake instance that answers its connections by `turns`, in order
    /// (the last one repeats), and counts them.
    #[expect(
        clippy::result_large_err,
        reason = "the handshake callback's type is tungstenite's"
    )]
    async fn revoking_instance(turns: Vec<Turn>) -> (Url, Arc<std::sync::atomic::AtomicUsize>) {
        use tokio_tungstenite::tungstenite::handshake::server::{Request, Response};
        use tokio_tungstenite::tungstenite::protocol::CloseFrame as Close;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = Url::parse(&format!(
            "ws://{}/gateway/v1",
            listener.local_addr().unwrap()
        ))
        .unwrap();
        let connections = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let count = Arc::clone(&connections);
        tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    return;
                };
                let number = count.fetch_add(1, Ordering::SeqCst);
                let turn = turns[number.min(turns.len() - 1)];
                tokio::spawn(async move {
                    let mut socket = tokio_tungstenite::accept_hdr_async(
                        stream,
                        |_: &Request, mut response: Response| {
                            response.headers_mut().insert(
                                "sec-websocket-protocol",
                                GATEWAY_SUBPROTOCOL.parse().unwrap(),
                            );
                            Ok(response)
                        },
                    )
                    .await
                    .unwrap();
                    let send =
                        |frame: proto::ServerFrame| Message::Binary(frame.encode_to_vec().into());
                    let close = Message::Close(Some(Close {
                        code: close_code::SESSION_REVOKED.into(),
                        reason: "".into(),
                    }));
                    let Some(Ok(Message::Binary(hello))) = socket.next().await else {
                        return;
                    };
                    let hello = proto::ClientFrame::decode(hello.as_ref()).unwrap();
                    match turn {
                        Turn::ReadyThenBareClose => {
                            let ready = proto::Ready {
                                limits: Some(proto::Limits {
                                    heartbeat_interval_ms: 1_000,
                                    ..proto::Limits::default()
                                }),
                                ..proto::Ready::default()
                            };
                            let _ = socket
                                .send(send(server_frame(
                                    hello.request_id,
                                    ServerPayload::Ready(ready),
                                )))
                                .await;
                            let _ = socket.next().await;
                        }
                        Turn::Revoked => {
                            let _ = socket
                                .send(send(server_frame(
                                    hello.request_id,
                                    ServerPayload::SessionRevoked(proto::SessionRevoked {
                                        reason: proto::RevocationReason::Revoked.into(),
                                    }),
                                )))
                                .await;
                        }
                        Turn::BareClose => {}
                    }
                    let _ = socket.send(close).await;
                    while let Some(Ok(_)) = socket.next().await {}
                });
            }
        });
        (url, connections)
    }

    /// The next event that is not `Disconnected`, within 10 seconds.
    async fn ending(events: &mut mpsc::Receiver<GatewayEvent>) -> GatewayEvent {
        tokio::time::timeout(Duration::from_secs(10), async {
            loop {
                match events.recv().await.unwrap() {
                    GatewayEvent::Disconnected => {}
                    event => return event,
                }
            }
        })
        .await
        .expect("the session did not end")
    }

    /// Minor 10: a `Hello` answered with `SessionRevoked` ends the session
    /// for that reason (a device revoked while it was offline learns it).
    #[tokio::test]
    async fn a_hello_answered_with_its_revocation_ends_the_session_as_revoked() {
        let (url, connections) = revoking_instance(vec![Turn::Revoked]).await;
        let (_gateway, mut events) = Gateway::start_with(
            url,
            B64(vec![0; 32]),
            REQUEST_TIMEOUT,
            EVENT_QUEUE,
            Arc::default(),
        )
        .unwrap();
        assert_eq!(
            ending(&mut events).await,
            GatewayEvent::SessionEnded(SessionEnd::Revoked)
        );
        assert_eq!(connections.load(Ordering::SeqCst), 1);
    }

    /// A 4003 without `SessionRevoked` before it: connected again once to
    /// learn the reason, which the `Hello`'s answer gives.
    #[tokio::test]
    async fn a_close_without_its_reason_asks_for_it_once() {
        let (url, connections) =
            revoking_instance(vec![Turn::ReadyThenBareClose, Turn::Revoked]).await;
        let (gateway, mut events) = connected(url, REQUEST_TIMEOUT).await;
        let _ = gateway
            .request(ClientPayload::Heartbeat(proto::Heartbeat {}))
            .await;
        assert_eq!(
            ending(&mut events).await,
            GatewayEvent::SessionEnded(SessionEnd::Revoked)
        );
        assert_eq!(connections.load(Ordering::SeqCst), 2);
    }

    /// The one connection that was to learn the reason closes without it
    /// too: the session is over, never asked again (no loop).
    #[tokio::test]
    async fn a_reason_asked_in_vain_is_never_asked_again() {
        let (url, connections) =
            revoking_instance(vec![Turn::ReadyThenBareClose, Turn::BareClose]).await;
        let (gateway, mut events) = connected(url, REQUEST_TIMEOUT).await;
        let _ = gateway
            .request(ClientPayload::Heartbeat(proto::Heartbeat {}))
            .await;
        assert_eq!(
            ending(&mut events).await,
            GatewayEvent::SessionEnded(SessionEnd::Invalid)
        );
        tokio::time::sleep(Duration::from_millis(1_500)).await;
        assert_eq!(connections.load(Ordering::SeqCst), 2);
    }
}
