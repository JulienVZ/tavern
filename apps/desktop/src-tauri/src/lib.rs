// SPDX-License-Identifier: AGPL-3.0-or-later

//! Tauri shell of the Tavern desktop client.
//!
//! This crate only maps commands and events onto `tavern-client-core`. It
//! contains no business logic. The webview never receives keys, tokens or
//! ciphertext: commands take what the user typed and return what must be
//! displayed. The one secret that crosses over is the recovery key, because
//! the user has to read it; it is returned once, by `register`, and by the
//! recovery-key rotation.

mod error;
mod settings;

use std::sync::Arc;

use serde::{Deserialize, Serialize};
use tauri::{AppHandle, Emitter, Manager, State};
use tavern_client_core::local::{LocalStoreError, ProfileLock};
use tavern_client_core::password::{self, PasswordStrength};
use tavern_client_core::qr::{self, QrMatrix};
use tavern_client_core::{
    AlarmKind, AlarmView, Client, ClientError, Compatibility, ConversationState,
    ConversationSummary, ConversationView, Erasure, GatewayEvent, GenerationCause, InstanceClient,
    InstanceUrl, KeychainStore, LoginStep, MessageContent, MessageRefusal, MessageView, NewAccount,
    OutgoingFailure, OutgoingStatus, PendingTotp, PinnedDeviceView, ResyncRetryView, SecretStore,
    SecurityNotice, SecurityNoticeKind, SessionEnd, SignedIn, SyncEngine, SyncEvent,
    TrustEventView, TrustLevel, UserTrustView, compatibility, fetch_health, fetch_version,
};
use tavern_protocol::rest::{
    AdminUser, CreatedInvite, DeviceInfo, FriendList, HealthResponse, InviteInfo, Platform,
    RequestOutcome, UserSummary,
};
use tokio::sync::Mutex;
use uuid::Uuid;

use crate::error::CommandError;

/// Name of the event that carries gateway notifications to the webview.
const GATEWAY_EVENT: &str = "tavern://gateway";
/// Name of the event that tells the webview a conversation changed: its
/// messages, its state, or its outgoing messages.
const CONVERSATION_EVENT: &str = "tavern://conversation";
/// Name of the event that tells the webview the friend list changed.
const FRIENDS_EVENT: &str = "tavern://friends";
/// Name of the event that tells the webview this device's clock is off.
const CLOCK_SKEW_EVENT: &str = "tavern://clock_skew";
/// Name of the event that tells the webview the alarm of the account
/// changed: it reads the account's alarms again.
const ACCOUNT_EVENT: &str = "tavern://account";

/// What the shell keeps between commands.
#[derive(Default)]
struct Session {
    /// The instance chosen on the first screen.
    instance: Option<InstanceClient>,
    /// A login waiting for its TOTP code.
    pending_totp: Option<Box<PendingTotp>>,
    /// The signed-in client.
    client: Option<Client>,
    /// Messaging: the sync engine, which owns the real-time connection.
    /// Stopped before the local store closes (sign-out, the end of the
    /// session) and before the device is erased.
    sync: Option<SyncEngine>,
    /// Counts the engines started: an engine's end of session stops that
    /// engine only, never one started after it.
    syncs_started: u64,
    /// A client signed in whose engine cannot start: this device pinned
    /// another identity key for its own account (`own_key_pin_wrong`).
    /// Kept for one thing only, erasing this device, the one way out
    /// (final review of task 11, important); its session is already
    /// forgotten on this computer, so the next start asks for the password.
    stranded: Option<Client>,
}

impl Session {
    /// This device was revoked at the user's request: nobody is signed in.
    fn erased(&mut self, erasure: Erasure) -> ErasedView {
        self.pending_totp = None;
        self.client = None;
        self.stranded = None;
        ErasedView {
            erasure: erasure.into(),
            known_handles: listed(self.instance.as_ref()),
        }
    }

    /// Stops the sync engine, and waits for it: its tasks write to the
    /// local store.
    async fn stop_sync(&mut self) {
        if let Some(sync) = self.sync.take() {
            sync.stop().await;
        }
    }
}

struct Shell {
    store: Arc<dyn SecretStore>,
    /// This window's hold of the profile, for as long as it runs: the
    /// application's local data directory (the accounts' local stores) and
    /// the profile, which separates several accounts on one computer
    /// (`TAVERN_PROFILE`, for development: two clients side by side). `Err`
    /// when another window has it, and every account operation is refused.
    profile_lock: std::result::Result<Arc<ProfileLock>, LocalStoreError>,
    session: Mutex<Session>,
    /// The system's clipboard, opened at the first copy and kept: on Linux
    /// what was copied is served from it for as long as it lives.
    clipboard: std::sync::Mutex<Option<arboard::Clipboard>>,
}

type Result<T> = std::result::Result<T, CommandError>;

/// The signed-in account, as displayed.
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct AccountView {
    user_id: Uuid,
    device_id: Uuid,
    handle: String,
    display_name: String,
    is_admin: bool,
    totp_enabled: bool,
}

/// Result of probing an instance, as shown by the "instance" screen.
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct InstanceProbe {
    /// The URL after validation and normalisation.
    url: String,
    /// What `GET /health` answered.
    health: HealthResponse,
    /// Version of the server software.
    server_version: String,
    /// `true` when the instance is older than this client: some features
    /// will not work until its administrator updates it.
    server_outdated: bool,
    /// The handle last used on this computer for this instance.
    remembered_handle: Option<String>,
    /// Handles of the accounts that have a device on this computer for this
    /// instance, to offer them at sign-in.
    known_handles: Vec<String>,
    /// The account, when a saved session is still valid.
    account: Option<AccountView>,
    /// With `account`: its local store could not be opened and starts empty.
    store_reset: bool,
    /// The saved session's device was revoked while this computer was
    /// away, and what became of its keys and local store.
    device_revoked: Option<ErasureView>,
}

/// A new account. `recovery_key` is displayed once and never stored.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct RegisteredView {
    handle: String,
    is_admin: bool,
    recovery_key: String,
}

/// Where a login stands.
#[derive(Debug, Serialize)]
#[serde(tag = "status", rename_all = "snake_case")]
enum LoginView {
    TotpRequired,
    #[serde(rename_all = "camelCase")]
    SignedIn {
        account: AccountView,
        /// The device was enrolled by this login: explain that it has no history.
        new_device: bool,
        /// The device was known but its local store could not be opened and
        /// starts empty: explain that the local history is gone.
        store_reset: bool,
    },
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct DeviceView {
    device_id: Uuid,
    platform: Platform,
    created_at_ms: u64,
    last_seen_at_ms: Option<u64>,
    current: bool,
}

impl From<DeviceInfo> for DeviceView {
    fn from(device: DeviceInfo) -> Self {
        Self {
            device_id: device.device_id,
            platform: device.platform,
            created_at_ms: device.created_at_ms,
            last_seen_at_ms: device.last_seen_at_ms,
            current: device.current,
        }
    }
}

/// A security notice, as sent to the webview.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
struct SecurityNoticeView {
    notice_id: Uuid,
    kind: &'static str,
    created_at_ms: u64,
    /// The notices of a restore, when the instance knows the backup's date.
    #[serde(skip_serializing_if = "Option::is_none")]
    backup_taken_at_ms: Option<u64>,
}

impl From<SecurityNotice> for SecurityNoticeView {
    fn from(notice: SecurityNotice) -> Self {
        Self {
            notice_id: notice.notice_id,
            kind: match notice.kind {
                SecurityNoticeKind::TotpDisabledByAdmin => "totp_disabled_by_admin",
                SecurityNoticeKind::PasswordChanged => "password_changed",
                SecurityNoticeKind::AccountRecovered => "account_recovered",
                SecurityNoticeKind::DeviceRevoked => "device_revoked",
                SecurityNoticeKind::RecoveryKeyReplaced => "recovery_key_replaced",
                SecurityNoticeKind::InstanceRestored => "instance_restored",
                SecurityNoticeKind::InstanceRestoredAdmin => "instance_restored_admin",
                SecurityNoticeKind::Other => "other",
            },
            created_at_ms: notice.created_at_ms,
            backup_taken_at_ms: notice.backup_taken_at_ms,
        }
    }
}

/// A gateway notification, as sent to the webview.
#[derive(Debug, Clone, Serialize)]
#[serde(tag = "type", rename_all = "snake_case")]
enum GatewayView {
    #[serde(rename_all = "camelCase")]
    Connected {
        new_devices: Vec<Uuid>,
        security_notices: Vec<SecurityNoticeView>,
    },
    #[serde(rename_all = "camelCase")]
    DeviceAdded {
        device_id: Uuid,
    },
    #[serde(rename_all = "camelCase")]
    DeviceRemoved {
        device_id: Uuid,
    },
    SecurityNotice {
        notice: SecurityNoticeView,
    },
    Disconnected,
    #[serde(rename_all = "camelCase")]
    SessionEnded {
        reason: &'static str,
        /// With `revoked`, when this event had the device erased.
        #[serde(skip_serializing_if = "Option::is_none")]
        device_revoked: Option<ErasureView>,
    },
    /// The instance went back to an earlier backup than this device saw:
    /// the sync stopped for good (task 10c, M2).
    InstanceWentBack,
    /// The interface fell behind and events were dropped: it reads again
    /// everything it shows, as at a connection.
    Reload,
}

impl GatewayView {
    /// What the webview is told of `event`. Friends, their devices and
    /// conversations are not shown before the interface of M2's task 12.
    fn of(event: GatewayEvent) -> Option<Self> {
        Some(match event {
            // The instance generation is for the recreation of groups, from
            // M2's tasks 10 and 11.
            GatewayEvent::Connected {
                new_devices,
                security_notices,
                instance_generation: _,
                key_packages_remaining: _,
                server_time_ms: _,
                protocol_minor: _,
                message_retention_days: _,
                connection: _,
            } => Self::Connected {
                new_devices: new_devices
                    .into_iter()
                    .map(|device| device.device_id)
                    .collect(),
                security_notices: security_notices.into_iter().map(Into::into).collect(),
            },
            GatewayEvent::DeviceAdded(device_id) => Self::DeviceAdded { device_id },
            GatewayEvent::DeviceRemoved(device_id) => Self::DeviceRemoved { device_id },
            GatewayEvent::SecurityNotice(notice) => Self::SecurityNotice {
                notice: notice.into(),
            },
            GatewayEvent::Disconnected => Self::Disconnected,
            GatewayEvent::InstanceWentBack { .. } => Self::InstanceWentBack,
            GatewayEvent::SessionEnded(reason) => Self::SessionEnded {
                reason: match reason {
                    SessionEnd::Revoked => "revoked",
                    SessionEnd::CredentialsChanged => "credentials_changed",
                    SessionEnd::AccountDisabled => "account_disabled",
                    SessionEnd::Invalid => "invalid",
                    SessionEnd::Replaced => "replaced",
                },
                device_revoked: None,
            },
            GatewayEvent::FriendshipChanged { .. }
            | GatewayEvent::UserDevicesChanged { .. }
            | GatewayEvent::ConversationCreated { .. }
            | GatewayEvent::JoinConversation { .. }
            | GatewayEvent::RecreateConversation { .. }
            | GatewayEvent::Sequenced(_)
            | GatewayEvent::Welcome(_)
            | GatewayEvent::KeyPackagesLow { .. }
            // Their own events (task 12).
            | GatewayEvent::ClockSkew { .. }
            // The engine of task 10b reads the sequences again.
            | GatewayEvent::EventsMissed
            | GatewayEvent::WelcomesMissed => return None,
        })
    }
}

/// What became of the keys and the local store of a revoked device. The
/// interface says they are erased only when each deletion was checked.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
enum ErasureView {
    Erased,
    /// A part of it stays: tried again at the next start.
    Noted,
    /// A part of it stays, and could not even be noted.
    Failed,
}

impl From<Erasure> for ErasureView {
    fn from(erasure: Erasure) -> Self {
        match erasure {
            Erasure::Done => Self::Erased,
            Erasure::Noted => Self::Noted,
            Erasure::Failed => Self::Failed,
        }
    }
}

/// Settles on this computer the end of a session: what became of the device
/// if it was revoked. What fails is logged by the core.
async fn settle(client: &Client, reason: Option<SessionEnd>) -> Option<ErasureView> {
    match client.settle_end(reason).await {
        Ok(erasure) => erasure.map(Into::into),
        // Whose device the record is could not be read: nothing was erased.
        Err(_) => (reason == Some(SessionEnd::Revoked)).then_some(ErasureView::Failed),
    }
}

/// This device's clock is off by more than an hour from the instance's.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
struct ClockSkewView {
    /// The instance's clock minus this device's, in milliseconds.
    offset_ms: i64,
}

async fn account_view(client: &Client) -> Result<AccountView> {
    let me = client.me().await?;
    Ok(AccountView {
        user_id: me.user_id,
        device_id: me.device_id,
        handle: me.handle,
        display_name: me.display_name,
        is_admin: me.is_admin,
        totp_enabled: me.totp_enabled,
    })
}

/// Stores the signed-in client, starts its sync engine and forwards what it
/// tells to the webview. On `SessionEnded` the engine stops at once.
async fn attach(app: &AppHandle, session: &mut Session, client: Client) -> Result<()> {
    session.stop_sync().await;
    session.stranded = None;
    let (sync, mut events) = match client.start_sync().await {
        Ok(started) => started,
        Err(ClientError::OwnKeyPinWrong) => {
            // Nothing else works on this device: only its erasure, without
            // an engine. A resumed session could not tell this from forged
            // keys: forgotten, the next start unlocks the root secret again.
            client.forget_session()?;
            session.stranded = Some(client);
            return Err(ClientError::OwnKeyPinWrong.into());
        }
        Err(error) => return Err(error.into()),
    };
    session.syncs_started += 1;
    let started = session.syncs_started;
    let app = app.clone();
    tauri::async_runtime::spawn(async move {
        while let Some(event) = events.recv().await {
            // The window may be closing; nothing to do about a failed emit.
            match event {
                SyncEvent::Gateway(event) => {
                    // The sync stops with the session, and for good when the
                    // instance went back (task 10c, M2).
                    let ended = matches!(
                        event,
                        GatewayEvent::SessionEnded(_) | GatewayEvent::InstanceWentBack { .. }
                    );
                    // This device was revoked (not signed out: signing out
                    // stops the engine first): its keys and local store are
                    // deleted before the webview is told, engine stopped.
                    let mut erasure = None;
                    if event == GatewayEvent::SessionEnded(SessionEnd::Revoked) {
                        let shell = app.state::<Shell>();
                        let mut session = shell.session.lock().await;
                        if session.syncs_started == started {
                            session.stop_sync().await;
                            // What cannot be erased now is noted, logged by
                            // the core and finished at the next start, before
                            // anything else: the webview is told which.
                            if let Some(client) = session.client.take() {
                                erasure = settle(&client, Some(SessionEnd::Revoked)).await;
                            }
                        }
                    }
                    match &event {
                        GatewayEvent::FriendshipChanged { .. } => {
                            let _ = app.emit(FRIENDS_EVENT, ());
                        }
                        GatewayEvent::ClockSkew { offset_ms } => {
                            let _ = app.emit(
                                CLOCK_SKEW_EVENT,
                                ClockSkewView {
                                    offset_ms: *offset_ms,
                                },
                            );
                        }
                        _ => {}
                    }
                    if let Some(mut view) = GatewayView::of(event) {
                        if let GatewayView::SessionEnded { device_revoked, .. } = &mut view {
                            *device_revoked = erasure;
                        }
                        let _ = app.emit(GATEWAY_EVENT, view);
                    }
                    if ended {
                        let shell = app.state::<Shell>();
                        let mut session = shell.session.lock().await;
                        if session.syncs_started == started {
                            session.stop_sync().await;
                        }
                        break;
                    }
                }
                SyncEvent::Conversation(conversation_id) => {
                    let _ = app.emit(CONVERSATION_EVENT, ConversationChanged { conversation_id });
                }
                SyncEvent::Reload => {
                    let _ = app.emit(GATEWAY_EVENT, GatewayView::Reload);
                }
                SyncEvent::Account => {
                    let _ = app.emit(ACCOUNT_EVENT, ());
                }
            }
        }
    });
    session.pending_totp = None;
    session.client = Some(client);
    session.sync = Some(sync);
    Ok(())
}

async fn signed_in(app: &AppHandle, session: &mut Session, done: SignedIn) -> Result<LoginView> {
    let account = account_view(&done.client).await?;
    attach(app, session, done.client).await?;
    Ok(LoginView::SignedIn {
        account,
        new_device: done.new_device,
        store_reset: done.store_reset,
    })
}

fn instance(session: &Session) -> Result<&InstanceClient> {
    session
        .instance
        .as_ref()
        .ok_or(CommandError::code("no_instance"))
}

fn client(session: &Session) -> Result<&Client> {
    session
        .client
        .as_ref()
        .ok_or(CommandError::code("not_signed_in"))
}

/// The signed-in client, the session released at once: no command holds it
/// while it waits on the network (task 12), except those that change it.
async fn signed(shell: &Shell) -> Result<Client> {
    client(&*shell.session.lock().await).cloned()
}

/// The instance chosen, the session released at once.
async fn chosen(shell: &Shell) -> Result<InstanceClient> {
    instance(&*shell.session.lock().await).cloned()
}

/// The sync engine, the session released at once.
async fn engine(shell: &Shell) -> Result<SyncEngine> {
    sync(&*shell.session.lock().await).cloned()
}

// --- Instance -----------------------------------------------------------------

/// This window's hold of its profile, or why it has none: another window
/// holds it (`profile_in_use`), or it cannot be locked.
fn held(lock: &std::result::Result<Arc<ProfileLock>, LocalStoreError>) -> Result<Arc<ProfileLock>> {
    match lock {
        Ok(lock) => Ok(Arc::clone(lock)),
        Err(error) => Err(ClientError::LocalStore(match error {
            LocalStoreError::ProfileInUse => LocalStoreError::ProfileInUse,
            _ => LocalStoreError::Database("the profile cannot be locked".to_owned()),
        })
        .into()),
    }
}

/// The first command of the window, before anything is shown: whether it
/// holds its profile. A second window on the same profile shows the error
/// at once, and nothing else (final review of 10b).
#[tauri::command]
fn startup_check(shell: State<'_, Shell>) -> Result<()> {
    held(&shell.profile_lock).map(|_| ())
}

/// Validates the URL typed by the user, queries the instance's health, and
/// resumes the saved session when there is one.
#[tauri::command]
async fn probe_instance(
    app: AppHandle,
    shell: State<'_, Shell>,
    url: String,
) -> Result<InstanceProbe> {
    let (instance, health) = reach(&shell, &url).await?;
    let version = fetch_version(instance.instance()).await?;
    let server_outdated = match compatibility(&version) {
        Compatibility::Compatible => false,
        Compatibility::ServerOlder => true,
        // Nothing would work reliably: refuse now, with a clear reason.
        Compatibility::ServerNewer => return Err(ClientError::ClientTooOld.into()),
    };

    let mut session = shell.session.lock().await;
    session.stop_sync().await;
    let syncs_started = session.syncs_started;
    *session = Session {
        syncs_started,
        ..Session::default()
    };
    let remembered_handle = instance.remembered_handle()?;
    let (account, store_reset, device_revoked) = match instance.resume().await {
        Ok(Some(resumed)) => {
            let view = account_view(&resumed.client).await?;
            attach(&app, &mut session, resumed.client).await?;
            (Some(view), resumed.store_reset, None)
        }
        Ok(None) => (None, false, None),
        Err(ClientError::DeviceRevoked(erasure)) => (None, false, Some(erasure.into())),
        Err(error) => return Err(error.into()),
    };
    // Read after the resume: a revoked device is no longer known.
    let known_handles = match &device_revoked {
        // Said all the same: the next start would not say it again.
        Some(_) => listed(Some(&instance)).unwrap_or_default(),
        None => known_handles(&instance)?,
    };
    let url = instance.instance().as_str().to_owned();
    session.instance = Some(instance);
    Ok(InstanceProbe {
        url,
        health,
        server_version: version.version,
        server_outdated,
        remembered_handle,
        known_handles,
        account,
        store_reset,
        device_revoked,
    })
}

/// The instance at the address the user typed, once it answers.
async fn reach(shell: &Shell, url: &str) -> Result<(InstanceClient, HealthResponse)> {
    // One window per profile: the first command of every start.
    let profile_lock = held(&shell.profile_lock)?;
    let instance_url = InstanceUrl::parse(url)?;
    let instance = InstanceClient::new(instance_url.clone(), shell.store.clone(), profile_lock)?;
    // Before the instance is asked anything: it may not answer. The session
    // is held, as by a sign-in: never beside one, whose new device it would
    // erase; and released before the network.
    {
        let _session = shell.session.lock().await;
        instance.finish_erasures().await;
    }
    let health = fetch_health(&instance_url).await?;
    Ok((instance, health))
}

/// The accounts that have a device on this computer for this instance.
fn known_handles(instance: &InstanceClient) -> Result<Vec<String>> {
    Ok(instance
        .known_accounts()?
        .accounts
        .into_iter()
        .map(|account| account.handle)
        .collect())
}

/// The same after a device was erased or a session ended: `None` when they
/// cannot be read, which never hides what became of the device.
fn listed(instance: Option<&InstanceClient>) -> Option<Vec<String>> {
    match instance {
        Some(instance) => known_handles(instance).ok(),
        None => Some(Vec::new()),
    }
}

// --- Registration and login -------------------------------------------------------

/// Scores a password for the strength meter. Runs locally; nothing is sent.
#[tauri::command]
fn assess_password(password: String, handle: String, display_name: String) -> PasswordStrength {
    password::assess(&password, &[handle.as_str(), display_name.as_str()])
}

/// Creates an account. The recovery key in the answer must be shown now.
#[tauri::command]
async fn register(
    shell: State<'_, Shell>,
    invite_code: String,
    handle: String,
    display_name: String,
    password: String,
) -> Result<RegisteredView> {
    let instance = chosen(&shell).await?;
    let registered = instance
        .register(NewAccount {
            invite_code: invite_code.trim(),
            handle: handle.trim(),
            display_name: display_name.trim(),
            password: &password,
        })
        .await?;
    Ok(RegisteredView {
        handle: registered.handle.as_str().to_owned(),
        is_admin: registered.is_admin,
        recovery_key: registered.recovery_key.display().to_string(),
    })
}

/// Signs in with a handle and a password.
#[tauri::command]
async fn login(
    app: AppHandle,
    shell: State<'_, Shell>,
    handle: String,
    password: String,
) -> Result<LoginView> {
    let mut session = shell.session.lock().await;
    session.pending_totp = None;
    match instance(&session)?.login(handle.trim(), &password).await? {
        LoginStep::TotpRequired(pending) => {
            session.pending_totp = Some(pending);
            Ok(LoginView::TotpRequired)
        }
        LoginStep::Done(done) => signed_in(&app, &mut session, *done).await,
    }
}

/// Completes a login with a TOTP code or a TOTP recovery code.
#[tauri::command]
async fn submit_totp(app: AppHandle, shell: State<'_, Shell>, code: String) -> Result<LoginView> {
    let mut session = shell.session.lock().await;
    let pending = session
        .pending_totp
        .take()
        .ok_or(CommandError::code("exchange_expired"))?;
    match pending.submit(code.trim()).await {
        Ok(done) => signed_in(&app, &mut session, done).await,
        Err(error) => {
            let error = CommandError::from(error);
            // A wrong code can be corrected; anything else ends the attempt.
            if error.is("totp_invalid") {
                session.pending_totp = Some(pending);
            }
            Err(error)
        }
    }
}

/// Signs out. The device stays enrolled.
#[tauri::command]
async fn logout(shell: State<'_, Shell>) -> Result<()> {
    let mut session = shell.session.lock().await;
    session.stop_sync().await;
    session.pending_totp = None;
    if let Some(client) = session.client.take() {
        client.logout().await?;
    }
    Ok(())
}

/// Signs out and erases this device: it is revoked on the instance and its
/// keys are deleted from this computer. The next sign-in enrols a new device,
/// without history.
///
/// Tells what became of the data, and the accounts still known on this
/// computer. The window cannot work them out itself: the instance's
/// revocation notice reaches it through the gateway, often before this
/// answer, and signs it out first. An error means that the device was not
/// revoked: nothing was erased.
#[tauri::command]
async fn erase_device(app: AppHandle, shell: State<'_, Shell>) -> Result<ErasedView> {
    let mut session = shell.session.lock().await;
    // Without an engine: this device pinned a wrong key for its own account.
    if let Some(client) = session.stranded.clone() {
        return erase_stranded(&mut session, client).await;
    }
    let client = session
        .client
        .clone()
        .ok_or(CommandError::code("not_signed_in"))?;
    // The engine stops first: it writes to the store the erasure deletes.
    // Revoked first: if the instance cannot be reached, nothing is erased
    // and the user is still signed in, the engine started again, so the
    // action can be retried.
    session.stop_sync().await;
    match client.clone().erase_device().await {
        Ok(erasure) => Ok(session.erased(erasure)),
        Err(error) => {
            attach(&app, &mut session, client).await?;
            Err(error.into())
        }
    }
}

/// The same for a device that could not start its engine.
async fn erase_stranded(session: &mut Session, client: Client) -> Result<ErasedView> {
    let erasure = client.erase_device().await?;
    Ok(session.erased(erasure))
}

/// What became of this device, erased at the user's request.
#[derive(Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
struct ErasedView {
    erasure: ErasureView,
    /// `None` when they cannot be read.
    known_handles: Option<Vec<String>>,
}

/// After the instance ended the session: asks why, and forgets the device
/// with its keys and local store if it was revoked, or only the session.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct SessionEndedView {
    /// The device was revoked, and what became of its data.
    device_revoked: Option<ErasureView>,
    /// `None` when they cannot be read.
    known_handles: Option<Vec<String>>,
}

/// Forgets the local session after the instance ended it, the device too
/// if it was revoked (the REST API can answer before the gateway tells it).
#[tauri::command]
async fn session_ended(shell: State<'_, Shell>) -> Result<SessionEndedView> {
    end_session(&shell).await
}

async fn end_session(shell: &Shell) -> Result<SessionEndedView> {
    let client = {
        let mut session = shell.session.lock().await;
        session.stop_sync().await;
        session.client.take()
    };
    // The session is free while the gateway is asked (up to half a minute):
    // the user may sign in again at once.
    let reason = match &client {
        Some(client) => client.end_reason().await,
        None => None,
    };
    let session = shell.session.lock().await;
    // Whatever fails there, the accounts are listed all the same.
    let device_revoked = match client {
        Some(client) => settle(&client, reason).await,
        None => None,
    };
    Ok(SessionEndedView {
        device_revoked,
        known_handles: listed(session.instance.as_ref()),
    })
}

// --- Account ------------------------------------------------------------------------

#[tauri::command]
async fn account(shell: State<'_, Shell>) -> Result<AccountView> {
    let client = signed(&shell).await?;
    account_view(&client).await
}

#[tauri::command]
async fn devices(shell: State<'_, Shell>) -> Result<Vec<DeviceView>> {
    let client = signed(&shell).await?;
    let list = client.devices().await?;
    Ok(list.devices.into_iter().map(DeviceView::from).collect())
}

/// Revokes another device of the account; this one is erased instead
/// (`erase_device`), which tells what became of its data.
#[tauri::command]
async fn revoke_device(shell: State<'_, Shell>, device_id: Uuid) -> Result<()> {
    let client = signed(&shell).await?;
    Ok(client.revoke_device(device_id).await?)
}

/// The user has seen the devices announced by the gateway.
#[tauri::command]
async fn ack_new_devices(shell: State<'_, Shell>) -> Result<()> {
    let sync = shell.session.lock().await.sync.clone();
    match sync {
        Some(sync) => Ok(sync.ack_device_list().await?),
        None => Ok(()),
    }
}

/// The user dismissed these security notices on this device.
#[tauri::command]
async fn ack_security_notices(shell: State<'_, Shell>, notice_ids: Vec<Uuid>) -> Result<()> {
    let sync = shell.session.lock().await.sync.clone();
    match sync {
        Some(sync) => Ok(sync.ack_security_notices(&notice_ids).await?),
        // Stopped for good (the instance went back): the notice stays, and
        // the window stays signed in to show why.
        None => Err(missing_sync(true)),
    }
}

// --- Messaging (task 10b; the screens are task 12's) ------------------------------

fn sync(session: &Session) -> Result<&SyncEngine> {
    session
        .sync
        .as_ref()
        .ok_or_else(|| missing_sync(session.client.is_some()))
}

/// Why there is no engine. Signed in, it stopped for good (the instance
/// went back): `sync_stopped`, never `not_signed_in`, which would sign the
/// window out and hide what happened.
fn missing_sync(signed_in: bool) -> CommandError {
    CommandError::code(if signed_in {
        "sync_stopped"
    } else {
        "not_signed_in"
    })
}

/// A conversation changed, as sent to the webview.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
struct ConversationChanged {
    conversation_id: Uuid,
}

/// A conversation, as displayed.
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct ConversationItem {
    conversation_id: Uuid,
    state: &'static str,
    read_only: bool,
    /// Read only: the instance is too old for messaging.
    instance_too_old: bool,
    creation_failed: bool,
    stalled: bool,
    /// A participant has no identity key this device trusts: read only,
    /// waiting (never an alarm).
    keys_unavailable: bool,
    outgoing: Vec<OutgoingItem>,
    /// The earlier DM of the same pair this one continues, after a
    /// restored backup.
    continuation_of: Option<Uuid>,
    /// The DM that continues this one: read only, sending goes there.
    continued_by: Option<Uuid>,
    /// A device of a later client is in the conversation (issue #13): this
    /// client must be updated; since when.
    client_outdated_since_ms: Option<u64>,
    /// From when the messages this client cannot read yet are lost if it is
    /// not updated.
    messages_lost_from_ms: Option<u64>,
    /// The user's retry of a conversation broken by its resyncs: `none`
    /// offers it, `failed` offers the recreation.
    resync_retry: &'static str,
    /// The user kept the pinned keys: the group is recreated with them.
    recreate_pinned: bool,
    /// Which changed key they answered so: `identity_changed`,
    /// `device_changed`, or null when unknown.
    recreate_cause: Option<&'static str>,
    /// The kinds of its open alarms, those only keeping the pinned key
    /// lifts first.
    open_alarms: Vec<&'static str>,
    unread: u64,
    /// For a DM, the other user, and their names as the friend list last
    /// showed them.
    peer_id: Option<Uuid>,
    peer_handle: Option<String>,
    peer_display_name: Option<String>,
    /// In `joined`: each participant's devices in the group.
    member_devices: Option<Vec<MemberDevices>>,
    /// This device was added after the start: the messages before this
    /// number are not available here; 0 otherwise.
    history_from_seq: u64,
}

/// How many devices a participant has in a conversation's group.
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct MemberDevices {
    user_id: Uuid,
    devices: u32,
}

/// A message of this device not yet in the conversation's sequence.
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct OutgoingItem {
    local_id: i64,
    text: String,
    status: &'static str,
    created_at_ms: u64,
    /// Why it failed: `refused_permanently` or `failed_transient`.
    failure: Option<&'static str>,
}

/// A row of a conversation.
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct MessageItem {
    seq: u64,
    sender_device_id: Option<Uuid>,
    /// The user who sent it, from the credential the engine verified.
    sender_user_id: Option<Uuid>,
    sent_at_ms: u64,
    local_id: Option<i64>,
    #[serde(flatten)]
    content: MessageItemContent,
}

#[derive(Debug, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
enum MessageItemContent {
    Text {
        text: String,
    },
    Unreadable,
    Gap {
        until: u64,
    },
    #[serde(rename_all = "camelCase")]
    Generation {
        generation: u64,
        cause: Option<&'static str>,
        backup_taken_at_ms: Option<u64>,
    },
}

impl From<ConversationView> for ConversationItem {
    fn from(view: ConversationView) -> Self {
        Self {
            conversation_id: view.conversation_id,
            state: match view.state {
                ConversationState::NoGroup => "no_group",
                ConversationState::Creating => "creating",
                ConversationState::AwaitingWelcome => "awaiting_welcome",
                ConversationState::Joined => "joined",
                ConversationState::Resyncing => "resyncing",
                ConversationState::Joining => "joining",
                ConversationState::Outside => "outside",
                ConversationState::BeingRemoved => "being_removed",
                ConversationState::Unjoinable => "unjoinable",
                ConversationState::NeedsRecreation => "needs_recreation",
                ConversationState::BrokenByAlarm => "broken_by_alarm",
                ConversationState::BrokenByResyncs => "broken_by_resyncs",
            },
            read_only: view.read_only,
            instance_too_old: view.instance_too_old,
            creation_failed: view.creation_failed,
            stalled: view.stalled,
            keys_unavailable: view.keys_unavailable,
            continuation_of: view.continuation_of,
            continued_by: view.continued_by,
            client_outdated_since_ms: view.client_outdated_since_ms,
            messages_lost_from_ms: view.messages_lost_from_ms,
            resync_retry: match view.resync_retry {
                ResyncRetryView::None => "none",
                ResyncRetryView::Trying => "trying",
                ResyncRetryView::Failed => "failed",
            },
            recreate_pinned: view.recreate_pinned,
            recreate_cause: view.recreate_cause.map(alarm_kind),
            open_alarms: view.open_alarms.iter().copied().map(alarm_kind).collect(),
            unread: view.unread,
            peer_id: view.peer,
            peer_handle: view.peer_name.as_ref().map(|name| name.handle.clone()),
            peer_display_name: view.peer_name.map(|name| name.display_name),
            member_devices: view.member_devices.map(|members| {
                members
                    .into_iter()
                    .map(|(user_id, devices)| MemberDevices { user_id, devices })
                    .collect()
            }),
            history_from_seq: view.history_from_seq,
            outgoing: view
                .outgoing
                .into_iter()
                .map(|outgoing| OutgoingItem {
                    local_id: outgoing.local_id,
                    text: outgoing.text,
                    status: match outgoing.status {
                        OutgoingStatus::Sending => "sending",
                        OutgoingStatus::Waiting => "waiting",
                        OutgoingStatus::Failed => "failed",
                        OutgoingStatus::Expired => "expired",
                    },
                    created_at_ms: outgoing.created_at_ms,
                    failure: outgoing.failure.map(|failure| match failure {
                        OutgoingFailure::RefusedPermanently => "refused_permanently",
                        OutgoingFailure::FailedTransient => "failed_transient",
                    }),
                })
                .collect(),
        }
    }
}

impl From<MessageView> for MessageItem {
    fn from(view: MessageView) -> Self {
        Self {
            seq: view.seq,
            sender_device_id: view.sender_device,
            sender_user_id: view.sender_user,
            sent_at_ms: view.sent_at_ms,
            local_id: view.local_id,
            content: match view.content {
                MessageContent::Text(text) => MessageItemContent::Text { text },
                MessageContent::Unreadable => MessageItemContent::Unreadable,
                MessageContent::Gap { until } => MessageItemContent::Gap { until },
                MessageContent::Generation {
                    generation,
                    cause,
                    backup_taken_at_ms,
                } => MessageItemContent::Generation {
                    generation,
                    cause: cause.map(|cause| match cause {
                        GenerationCause::Restore => "restore",
                        GenerationCause::DeadGroup => "dead_group",
                        GenerationCause::UserRequest => "user_request",
                    }),
                    backup_taken_at_ms,
                },
            },
        }
    }
}

/// Queues a text to send; returns its local id, its place until the
/// instance numbers it.
#[tauri::command]
async fn send_text(shell: State<'_, Shell>, conversation_id: Uuid, text: String) -> Result<i64> {
    let sync = engine(&shell).await?;
    Ok(sync.send_text(conversation_id, &text).await?)
}

/// The most rows a command reads at once.
const ROWS_AT_MOST: u32 = 500;

/// The rows of a conversation numbered before `before` (the latest
/// `limit`), or after `after` (the first `limit`), in order; not both.
#[tauri::command]
async fn messages(
    shell: State<'_, Shell>,
    conversation_id: Uuid,
    before: Option<u64>,
    after: Option<u64>,
    limit: u32,
) -> Result<Vec<MessageItem>> {
    let sync = engine(&shell).await?;
    let limit = limit.min(ROWS_AT_MOST);
    let rows = match (before, after) {
        (Some(_), Some(_)) => {
            return Err(ClientError::MessageRefused(MessageRefusal::BeforeAndAfter).into());
        }
        (_, Some(after)) => sync.messages_after(conversation_id, after, limit).await?,
        (before, None) => sync.messages(conversation_id, before, limit).await?,
    };
    Ok(rows.into_iter().map(MessageItem::from).collect())
}

/// A conversation and a window of its rows, read together.
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct ConversationWindow {
    conversation: ConversationItem,
    messages: Vec<MessageItem>,
    /// The number of the conversation's last row, in the window or not.
    last_seq: Option<u64>,
}

/// A conversation and the rows before `before` or after `after`, read in
/// one transaction; `null` before it is known.
#[tauri::command]
async fn conversation_window(
    shell: State<'_, Shell>,
    conversation_id: Uuid,
    before: Option<u64>,
    after: Option<u64>,
    limit: u32,
) -> Result<Option<ConversationWindow>> {
    let sync = engine(&shell).await?;
    let window = sync
        .conversation_window(conversation_id, before, after, limit.min(ROWS_AT_MOST))
        .await?;
    Ok(window.map(|(view, rows, last_seq)| ConversationWindow {
        conversation: view.into(),
        messages: rows.into_iter().map(MessageItem::from).collect(),
        last_seq,
    }))
}

/// A conversation of the list.
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct ConversationSummaryItem {
    conversation: ConversationItem,
    /// Its last row (that of the DM it continues while it has none).
    last: Option<MessageItem>,
    /// Its unread messages and those of the DMs it continues.
    unread: u64,
}

impl From<ConversationSummary> for ConversationSummaryItem {
    fn from(summary: ConversationSummary) -> Self {
        Self {
            conversation: summary.view.into(),
            last: summary.last.map(MessageItem::from),
            unread: summary.unread,
        }
    }
}

/// The conversations to list, without the network.
#[tauri::command]
async fn conversations(shell: State<'_, Shell>) -> Result<Vec<ConversationSummaryItem>> {
    let sync = engine(&shell).await?;
    let all = sync.conversations().await?;
    Ok(all.into_iter().map(ConversationSummaryItem::from).collect())
}

/// The user read a conversation up to `seq` on this device.
#[tauri::command]
async fn mark_read(shell: State<'_, Shell>, conversation_id: Uuid, seq: u64) -> Result<()> {
    let sync = engine(&shell).await?;
    Ok(sync.mark_read(conversation_id, seq).await?)
}

/// Sends again a message that failed.
#[tauri::command]
async fn retry_message(
    shell: State<'_, Shell>,
    conversation_id: Uuid,
    local_id: i64,
) -> Result<()> {
    let sync = engine(&shell).await?;
    Ok(sync.retry_message(conversation_id, local_id).await?)
}

/// Deletes a message that failed or is past the retention.
#[tauri::command]
async fn discard_message(
    shell: State<'_, Shell>,
    conversation_id: Uuid,
    local_id: i64,
) -> Result<()> {
    let sync = engine(&shell).await?;
    Ok(sync.discard_message(conversation_id, local_id).await?)
}

/// Retries a conversation broken by its resyncs, once past the bounds.
#[tauri::command]
async fn retry_conversation(shell: State<'_, Shell>, conversation_id: Uuid) -> Result<()> {
    engine(&shell).await?.retry_conversation(conversation_id);
    Ok(())
}

/// Recreates a conversation whose retry failed.
#[tauri::command]
async fn recreate_conversation(shell: State<'_, Shell>, conversation_id: Uuid) -> Result<()> {
    engine(&shell).await?.recreate_conversation(conversation_id);
    Ok(())
}

/// Opens the DM with a friend (one per pair); returns its id.
#[tauri::command]
async fn create_dm(shell: State<'_, Shell>, user_id: Uuid) -> Result<Uuid> {
    let sync = engine(&shell).await?;
    Ok(sync.create_dm(user_id).await?.conversation_id)
}

// --- Friends (ADR 0020; task 12) --------------------------------------------------

/// A user of the friend list, as displayed. Their identity key never
/// crosses to the webview: trust is read from this device's pins only.
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct FriendItem {
    user_id: Uuid,
    handle: String,
    display_name: String,
    /// When the friendship was accepted, the request sent, or the block made.
    since_ms: u64,
}

impl From<UserSummary> for FriendItem {
    fn from(user: UserSummary) -> Self {
        Self {
            user_id: user.user_id,
            handle: user.handle,
            display_name: user.display_name,
            since_ms: user.since_ms,
        }
    }
}

/// The four tabs of the friends screen.
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct FriendsView {
    friends: Vec<FriendItem>,
    received: Vec<FriendItem>,
    sent: Vec<FriendItem>,
    blocked: Vec<FriendItem>,
}

impl From<FriendList> for FriendsView {
    fn from(list: FriendList) -> Self {
        let items = |users: Vec<UserSummary>| users.into_iter().map(FriendItem::from).collect();
        Self {
            friends: items(list.friends),
            received: items(list.received),
            sent: items(list.sent),
            blocked: items(list.blocked),
        }
    }
}

/// The friend list; the names in it are kept to name former friends' DMs.
#[tauri::command]
async fn friends(shell: State<'_, Shell>) -> Result<FriendsView> {
    let sync = engine(&shell).await?;
    Ok(sync.friends().await?.into())
}

/// What a friend request led to.
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct FriendRequestView {
    user_id: Uuid,
    /// `request_sent`, or `friends` when it crossed one from that user.
    outcome: RequestOutcome,
}

/// Sends a friend request to the user with this handle, as typed.
#[tauri::command]
async fn send_friend_request(shell: State<'_, Shell>, handle: String) -> Result<FriendRequestView> {
    let client = signed(&shell).await?;
    let answer = client.send_friend_request(handle.trim()).await?;
    Ok(FriendRequestView {
        user_id: answer.user_id,
        outcome: answer.outcome,
    })
}

#[tauri::command]
async fn accept_friend_request(shell: State<'_, Shell>, user_id: Uuid) -> Result<()> {
    let client = signed(&shell).await?;
    Ok(client.accept_friend_request(user_id).await?)
}

/// Declines a request received, or cancels one sent.
#[tauri::command]
async fn remove_friend_request(shell: State<'_, Shell>, user_id: Uuid) -> Result<()> {
    let client = signed(&shell).await?;
    Ok(client.remove_friend_request(user_id).await?)
}

#[tauri::command]
async fn remove_friend(shell: State<'_, Shell>, user_id: Uuid) -> Result<()> {
    let client = signed(&shell).await?;
    Ok(client.remove_friend(user_id).await?)
}

#[tauri::command]
async fn block(shell: State<'_, Shell>, user_id: Uuid) -> Result<()> {
    let client = signed(&shell).await?;
    Ok(client.block(user_id).await?)
}

#[tauri::command]
async fn unblock(shell: State<'_, Shell>, user_id: Uuid) -> Result<()> {
    let client = signed(&shell).await?;
    Ok(client.unblock(user_id).await?)
}

/// A conversation as this device keeps it; `null` before it is known.
#[tauri::command]
async fn conversation(
    shell: State<'_, Shell>,
    conversation_id: Uuid,
) -> Result<Option<ConversationItem>> {
    let sync = engine(&shell).await?;
    let view = sync.conversation(conversation_id).await?;
    Ok(view.map(ConversationItem::from))
}

/// Whether a conversation's steps fail on this device again and again.
#[tauri::command]
async fn stalled(shell: State<'_, Shell>, conversation_id: Uuid) -> Result<bool> {
    let sync = engine(&shell).await?;
    Ok(sync.stalled(conversation_id))
}

/// Tries again the creation of a conversation's group.
#[tauri::command]
async fn retry_creation(shell: State<'_, Shell>, conversation_id: Uuid) -> Result<()> {
    let sync = engine(&shell).await?;
    sync.retry_creation(conversation_id);
    Ok(())
}

// --- Trust between users (ADR 0019, task 11; commands without screens, D8) -------------

/// An alarm, as displayed.
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct AlarmItem {
    kind: &'static str,
    user_id: Option<Uuid>,
    device_id: Option<Uuid>,
    at_ms: u64,
    lifted: bool,
}

fn alarm_kind(kind: AlarmKind) -> &'static str {
    match kind {
        AlarmKind::Leaf => "leaf",
        AlarmKind::Policy => "policy",
        AlarmKind::UnknownProposal => "unknown_proposal",
        AlarmKind::InvalidCommit => "invalid_commit",
        AlarmKind::DeviceChanged => "device_changed",
        AlarmKind::IdentityChanged => "identity_changed",
        AlarmKind::OwnIdentityChanged => "own_identity_changed",
    }
}

impl From<AlarmView> for AlarmItem {
    fn from(view: AlarmView) -> Self {
        Self {
            kind: alarm_kind(view.kind),
            user_id: view.user,
            device_id: view.device,
            at_ms: view.at_ms,
            lifted: view.lifted,
        }
    }
}

/// What keeping the pinned key answers.
#[derive(Debug, Clone, Copy, Deserialize)]
#[serde(rename_all = "snake_case")]
enum KeptAlarm {
    IdentityChanged,
    DeviceChanged,
}

/// A user's identity key as this device trusts it.
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct UserTrustItem {
    user_id: Uuid,
    /// 60 digits, to compare with the user's.
    safety_number: String,
    /// What a QR code of the two keys holds, in hexadecimal (shown, not
    /// scanned, issue #19).
    qr_payload: String,
    level: &'static str,
}

impl From<UserTrustView> for UserTrustItem {
    fn from(view: UserTrustView) -> Self {
        Self {
            user_id: view.user_id,
            safety_number: view.safety_number,
            qr_payload: view
                .qr_payload
                .iter()
                .map(|byte| format!("{byte:02x}"))
                .collect(),
            level: match view.level {
                TrustLevel::Unverified => "unverified",
                TrustLevel::Verified => "verified",
                TrustLevel::KeyChanged => "key_changed",
                TrustLevel::Repinned => "repinned",
            },
        }
    }
}

/// The alarms of a conversation, lifted or not, oldest first.
#[tauri::command]
async fn conversation_alarms(
    shell: State<'_, Shell>,
    conversation_id: Uuid,
) -> Result<Vec<AlarmItem>> {
    let sync = engine(&shell).await?;
    let alarms = sync.alarms(conversation_id).await?;
    Ok(alarms.into_iter().map(AlarmItem::from).collect())
}

/// Lifts the alarms of a conversation that a plain lifting lifts, and
/// returns them; refused while a changed identity or device key is open.
#[tauri::command]
async fn lift_alarm(shell: State<'_, Shell>, conversation_id: Uuid) -> Result<Vec<AlarmItem>> {
    let sync = engine(&shell).await?;
    let lifted = sync.lift_alarm(conversation_id).await?;
    Ok(lifted.into_iter().map(AlarmItem::from).collect())
}

/// Keeps the pinned key of a user against a changed identity or device key
/// in a conversation: the change is kept for the whole account, the alarm
/// lifted in this conversation, the group recreated with the pinned keys.
#[tauri::command]
async fn keep_pinned_key(
    shell: State<'_, Shell>,
    conversation_id: Uuid,
    user_id: Uuid,
    alarm: KeptAlarm,
) -> Result<()> {
    let sync = engine(&shell).await?;
    let kind = match alarm {
        KeptAlarm::IdentityChanged => AlarmKind::IdentityChanged,
        KeptAlarm::DeviceChanged => AlarmKind::DeviceChanged,
    };
    Ok(sync.keep_pinned_key(conversation_id, user_id, kind).await?)
}

/// The alarms of this account, lifted or not, oldest first.
#[tauri::command]
async fn account_alarms(shell: State<'_, Shell>) -> Result<Vec<AlarmItem>> {
    let sync = engine(&shell).await?;
    let alarms = sync.account_alarms().await?;
    Ok(alarms.into_iter().map(AlarmItem::from).collect())
}

/// Lifts the alarm of the account; refused while the instance serves
/// another identity key for this account than the pinned one.
#[tauri::command]
async fn lift_account_alarm(shell: State<'_, Shell>) -> Result<()> {
    let sync = engine(&shell).await?;
    Ok(sync.lift_account_alarm().await?)
}

/// A user's safety number with this account, and where this device stands
/// with their key.
#[tauri::command]
async fn user_trust(shell: State<'_, Shell>, user_id: Uuid) -> Result<UserTrustItem> {
    let sync = engine(&shell).await?;
    Ok(sync.trust(user_id).await?.into())
}

/// The user compared the safety numbers with a user and they match.
#[tauri::command]
async fn mark_verified(shell: State<'_, Shell>, user_id: Uuid) -> Result<()> {
    let sync = engine(&shell).await?;
    Ok(sync.mark_verified(user_id).await?)
}

/// The safety number's QR code with a user, computed here from the keys
/// this device pinned: the webview never hands what it shows (task 12).
#[tauri::command]
async fn trust_qr(shell: State<'_, Shell>, user_id: Uuid) -> Result<QrMatrix> {
    let sync = engine(&shell).await?;
    let trust = sync.trust(user_id).await?;
    let payload: String = trust
        .qr_payload
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    Ok(qr::encode(&payload)?)
}

/// A device of a user, as pinned on this device.
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct PinnedDeviceItem {
    device_id: Uuid,
    pinned_at_ms: u64,
    /// When another key was seen for it, oldest first.
    changes_seen_at_ms: Vec<u64>,
}

impl From<PinnedDeviceView> for PinnedDeviceItem {
    fn from(view: PinnedDeviceView) -> Self {
        Self {
            device_id: view.device_id,
            pinned_at_ms: view.pinned_at_ms,
            changes_seen_at_ms: view.changes_seen_at_ms,
        }
    }
}

/// The devices pinned for a user on this device, oldest first.
#[tauri::command]
async fn user_devices(shell: State<'_, Shell>, user_id: Uuid) -> Result<Vec<PinnedDeviceItem>> {
    let sync = engine(&shell).await?;
    let devices = sync.user_devices(user_id).await?;
    Ok(devices.into_iter().map(PinnedDeviceItem::from).collect())
}

/// An event of trust with a user, as displayed.
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct TrustEventItem {
    at_ms: u64,
    kind: &'static str,
    device_id: Option<Uuid>,
}

impl TrustEventItem {
    fn of(at_ms: u64, event: TrustEventView) -> Self {
        let (kind, device_id) = match event {
            TrustEventView::IdentityPinned => ("identity_pinned", None),
            TrustEventView::Verified => ("verified", None),
            TrustEventView::IdentityChangeSeen => ("identity_change_seen", None),
            TrustEventView::IdentityChangeKept => ("identity_change_kept", None),
            TrustEventView::DeviceChangeSeen { device } => ("device_change_seen", Some(device)),
            TrustEventView::DeviceChangeKept { device } => ("device_change_kept", Some(device)),
            TrustEventView::DevicePinned { device } => ("device_pinned", Some(device)),
        };
        Self {
            at_ms,
            kind,
            device_id,
        }
    }
}

/// The events of trust with a user kept on this device, latest first.
#[tauri::command]
async fn trust_history(shell: State<'_, Shell>, user_id: Uuid) -> Result<Vec<TrustEventItem>> {
    let sync = engine(&shell).await?;
    let events = sync.trust_history(user_id).await?;
    Ok(events
        .into_iter()
        .map(|(at_ms, event)| TrustEventItem::of(at_ms, event))
        .collect())
}

/// When this device's store replaced the one it had, if the user has not
/// acknowledged it yet.
#[tauri::command]
async fn store_reset(shell: State<'_, Shell>) -> Result<Option<u64>> {
    let sync = engine(&shell).await?;
    Ok(sync.store_reset().await?)
}

/// The user acknowledged the store reset (« Compris »): the one recorded.
#[tauri::command]
async fn acknowledge_store_reset(shell: State<'_, Shell>) -> Result<()> {
    let sync = engine(&shell).await?;
    Ok(sync.acknowledge_store_reset().await?)
}

// --- Appearance and clipboard (task 12) ------------------------------------------

/// The profile's appearance, readable before any sign-in.
#[tauri::command]
fn appearance(shell: State<'_, Shell>) -> Result<settings::Appearance> {
    let lock = held(&shell.profile_lock)?;
    Ok(settings::read(&lock.settings_file()))
}

/// Keeps the profile's appearance.
#[tauri::command]
fn set_appearance(shell: State<'_, Shell>, appearance: settings::Appearance) -> Result<()> {
    let lock = held(&shell.profile_lock)?;
    settings::write(&lock.settings_file(), &appearance)
        .map_err(|_| CommandError::code("settings_unavailable"))
}

/// Copies a text to the system's clipboard (the text of a message that
/// could not be sent): the webview has no access to the clipboard itself.
#[tauri::command]
fn copy_text(shell: State<'_, Shell>, text: String) -> Result<()> {
    if text.len() > SyncEngine::MAX_TEXT_BYTES {
        return Err(ClientError::MessageRefused(MessageRefusal::TooLong).into());
    }
    let mut clipboard = shell
        .clipboard
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if clipboard.is_none() {
        *clipboard = Some(
            arboard::Clipboard::new().map_err(|_| CommandError::code("clipboard_unavailable"))?,
        );
    }
    match clipboard.as_mut() {
        Some(opened) => opened
            .set_text(text)
            .map_err(|_| CommandError::code("clipboard_unavailable")),
        None => Err(CommandError::code("clipboard_unavailable")),
    }
}

/// What the user needs to add the account to an authenticator app.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct TotpEnrolmentView {
    /// The secret, for manual entry.
    secret: String,
    /// The same information as a link.
    otpauth_url: String,
    /// The link as a QR code, computed on this device.
    qr: QrMatrix,
}

#[tauri::command]
async fn totp_enable(shell: State<'_, Shell>) -> Result<TotpEnrolmentView> {
    let client = signed(&shell).await?;
    let enrolment = client.totp_enable().await?;
    let qr = qr::encode(&enrolment.otpauth_url)?;
    Ok(TotpEnrolmentView {
        secret: enrolment.secret,
        otpauth_url: enrolment.otpauth_url,
        qr,
    })
}

#[tauri::command]
async fn totp_confirm(shell: State<'_, Shell>, code: String) -> Result<Vec<String>> {
    let client = signed(&shell).await?;
    Ok(client.totp_confirm(code.trim()).await?.recovery_codes)
}

#[tauri::command]
async fn totp_disable(shell: State<'_, Shell>, code: String) -> Result<()> {
    let client = signed(&shell).await?;
    Ok(client.totp_disable(code.trim()).await?)
}

// --- Credential changes -----------------------------------------------------------------

/// Sets a new password with the recovery key, for a user who forgot theirs.
#[tauri::command]
async fn recover(
    shell: State<'_, Shell>,
    handle: String,
    recovery_key: String,
    new_password: String,
) -> Result<()> {
    let instance = chosen(&shell).await?;
    Ok(instance
        .recover(handle.trim(), &recovery_key, &new_password)
        .await?)
}

/// Changes the password. The current one is checked again first; every other
/// device of the account is signed out.
#[tauri::command]
async fn change_password(
    shell: State<'_, Shell>,
    current_password: String,
    totp_code: Option<String>,
    new_password: String,
) -> Result<()> {
    let client = signed(&shell).await?;
    // Refuse a weak password before asking the instance for anything.
    let me = client.me().await?;
    if let Err(issue) = password::check(&new_password, &[&me.handle, &me.display_name]) {
        return Err(ClientError::WeakPassword(issue).into());
    }
    let code = totp_code
        .as_deref()
        .map(str::trim)
        .filter(|code| !code.is_empty());
    let reauth = client.reauthenticate(&current_password, code).await?;
    Ok(client.change_password(reauth, &new_password).await?)
}

/// Replaces the recovery key and returns the new one, to be shown once.
/// The previous key stops working.
#[tauri::command]
async fn rotate_recovery_key(
    shell: State<'_, Shell>,
    current_password: String,
    totp_code: Option<String>,
) -> Result<String> {
    let client = signed(&shell).await?;
    let code = totp_code
        .as_deref()
        .map(str::trim)
        .filter(|code| !code.is_empty());
    let reauth = client.reauthenticate(&current_password, code).await?;
    Ok(client
        .rotate_recovery_key(reauth)
        .await?
        .display()
        .to_string())
}

// --- Administration -------------------------------------------------------------------

#[tauri::command]
async fn admin_create_invite(
    shell: State<'_, Shell>,
    max_uses: Option<u32>,
    expires_in_hours: Option<u32>,
) -> Result<CreatedInvite> {
    let client = signed(&shell).await?;
    Ok(client.create_invite(max_uses, expires_in_hours).await?)
}

#[tauri::command]
async fn admin_invites(shell: State<'_, Shell>) -> Result<Vec<InviteInfo>> {
    let client = signed(&shell).await?;
    Ok(client.invites().await?.invites)
}

#[tauri::command]
async fn admin_revoke_invite(shell: State<'_, Shell>, invite_id: Uuid) -> Result<()> {
    let client = signed(&shell).await?;
    Ok(client.revoke_invite(invite_id).await?)
}

#[tauri::command]
async fn admin_users(shell: State<'_, Shell>) -> Result<Vec<AdminUser>> {
    let client = signed(&shell).await?;
    Ok(client.users().await?.users)
}

#[tauri::command]
async fn admin_set_user_disabled(
    shell: State<'_, Shell>,
    user_id: Uuid,
    disabled: bool,
) -> Result<()> {
    let client = signed(&shell).await?;
    Ok(client.set_user_disabled(user_id, disabled).await?)
}

#[tauri::command]
async fn admin_disable_user_totp(shell: State<'_, Shell>, user_id: Uuid) -> Result<()> {
    let client = signed(&shell).await?;
    Ok(client.disable_user_totp(user_id).await?)
}

/// Starts the desktop application and blocks until it exits.
pub fn run() -> std::result::Result<(), tauri::Error> {
    tauri::Builder::default()
        .setup(|app| {
            let identifier = app.config().identifier.clone();
            let profile = std::env::var("TAVERN_PROFILE")
                .ok()
                .filter(|p| !p.trim().is_empty());
            // Several clients on one computer: say which window is which.
            if let (Some(profile), Some(window)) = (&profile, app.get_webview_window("main")) {
                window.set_title(&format!("Tavern ({profile})"))?;
            }
            // Local, not roaming, on Windows: the store is useless on any other
            // computer, its key being this device's.
            let local_data = app.path().app_local_data_dir()?;
            let profile_lock = ProfileLock::acquire(&local_data, profile.as_deref()).map(Arc::new);
            app.manage(Shell {
                store: Arc::new(KeychainStore::new(&identifier)),
                profile_lock,
                session: Mutex::new(Session::default()),
                clipboard: std::sync::Mutex::new(None),
            });
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            startup_check,
            probe_instance,
            assess_password,
            register,
            login,
            submit_totp,
            logout,
            erase_device,
            session_ended,
            account,
            devices,
            revoke_device,
            ack_new_devices,
            ack_security_notices,
            totp_enable,
            totp_confirm,
            totp_disable,
            recover,
            change_password,
            rotate_recovery_key,
            admin_create_invite,
            admin_invites,
            admin_revoke_invite,
            admin_users,
            admin_set_user_disabled,
            admin_disable_user_totp,
            send_text,
            conversation,
            stalled,
            retry_creation,
            conversation_alarms,
            lift_alarm,
            keep_pinned_key,
            account_alarms,
            lift_account_alarm,
            user_trust,
            mark_verified,
            messages,
            conversation_window,
            conversations,
            mark_read,
            retry_message,
            discard_message,
            retry_conversation,
            recreate_conversation,
            create_dm,
            friends,
            send_friend_request,
            accept_friend_request,
            remove_friend_request,
            remove_friend,
            block,
            unblock,
            trust_qr,
            user_devices,
            trust_history,
            store_reset,
            acknowledge_store_reset,
            appearance,
            set_appearance,
            copy_text,
        ])
        .run(tauri::generate_context!())
}

#[cfg(test)]
mod session_end_tests {
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::Duration;

    use tavern_client_core::{KnownAccount, KnownAccounts, MemoryStore, StoredDevice};
    use tavern_protocol::rest::{B64, Me};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream};
    use tokio::sync::oneshot;

    use super::*;

    const USER: Uuid = Uuid::from_u128(1);
    const DEVICE: Uuid = Uuid::from_u128(2);

    /// A keychain whose writes or deletions fail on demand.
    #[derive(Default)]
    struct Keychain {
        store: MemoryStore,
        undeletable: AtomicBool,
        read_only: AtomicBool,
    }

    impl SecretStore for Keychain {
        fn read(
            &self,
            key: &str,
        ) -> std::result::Result<Option<zeroize::Zeroizing<Vec<u8>>>, ClientError> {
            self.store.read(key)
        }

        fn write(&self, key: &str, secret: &[u8]) -> std::result::Result<(), ClientError> {
            if self.read_only.load(Ordering::SeqCst) {
                return Err(ClientError::Store("read only (test)".to_owned()));
            }
            self.store.write(key, secret)
        }

        fn delete(&self, key: &str) -> std::result::Result<(), ClientError> {
            if self.undeletable.load(Ordering::SeqCst) {
                return Err(ClientError::Store("not deleted (test)".to_owned()));
            }
            self.store.delete(key)
        }
    }

    async fn request_line(stream: &mut TcpStream) -> String {
        let mut request = Vec::new();
        let mut byte = [0; 1];
        while !request.ends_with(b"\r\n\r\n") {
            if stream.read(&mut byte).await.unwrap() == 0 {
                break;
            }
            request.push(byte[0]);
        }
        String::from_utf8(request).unwrap()
    }

    /// An instance that answers `me`, then keeps the gateway's question
    /// waiting until told; the shell of a window signed in there.
    struct Window {
        shell: Shell,
        keychain: Arc<Keychain>,
        asked: oneshot::Receiver<()>,
        answer: oneshot::Sender<()>,
        _data: tempfile::TempDir,
    }

    async fn signed_in_window() -> Window {
        window_of_an_instance_answering("204 No Content").await
    }

    /// The same, where a device's revocation is answered with `status`.
    async fn window_of_an_instance_answering(status: &'static str) -> Window {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url =
            InstanceUrl::parse(&format!("http://{}", listener.local_addr().unwrap())).unwrap();
        let (asking, asked) = oneshot::channel();
        let (answer, answered) = oneshot::channel();
        tokio::spawn(async move {
            let me = serde_json::to_string(&Me {
                user_id: USER,
                handle: "alice".to_owned(),
                display_name: "Alice".to_owned(),
                is_admin: false,
                totp_enabled: false,
                identity_key: B64(vec![0; 32]),
                device_id: DEVICE,
            })
            .unwrap();
            let (mut stream, _) = listener.accept().await.unwrap();
            assert!(
                request_line(&mut stream)
                    .await
                    .starts_with("GET /v1/users/me")
            );
            let head = format!(
                "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\n\
                 content-length: {}\r\nconnection: close\r\n\r\n",
                me.len()
            );
            stream.write_all(head.as_bytes()).await.unwrap();
            stream.write_all(me.as_bytes()).await.unwrap();
            drop(stream);
            let (mut stream, _) = listener.accept().await.unwrap();
            let asked = request_line(&mut stream).await;
            if asked.starts_with("DELETE /v1/devices/") {
                let answer = format!("HTTP/1.1 {status}\r\nconnection: close\r\n\r\n");
                stream.write_all(answer.as_bytes()).await.unwrap();
                return;
            }
            assert!(asked.starts_with("GET /gateway/v1"));
            let _ = asking.send(());
            let _ = answered.await;
        });

        let keychain = Arc::new(Keychain::default());
        let record = StoredDevice {
            user_id: USER,
            handle: "alice".to_owned(),
            device_id: DEVICE,
            device_seed: B64(vec![1; 32]),
            wrapped_store_key: B64(vec![2; 73]),
            session_token: Some(B64(vec![3; 32])),
            store_key: Some(B64(vec![4; 32])),
            local_store_created: false,
        };
        let known = KnownAccounts {
            accounts: vec![KnownAccount {
                user_id: USER,
                handle: "alice".to_owned(),
            }],
            last: Some(USER),
            erasing: Vec::new(),
        };
        let write = |key: &str, value: Vec<u8>| keychain.store.write(key, &value).unwrap();
        write(url.as_str(), serde_json::to_vec(&known).unwrap());
        write(
            &format!("{}@{USER}", url.as_str()),
            serde_json::to_vec(&record).unwrap(),
        );
        let data = tempfile::tempdir().unwrap();
        let lock = Arc::new(ProfileLock::acquire(data.path(), None).unwrap());
        let instance = InstanceClient::new(url, keychain.clone(), Arc::clone(&lock)).unwrap();
        let resumed = instance.resume().await.unwrap().expect("a session kept");
        let shell = Shell {
            store: keychain.clone(),
            profile_lock: Ok(lock),
            session: Mutex::new(Session {
                instance: Some(instance),
                client: Some(resumed.client),
                ..Session::default()
            }),
            clipboard: std::sync::Mutex::default(),
        };
        Window {
            shell,
            keychain,
            asked,
            answer,
            _data: data,
        }
    }

    /// The question to the gateway takes up to half a minute: a sign-in
    /// started meanwhile does not wait for it.
    #[tokio::test(flavor = "multi_thread")]
    async fn the_session_is_free_while_the_gateway_is_asked() {
        let Window {
            shell,
            asked,
            answer,
            _data,
            ..
        } = signed_in_window().await;
        let shell = Arc::new(shell);
        let ending = tokio::spawn({
            let shell = Arc::clone(&shell);
            async move { end_session(&shell).await }
        });
        asked.await.unwrap();
        {
            let session = tokio::time::timeout(Duration::from_secs(2), shell.session.lock())
                .await
                .expect("the session is not held during the question");
            assert!(session.client.is_none(), "already signed out");
        }
        answer.send(()).unwrap();
        let ended = ending.await.unwrap().unwrap();
        assert_eq!(ended.device_revoked, None);
        assert_eq!(ended.known_handles, Some(vec!["alice".to_owned()]));
    }

    /// "Sign out and erase this device": once the instance revoked it, what
    /// became of its data is told, whatever failed, and nobody is signed in.
    /// The sign-in screen's way out (a wrong key pinned) takes the same path.
    #[tokio::test(flavor = "multi_thread")]
    async fn erasing_this_device_tells_what_became_of_its_data() {
        use std::sync::atomic::Ordering::SeqCst;

        for (undeletable, read_only, unwritable, told) in [
            (false, false, false, ErasureView::Erased),
            (true, false, false, ErasureView::Noted),
            (true, false, true, ErasureView::Noted),
            (true, true, true, ErasureView::Failed),
        ] {
            if unwritable && !cfg!(unix) {
                continue;
            }
            let window = signed_in_window().await;
            let mut session = window.shell.session.lock().await;
            let client = session.client.take().unwrap();
            session.stranded = Some(client.clone());
            window.keychain.undeletable.store(undeletable, SeqCst);
            window.keychain.read_only.store(read_only, SeqCst);
            let accounts = window._data.path().join("accounts");
            let mode = if unwritable { 0o500 } else { 0o700 };
            set_mode(&accounts, mode);
            let erased = erase_stranded(&mut session, client).await;
            set_mode(&accounts, 0o700);
            let listed = if told == ErasureView::Erased {
                Vec::new()
            } else {
                vec!["alice".to_owned()]
            };
            assert_eq!(
                erased.expect("it is revoked: never an error"),
                ErasedView {
                    erasure: told,
                    known_handles: Some(listed),
                }
            );
            assert!(session.client.is_none() && session.stranded.is_none());
        }
    }

    /// The next start finishes an erasure, even with the instance out of
    /// reach.
    #[cfg(unix)]
    #[tokio::test(flavor = "multi_thread")]
    async fn an_erasure_is_finished_before_the_instance_is_reached() {
        use std::sync::atomic::Ordering::SeqCst;

        let window = signed_in_window().await;
        let url = {
            let mut session = window.shell.session.lock().await;
            let client = session.client.take().unwrap();
            window.keychain.undeletable.store(true, SeqCst);
            let accounts = window._data.path().join("accounts");
            set_mode(&accounts, 0o500);
            let erased = erase_stranded(&mut session, client).await;
            set_mode(&accounts, 0o700);
            assert_eq!(erased.unwrap().erasure, ErasureView::Noted);
            session
                .instance
                .as_ref()
                .unwrap()
                .instance()
                .as_str()
                .to_owned()
        };
        window.keychain.undeletable.store(false, SeqCst);
        // It answered its one request, and listens no more.
        let error = reach(&window.shell, &url).await.map(|_| ()).unwrap_err();
        assert_eq!(serde_json::to_value(&error).unwrap()["code"], "unreachable");
        let session = window.shell.session.lock().await;
        assert_eq!(listed(session.instance.as_ref()), Some(Vec::new()));
    }

    /// A start of the window while a sign-in runs: what is left of the old
    /// device is erased before the sign-in or after it, never beside it,
    /// where it would take the device just enrolled.
    #[tokio::test(flavor = "multi_thread")]
    async fn an_erasure_is_never_finished_beside_a_sign_in() {
        use std::sync::atomic::Ordering::SeqCst;

        let window = signed_in_window().await;
        let mut session = window.shell.session.lock().await;
        let url = session.instance.as_ref().unwrap().instance().clone();
        let client = session.client.take().unwrap();
        window.keychain.undeletable.store(true, SeqCst);
        let erased = erase_stranded(&mut session, client).await;
        assert_eq!(erased.unwrap().erasure, ErasureView::Noted);
        window.keychain.undeletable.store(false, SeqCst);
        let known = || window.keychain.store.read(url.as_str()).unwrap();
        let record = format!("{}@{USER}", url.as_str());
        let device = || window.keychain.store.read(&record).unwrap();
        let before = (known(), device());
        assert!(before.1.is_some(), "the old device is still there");

        // The session held, as a sign-in holds it to its end.
        let reaching = reach(&window.shell, url.as_str());
        tokio::pin!(reaching);
        let beside = tokio::time::timeout(Duration::from_secs(3), &mut reaching).await;
        assert!(beside.is_err(), "it waits for the sign-in");
        assert!((known(), device()) == before, "nothing is erased meanwhile");
        drop(session);
        let error = reaching.await.map(|_| ()).unwrap_err();
        assert_eq!(serde_json::to_value(&error).unwrap()["code"], "unreachable");
        assert!(device().is_none(), "erased once the sign-in ended");
    }

    /// The instance may take long to answer: the session is free meanwhile.
    #[tokio::test(flavor = "multi_thread")]
    async fn the_session_is_free_while_the_instance_is_reached() {
        let window = signed_in_window().await;
        let silent = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://localhost:{}", silent.local_addr().unwrap().port());
        let reaching = reach(&window.shell, &url);
        tokio::pin!(reaching);
        tokio::select! {
            _ = &mut reaching => panic!("the instance does not answer"),
            asked = silent.accept() => {
                let _open = asked.unwrap();
                assert!(window.shell.session.try_lock().is_ok());
            }
        }
    }

    /// The instance did not revoke it: an error, and nothing is erased.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_device_not_revoked_is_not_erased() {
        let window = window_of_an_instance_answering("503 Service Unavailable").await;
        let mut session = window.shell.session.lock().await;
        let client = session.client.take().unwrap();
        session.stranded = Some(client.clone());
        assert!(erase_stranded(&mut session, client).await.is_err());
        assert!(session.stranded.is_some(), "it can be tried again");
        assert_eq!(
            listed(session.instance.as_ref()),
            Some(vec!["alice".to_owned()])
        );
    }

    fn set_mode(directory: &std::path::Path, mode: u32) {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(directory, std::fs::Permissions::from_mode(mode)).unwrap();
        }
        #[cfg(not(unix))]
        let _ = (directory, mode);
    }

    async fn revoked(window: &Window) -> Option<ErasureView> {
        let client = window.shell.session.lock().await.client.take().unwrap();
        settle(&client, Some(SessionEnd::Revoked)).await
    }

    /// The window says a revoked device's data is erased only when it is.
    #[tokio::test(flavor = "multi_thread")]
    async fn an_erasure_is_told_as_it_ended() {
        let window = signed_in_window().await;
        assert_eq!(revoked(&window).await, Some(ErasureView::Erased));

        let window = signed_in_window().await;
        window.keychain.undeletable.store(true, Ordering::SeqCst);
        assert_eq!(revoked(&window).await, Some(ErasureView::Noted));
    }

    /// What the webview receives of it, on each path.
    #[test]
    fn an_erasure_has_its_own_name_for_the_webview() {
        let json = |value: ErasureView| serde_json::to_value(value).unwrap();
        assert_eq!(json(Erasure::Done.into()), "erased");
        assert_eq!(json(Erasure::Noted.into()), "noted");
        assert_eq!(json(ErasureView::Failed), "failed");
        assert_eq!(
            serde_json::to_value(ErasedView {
                erasure: ErasureView::Noted,
                known_handles: None,
            })
            .unwrap(),
            serde_json::json!({ "erasure": "noted", "knownHandles": null })
        );
        let event = GatewayView::SessionEnded {
            reason: "revoked",
            device_revoked: Some(ErasureView::Noted),
        };
        assert_eq!(
            serde_json::to_string(&event).unwrap(),
            r#"{"type":"session_ended","reason":"revoked","deviceRevoked":"noted"}"#
        );
        for (erasure, code) in [
            (Erasure::Done, "device_revoked"),
            (Erasure::Noted, "device_revoked_unfinished"),
            (Erasure::Failed, "device_revoked_failed"),
        ] {
            let error = CommandError::from(ClientError::DeviceRevoked(erasure));
            assert_eq!(serde_json::to_value(&error).unwrap()["code"], code);
        }
    }

    /// Neither erased nor noted, beside the store or in the keychain: never
    /// told as tried again later.
    #[cfg(unix)]
    #[tokio::test(flavor = "multi_thread")]
    async fn an_erasure_that_cannot_be_noted_is_told_as_failed() {
        use std::os::unix::fs::PermissionsExt;

        let window = signed_in_window().await;
        let accounts = window._data.path().join("accounts");
        let permissions = |mode| std::fs::Permissions::from_mode(mode);
        window.keychain.read_only.store(true, Ordering::SeqCst);
        std::fs::set_permissions(&accounts, permissions(0o500)).unwrap();
        let told = revoked(&window).await;
        std::fs::set_permissions(&accounts, permissions(0o700)).unwrap();
        assert_eq!(told, Some(ErasureView::Failed));
    }

    /// What fails while the session is forgotten never keeps the list of
    /// accounts from the interface.
    #[tokio::test(flavor = "multi_thread")]
    async fn the_accounts_are_listed_even_when_the_end_fails() {
        let Window {
            shell,
            keychain,
            answer,
            _data,
            ..
        } = signed_in_window().await;
        keychain.read_only.store(true, Ordering::SeqCst);
        answer.send(()).unwrap();
        let ended = end_session(&shell).await.expect("the list all the same");
        assert_eq!(ended.known_handles, Some(vec!["alice".to_owned()]));
        assert!(shell.session.lock().await.client.is_none());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn gateway_events_are_tagged_for_the_webview() {
        let id = Uuid::from_u128(7);
        let json =
            |event: GatewayEvent| serde_json::to_string(&GatewayView::of(event).unwrap()).unwrap();
        assert!(
            GatewayView::of(GatewayEvent::UserDevicesChanged {
                user_id: id,
                device_id: id,
                added: true,
            })
            .is_none()
        );

        assert_eq!(
            json(GatewayEvent::DeviceAdded(id)),
            format!(r#"{{"type":"device_added","deviceId":"{id}"}}"#)
        );
        assert_eq!(
            json(GatewayEvent::SessionEnded(SessionEnd::Revoked)),
            r#"{"type":"session_ended","reason":"revoked"}"#
        );
        assert_eq!(
            json(GatewayEvent::Disconnected),
            r#"{"type":"disconnected"}"#
        );
        assert_eq!(
            json(GatewayEvent::Connected {
                new_devices: Vec::new(),
                security_notices: Vec::new(),
                instance_generation: 3,
                key_packages_remaining: 20,
                server_time_ms: 1,
                protocol_minor: 9,
                message_retention_days: 30,
                connection: 1,
            }),
            r#"{"type":"connected","newDevices":[],"securityNotices":[]}"#
        );
        assert_eq!(
            json(GatewayEvent::SecurityNotice(SecurityNotice {
                notice_id: id,
                kind: SecurityNoticeKind::RecoveryKeyReplaced,
                created_at_ms: 5,
                backup_taken_at_ms: None,
            })),
            format!(
                r#"{{"type":"security_notice","notice":{{"noticeId":"{id}","kind":"recovery_key_replaced","createdAtMs":5}}}}"#
            )
        );
        assert_eq!(
            json(GatewayEvent::SecurityNotice(SecurityNotice {
                notice_id: id,
                kind: SecurityNoticeKind::InstanceRestored,
                created_at_ms: 5,
                backup_taken_at_ms: Some(2),
            })),
            format!(
                r#"{{"type":"security_notice","notice":{{"noticeId":"{id}","kind":"instance_restored","createdAtMs":5,"backupTakenAtMs":2}}}}"#
            )
        );
    }

    #[test]
    fn engine_events_and_rows_are_tagged_for_the_webview() {
        assert_eq!(
            serde_json::to_string(&GatewayView::Reload).unwrap(),
            r#"{"type":"reload"}"#
        );
        let id = Uuid::from_u128(7);
        assert_eq!(
            serde_json::to_string(&ConversationChanged {
                conversation_id: id
            })
            .unwrap(),
            format!(r#"{{"conversationId":"{id}"}}"#)
        );
        let row = |content| {
            serde_json::to_string(&MessageItem::from(MessageView {
                seq: 4,
                sender_device: None,
                sender_user: Some(Uuid::from_u128(8)),
                sent_at_ms: 9,
                local_id: Some(2),
                content,
            }))
            .unwrap()
        };
        assert_eq!(
            row(MessageContent::Text("hi".to_owned())),
            r#"{"seq":4,"senderDeviceId":null,"senderUserId":"00000000-0000-0000-0000-000000000008","sentAtMs":9,"localId":2,"kind":"text","text":"hi"}"#
        );
        assert_eq!(
            row(MessageContent::Gap { until: 6 }),
            r#"{"seq":4,"senderDeviceId":null,"senderUserId":"00000000-0000-0000-0000-000000000008","sentAtMs":9,"localId":2,"kind":"gap","until":6}"#
        );
        assert_eq!(
            row(MessageContent::Unreadable),
            r#"{"seq":4,"senderDeviceId":null,"senderUserId":"00000000-0000-0000-0000-000000000008","sentAtMs":9,"localId":2,"kind":"unreadable"}"#
        );
        assert_eq!(
            row(MessageContent::Generation {
                generation: 65_536,
                cause: Some(GenerationCause::Restore),
                backup_taken_at_ms: Some(7),
            }),
            r#"{"seq":4,"senderDeviceId":null,"senderUserId":"00000000-0000-0000-0000-000000000008","sentAtMs":9,"localId":2,"kind":"generation","generation":65536,"cause":"restore","backupTakenAtMs":7}"#
        );
        let item = ConversationItem::from(ConversationView {
            conversation_id: id,
            state: ConversationState::BrokenByAlarm,
            read_only: false,
            instance_too_old: true,
            creation_failed: false,
            stalled: true,
            keys_unavailable: false,
            continuation_of: None,
            continued_by: Some(id),
            client_outdated_since_ms: Some(5),
            messages_lost_from_ms: Some(6),
            resync_retry: ResyncRetryView::Failed,
            recreate_pinned: true,
            recreate_cause: Some(AlarmKind::DeviceChanged),
            open_alarms: vec![AlarmKind::DeviceChanged, AlarmKind::Leaf],
            unread: 4,
            peer: Some(id),
            peer_name: Some(tavern_client_core::UserNameView {
                handle: "bob".to_owned(),
                display_name: "Bob".to_owned(),
            }),
            member_devices: Some(vec![(id, 0)]),
            history_from_seq: 9,
            outgoing: vec![
                tavern_client_core::OutgoingView {
                    local_id: 1,
                    text: "later".to_owned(),
                    status: OutgoingStatus::Failed,
                    created_at_ms: 3,
                    failure: Some(OutgoingFailure::RefusedPermanently),
                },
                tavern_client_core::OutgoingView {
                    local_id: 2,
                    text: "waits".to_owned(),
                    status: OutgoingStatus::Waiting,
                    created_at_ms: 4,
                    failure: None,
                },
            ],
        });
        assert_eq!(
            serde_json::to_string(&item).unwrap(),
            format!(
                r#"{{"conversationId":"{id}","state":"broken_by_alarm","readOnly":false,"instanceTooOld":true,"creationFailed":false,"stalled":true,"keysUnavailable":false,"outgoing":[{{"localId":1,"text":"later","status":"failed","createdAtMs":3,"failure":"refused_permanently"}},{{"localId":2,"text":"waits","status":"waiting","createdAtMs":4,"failure":null}}],"continuationOf":null,"continuedBy":"{id}","clientOutdatedSinceMs":5,"messagesLostFromMs":6,"resyncRetry":"failed","recreatePinned":true,"recreateCause":"device_changed","openAlarms":["device_changed","leaf"],"unread":4,"peerId":"{id}","peerHandle":"bob","peerDisplayName":"Bob","memberDevices":[{{"userId":"{id}","devices":0}}],"historyFromSeq":9}}"#
            )
        );
    }

    /// Task 11 (D8): alarms and trust as the webview gets them.
    #[test]
    fn alarms_and_trust_are_named_for_the_webview() {
        let id = Uuid::from_u128(7);
        let alarm = AlarmItem::from(AlarmView {
            kind: AlarmKind::IdentityChanged,
            user: Some(id),
            device: None,
            at_ms: 3,
            lifted: false,
        });
        assert_eq!(
            serde_json::to_string(&alarm).unwrap(),
            format!(
                r#"{{"kind":"identity_changed","userId":"{id}","deviceId":null,"atMs":3,"lifted":false}}"#
            )
        );
        let trust = UserTrustItem::from(UserTrustView {
            user_id: id,
            safety_number: "0".repeat(60),
            qr_payload: vec![1, 0xab],
            level: TrustLevel::Repinned,
        });
        assert_eq!(
            serde_json::to_string(&trust).unwrap(),
            format!(
                r#"{{"userId":"{id}","safetyNumber":"{}","qrPayload":"01ab","level":"repinned"}}"#,
                "0".repeat(60)
            )
        );
        let kept: KeptAlarm = serde_json::from_str(r#""device_changed""#).unwrap();
        assert!(matches!(kept, KeptAlarm::DeviceChanged));
    }

    /// Task 12: the friend list as the webview gets it, without anyone's
    /// identity key (trust is read from this device's pins only).
    #[test]
    fn friends_reach_the_webview_without_their_keys() {
        let id = Uuid::from_u128(7);
        let user = |handle: &str| UserSummary {
            user_id: id,
            handle: handle.to_owned(),
            display_name: format!("{handle}!"),
            identity_key: tavern_protocol::rest::B64(vec![0xab; 32]),
            since_ms: 5,
        };
        let view = FriendsView::from(FriendList {
            friends: vec![user("bob")],
            received: vec![user("carol")],
            sent: Vec::new(),
            blocked: vec![user("eve")],
        });
        let json = serde_json::to_string(&view).unwrap();
        assert_eq!(
            json,
            format!(
                r#"{{"friends":[{{"userId":"{id}","handle":"bob","displayName":"bob!","sinceMs":5}}],"received":[{{"userId":"{id}","handle":"carol","displayName":"carol!","sinceMs":5}}],"sent":[],"blocked":[{{"userId":"{id}","handle":"eve","displayName":"eve!","sinceMs":5}}]}}"#
            )
        );
        assert!(!json.contains("identity"));
        assert_eq!(
            serde_json::to_string(&FriendRequestView {
                user_id: id,
                outcome: RequestOutcome::Friends,
            })
            .unwrap(),
            format!(r#"{{"userId":"{id}","outcome":"friends"}}"#)
        );
        assert_eq!(
            serde_json::to_string(&ClockSkewView { offset_ms: -7 }).unwrap(),
            r#"{"offsetMs":-7}"#
        );
    }

    /// Task 12: the devices and history of trust as the webview gets them.
    #[test]
    fn devices_and_history_of_trust_are_named() {
        let id = Uuid::from_u128(7);
        assert_eq!(
            serde_json::to_string(&PinnedDeviceItem::from(PinnedDeviceView {
                device_id: id,
                pinned_at_ms: 1,
                changes_seen_at_ms: vec![2, 3],
            }))
            .unwrap(),
            format!(r#"{{"deviceId":"{id}","pinnedAtMs":1,"changesSeenAtMs":[2,3]}}"#)
        );
        assert_eq!(
            serde_json::to_string(&TrustEventItem::of(
                4,
                TrustEventView::DeviceChangeKept { device: id }
            ))
            .unwrap(),
            format!(r#"{{"atMs":4,"kind":"device_change_kept","deviceId":"{id}"}}"#)
        );
        assert_eq!(
            serde_json::to_string(&TrustEventItem::of(4, TrustEventView::Verified)).unwrap(),
            r#"{"atMs":4,"kind":"verified","deviceId":null}"#
        );
    }

    /// Task 12: no command holds the session while it waits on the
    /// network, except those that change it (sign-in, sign-out, erasure,
    /// the choice of instance, this device's revocation). A command that
    /// reads the client or the engine takes a handle and releases it.
    #[test]
    fn commands_release_the_session_before_the_network() {
        const CHANGE_THE_SESSION: [&str; 8] = [
            "probe_instance",
            "login",
            "submit_totp",
            "logout",
            "erase_device",
            "session_ended",
            "revoke_device",
            // Reads the engine only, released at the end of its statement.
            "ack_new_devices",
        ];
        let source = include_str!("lib.rs");
        let mut checked = 0;
        for command in source.split("#[tauri::command]\n").skip(1) {
            let name = command
                .split_once("fn ")
                .and_then(|(_, rest)| rest.split_once('('))
                .map(|(name, _)| name.trim())
                .unwrap();
            let body = &command[..command.find("\n}\n").unwrap()];
            checked += 1;
            if body.contains("shell.session.lock()") {
                assert!(
                    CHANGE_THE_SESSION.contains(&name)
                        || body.contains("shell.session.lock().await.sync.clone()"),
                    "{name} holds the session"
                );
            }
        }
        assert!(checked > 60, "{checked} commands checked");
    }

    /// No command answers `not_signed_in`, which signs the window out, while
    /// signed in with the engine stopped (the instance went back): the code
    /// comes only from a session without a client, and every command that
    /// reads the engine itself handles its absence another way.
    #[test]
    fn a_stopped_engine_never_signs_the_window_out() {
        let source = include_str!("lib.rs");
        let code = &source[..source.find("#[cfg(test)]").unwrap()];
        let mut found = 0;
        for (at, _) in code.match_indices("\"not_signed_in\"") {
            found += 1;
            let before = &code[..at];
            let owner = before[before.rfind("fn ").unwrap() + 3..]
                .split('(')
                .next()
                .unwrap();
            let line = before.rsplit('\n').nth(1).unwrap_or_default().to_owned()
                + before.rsplit('\n').next().unwrap_or_default();
            assert!(
                matches!(owner, "client" | "missing_sync")
                    || (owner == "erase_device" && line.contains(".ok_or(")),
                "{owner} answers not_signed_in"
            );
        }
        assert_eq!(found, 3);
        for command in code.split("#[tauri::command]\n").skip(1) {
            let body = &command[..command.find("\n}\n").unwrap()];
            if body.contains(".sync.clone()") {
                assert!(
                    body.contains("None => Ok(())")
                        || body.contains("None => Err(missing_sync(true))"),
                    "{body}"
                );
            }
        }
    }

    /// The handles taken release the session at once.
    #[tokio::test]
    async fn handles_release_the_session() {
        let shell = Shell {
            store: Arc::new(tavern_client_core::MemoryStore::default()),
            profile_lock: Err(LocalStoreError::ProfileInUse),
            session: Mutex::new(Session::default()),
            clipboard: std::sync::Mutex::new(None),
        };
        assert!(signed(&shell).await.unwrap_err().is("not_signed_in"));
        assert!(engine(&shell).await.err().unwrap().is("not_signed_in"));
        assert!(chosen(&shell).await.unwrap_err().is("no_instance"));
        assert!(shell.session.try_lock().is_ok());
        // Signed in, an engine stopped for good is no end of the session.
        assert!(missing_sync(true).is("sync_stopped"));
        assert!(missing_sync(false).is("not_signed_in"));
    }

    /// Task 12: the QR code of trust is computed from the pinned keys only:
    /// the command takes a user, never a payload from the webview.
    #[test]
    fn the_qr_of_trust_takes_no_payload() {
        let source = include_str!("lib.rs");
        assert!(source.contains(
            "async fn trust_qr(shell: State<'_, Shell>, user_id: Uuid) -> Result<QrMatrix> {"
        ));
    }

    /// The environment variable that makes [`second_window`] play its part.
    const SECOND_WINDOW: &str = "TAVERN_DESKTOP_SECOND_WINDOW";

    /// A second process's part (nothing without [`SECOND_WINDOW`]): it opens
    /// on the same profile as the test, and says what its start shows.
    #[test]
    fn second_window() {
        let Ok(dir) = std::env::var(SECOND_WINDOW) else {
            return;
        };
        let lock = ProfileLock::acquire(std::path::Path::new(&dir), Some("alice")).map(Arc::new);
        let shown = match held(&lock) {
            Ok(_) => "held".to_owned(),
            Err(error) => serde_json::to_string(&error).unwrap(),
        };
        use std::io::Write as _;
        writeln!(std::io::stdout(), "SECOND WINDOW {shown}").unwrap();
    }

    /// Final review of 10b: a second real process on a profile another
    /// holds is told at its start, before anything else.
    #[test]
    fn a_second_process_on_the_same_profile_is_told_at_its_start() {
        let dir = tempfile::tempdir().unwrap();
        let _first = ProfileLock::acquire(dir.path(), Some("alice")).unwrap();
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "tests::second_window",
                "--nocapture",
                "--test-threads=1",
            ])
            .env(SECOND_WINDOW, dir.path())
            .output()
            .unwrap();
        let stdout = String::from_utf8(output.stdout).unwrap();
        assert!(
            stdout.contains(r#"SECOND WINDOW {"code":"profile_in_use"}"#),
            "{stdout}"
        );
    }

    #[test]
    fn login_views_are_tagged_by_status() {
        assert_eq!(
            serde_json::to_string(&LoginView::TotpRequired).unwrap(),
            r#"{"status":"totp_required"}"#
        );
        let id = Uuid::from_u128(1);
        let signed_in = serde_json::to_value(LoginView::SignedIn {
            account: AccountView {
                user_id: id,
                device_id: id,
                handle: "ann".into(),
                display_name: "Ann".into(),
                is_admin: false,
                totp_enabled: false,
            },
            new_device: false,
            store_reset: true,
        })
        .unwrap();
        assert_eq!(signed_in["status"], "signed_in");
        assert_eq!(signed_in["newDevice"], false);
        assert_eq!(signed_in["storeReset"], true);
    }

    #[test]
    fn the_strength_meter_runs_locally() {
        let weak = assess_password("password".into(), "alice".into(), "Alice".into());
        let strong = assess_password(
            "tournesol-vexant-42-brume".into(),
            "alice".into(),
            "Alice".into(),
        );

        assert!(!weak.is_acceptable());
        assert!(strong.is_acceptable());
    }
}
