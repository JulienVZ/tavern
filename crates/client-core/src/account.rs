// SPDX-License-Identifier: AGPL-3.0-or-later

//! Accounts: registration, login, device enrolment and the signed-in client.
//!
//! All key handling happens here, never in the user interface. The password
//! is consumed by OPAQUE and never sent. The account root secret, and the
//! identity key derived from it, exist in memory only for the time of a
//! sign-in or a credential change.
//!
//! One computer keeps one device per account (ADR 0017): signing out keeps
//! the device, so signing in again finds it and its local store.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use reqwest::Method;
use tavern_crypto::identity::{
    AccountRootSecret, CredentialUpdate, CredentialUpdatePurpose, DeviceKey, IdentityPublicKey,
    SessionChallenge, WrappingKey,
};
use tavern_crypto::local_store::{self, StoreKeyParts};
use tavern_crypto::mls::key_package;
use tavern_crypto::mls::{ClaimedKeyPackage, LeafError, Roster, VerifiedLeaf};
use tavern_crypto::opaque::client::{Login, Registration};
use tavern_crypto::opaque::{ExportKey, Password};
use tavern_crypto::recovery::RecoveryKey;
use tavern_crypto::secret::Secret;
use tavern_protocol::handle::Handle;
use tavern_protocol::rest::{
    AdminUserList, B64, Conversation, ConversationList, CreateDmRequest, CreateInviteRequest,
    CreatedInvite, DeviceList, EnrolDeviceRequest, ErrorCode, FriendList, FriendRequest,
    FriendRequestAnswer, InviteList, KeyPackageClaim, KeyPackageCount, LoginFinishRequest,
    LoginGrant, LoginOutcome, LoginStartRequest, LoginStartResponse, LoginTotpRequest, Me,
    PasswordFinishRequest, PasswordStartRequest, Platform, ReauthFinishRequest, ReauthGrant,
    ReauthStartRequest, RecoverFinishRequest, RecoverStartRequest, RecoverStartResponse,
    RegisterFinishRequest, RegisterFinishResponse, RegisterStartRequest, RegistrationResponse,
    ReopenSessionRequest, RotateRecoveryKeyRequest, SessionResponse, TotpCodeRequest,
    TotpEnrolment, TotpRecoveryCodes, UploadKeyPackagesRequest,
};
use uuid::Uuid;

use crate::api::{Api, Auth};
use crate::error::ClientError;
use crate::gateway::{Gateway, SessionEnd};
use crate::instance::InstanceUrl;
use crate::key_packages;
use crate::local::sync as kept;
use crate::local::{AccountDirectory, Binding, LocalStore, ProfileLock};
use crate::password;
use crate::store::{KnownAccounts, Records, SecretStore, StoredDevice};

/// Runs CPU-heavy work (Argon2id) off the async executor.
async fn blocking<T, F>(work: F) -> Result<T, ClientError>
where
    T: Send + 'static,
    F: FnOnce() -> T + Send + 'static,
{
    tokio::task::spawn_blocking(work)
        .await
        .map_err(|_| ClientError::Interrupted)
}

/// What became of the keys and the local store of a revoked device.
#[must_use = "the user is told whether the device's data is gone"]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Erasure {
    /// All of it is gone from this computer: each deletion was checked.
    Done,
    /// A part of it stays; a note makes the next start try again.
    Noted,
    /// A part of it stays, and could not even be noted, neither beside the
    /// store nor in the credential store. While the record is there, the
    /// next start or sign-in finds the device revoked and tries again.
    Failed,
}

/// The note left beside an account's directory while its erasure is not
/// finished (see [`InstanceClient::erase_revoked`]).
const ERASURE_NOTE: &str = ".erase";

fn erasure_note(directory: &Path) -> PathBuf {
    let mut name = directory.as_os_str().to_owned();
    name.push(ERASURE_NOTE);
    PathBuf::from(name)
}

/// Writes the note durably: the erasure that follows may be cut short.
fn write_erasure_note(note: &Path, scope: &str) -> std::io::Result<()> {
    use std::io::Write as _;
    let mut file = std::fs::File::create(note)?;
    file.write_all(scope.as_bytes())?;
    file.sync_all()?;
    #[cfg(unix)]
    if let Some(parent) = note.parent() {
        std::fs::File::open(parent)?.sync_all()?;
    }
    Ok(())
}

fn remove_erasure_note(note: &Path) -> Result<(), crate::local::LocalStoreError> {
    match std::fs::remove_file(note) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error.into()),
    }
}

/// The names of the account directories whose erasure, noted under
/// `scope`, did not finish.
fn pending_erasures(accounts: &Path, scope: &str) -> std::io::Result<Vec<String>> {
    let entries = match std::fs::read_dir(accounts) {
        Ok(entries) => entries,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(error) => return Err(error),
    };
    let mut pending = Vec::new();
    for entry in entries {
        let entry = entry?;
        let file_name = entry.file_name();
        let Some(name) = file_name
            .to_str()
            .and_then(|name| name.strip_suffix(ERASURE_NOTE))
        else {
            continue;
        };
        // Another instance's or profile's: its own start finishes it.
        if std::fs::read(entry.path())? == scope.as_bytes() {
            pending.push(name.to_owned());
        }
    }
    Ok(pending)
}

fn current_platform() -> Platform {
    if cfg!(target_os = "windows") {
        Platform::Windows
    } else if cfg!(target_os = "macos") {
        Platform::Macos
    } else {
        Platform::Linux
    }
}

/// The events waiting between the gateway and the sync engine at most.
const EVENTS_TO_ENGINE: usize = 4096;

/// How long the upkeep waits for the application to take the news of a
/// clock's skew, before it drops it.
const CLOCK_SKEW_SEND: std::time::Duration = std::time::Duration::from_secs(5);

pub(crate) fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| {
            u64::try_from(elapsed.as_millis()).unwrap_or(u64::MAX)
        })
}

/// One instance, as seen by a device that may or may not be signed in.
#[derive(Clone)]
pub struct InstanceClient {
    api: Api,
    records: Records,
    /// This window's hold of its profile: where the local stores of this
    /// computer live, and which profile; no store opens without it.
    profile: Arc<ProfileLock>,
}

impl std::fmt::Debug for InstanceClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("InstanceClient")
            .field("instance", self.api.instance())
            .finish()
    }
}

/// What the user typed to register.
#[derive(Debug)]
pub struct NewAccount<'a> {
    /// Invitation code.
    pub invite_code: &'a str,
    /// Handle as typed; it is canonicalised (lower-cased) and validated.
    pub handle: &'a str,
    /// Display name.
    pub display_name: &'a str,
    /// Password.
    pub password: &'a str,
}

/// A new account. The recovery key must be shown to the user now: it is not
/// stored anywhere and cannot be shown again.
#[derive(Debug)]
pub struct Registered {
    /// The account.
    pub user_id: Uuid,
    /// The canonical handle. It cannot be changed later.
    pub handle: Handle,
    /// Whether the invitation made this account an administrator.
    pub is_admin: bool,
    /// The recovery key.
    pub recovery_key: RecoveryKey,
}

/// Where a login stands.
#[derive(Debug)]
pub enum LoginStep {
    /// The password was right; a TOTP code is needed.
    TotpRequired(Box<PendingTotp>),
    /// Signed in.
    Done(Box<SignedIn>),
}

/// A completed login.
#[derive(Debug)]
pub struct SignedIn {
    /// The signed-in client.
    pub client: Client,
    /// `true` when this login enrolled the device. The interface must then
    /// explain that a new device starts without message history.
    pub new_device: bool,
    /// `true` when the device was known but its local store could no longer
    /// be opened: the instance lost its part of the key (for instance after
    /// an old backup was restored), or the file was damaged or deleted. The
    /// store starts empty again, and the interface must say that the local
    /// history is gone.
    pub store_reset: bool,
}

/// A login waiting for its TOTP code.
pub struct PendingTotp {
    instance: InstanceClient,
    login_id: B64,
    export_key: ExportKey,
}

impl std::fmt::Debug for PendingTotp {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("PendingTotp")
    }
}

impl PendingTotp {
    /// Submits a TOTP code or a TOTP recovery code.
    ///
    /// On a wrong code (`TOTP_INVALID`) the same `PendingTotp` can be used
    /// again. After too many attempts the instance closes the login and
    /// answers `EXCHANGE_EXPIRED`: the user starts over from the password.
    pub async fn submit(&self, code: &str) -> Result<SignedIn, ClientError> {
        let request = LoginTotpRequest {
            login_id: self.login_id.clone(),
            code: code.to_owned(),
        };
        let outcome: LoginOutcome = self
            .instance
            .api
            .call(Method::POST, "v1/auth/login/totp", Auth::None, &request)
            .await?;
        match outcome {
            LoginOutcome::Ok(grant) => self.instance.complete_login(grant, &self.export_key).await,
            LoginOutcome::TotpRequired => Err(ClientError::ServerError),
        }
    }
}

impl InstanceClient {
    /// Prepares to talk to an instance, in the profile this window holds
    /// (its local data directory, and the profile, which separates several
    /// accounts on one computer: `None` normally).
    pub fn new(
        instance: InstanceUrl,
        store: Arc<dyn SecretStore>,
        profile: Arc<ProfileLock>,
    ) -> Result<Self, ClientError> {
        let records = Records::new(store, instance.as_str(), profile.profile());
        Ok(Self {
            api: Api::new(instance)?,
            records,
            profile,
        })
    }

    /// The directory of an account's local store on this computer.
    fn account_directory(&self, user_id: Uuid) -> AccountDirectory {
        AccountDirectory(
            self.profile
                .local_data()
                .join("accounts")
                .join(local_store::directory_name(
                    self.records.scope(),
                    user_id.as_bytes(),
                )),
            self.api.instance().as_str().to_owned(),
        )
    }

    /// Opens the local store of a signed-in account (see
    /// [`AccountDirectory::open`]) and records that this device has one.
    /// Returns the store and whether it had to start empty.
    async fn open_local_store(
        &self,
        device: &StoredDevice,
        store_key: &Arc<Secret<32>>,
        fresh: bool,
    ) -> Result<(LocalStore, bool), ClientError> {
        let directory = self.account_directory(device.user_id);
        let key = Arc::clone(store_key);
        let binding = Binding {
            user_id: device.user_id,
            device_id: device.device_id,
        };
        let existed = device.local_store_created;
        let profile = Arc::clone(&self.profile);
        let opened =
            blocking(move || directory.open(&key, binding, fresh, existed, now_ms(), &profile))
                .await??;
        if !existed {
            let mut device = device.clone();
            device.local_store_created = true;
            self.records.update_device(&device)?;
        }
        Ok((opened.store, opened.reset))
    }

    /// Measurements only: the local store of the account last signed in on
    /// this profile, opened with the key its record keeps, without the
    /// instance; with its directory, the user and the device.
    #[cfg(feature = "test-faults")]
    pub(crate) async fn open_last_store_offline(
        &self,
    ) -> Result<(LocalStore, std::path::PathBuf, Uuid, Uuid), ClientError> {
        let device = self
            .records
            .last_device()?
            .ok_or_else(|| ClientError::Store("no account on this profile".to_owned()))?;
        let store_key = device
            .store_key
            .as_ref()
            .and_then(|key| Secret::<32>::from_slice(key.as_slice()))
            .ok_or_else(|| {
                ClientError::Store("signed out: sign in once in the window".to_owned())
            })?;
        let directory = self.account_directory(device.user_id).0;
        let (local, _) = self
            .open_local_store(&device, &Arc::new(store_key), false)
            .await?;
        Ok((local, directory, device.user_id, device.device_id))
    }

    /// What marks the erasure notes of this instance and profile: opaque,
    /// as the directories' names are (no user id is ever 16 zero bytes).
    fn erasure_scope(&self) -> String {
        local_store::directory_name(self.records.scope(), &[0; 16])
    }

    /// Erases this computer's copy of a revoked device: its record (its
    /// keys, its session, its store key) and its local store, which must be
    /// closed. A note beside the store's directory is written first and
    /// deleted last: whatever fails here is finished at the next start,
    /// before anything else ([`InstanceClient::finish_erasures`]). Where it
    /// cannot be written, the index of the credential store holds it. Never
    /// an error: the device is revoked already, whatever stays of it here.
    async fn erase_revoked(&self, user_id: Uuid) -> Erasure {
        let directory = self.account_directory(user_id);
        let note = erasure_note(&directory.0);
        let scope = self.erasure_scope();
        let noted = match blocking(move || write_erasure_note(&note, &scope)).await {
            Ok(Ok(())) => true,
            failed => {
                if let Ok(Err(error)) = failed {
                    tracing::warn!(%error, "could not note an erasure beside the store");
                }
                self.records.note_erasure(user_id).is_ok()
            }
        };
        let forgotten = self.records.forget_device(user_id);
        let note = erasure_note(&directory.0);
        let record_gone = forgotten.is_ok();
        let removed = blocking(move || {
            directory.remove()?;
            // The note stays as long as anything does: the record too.
            if record_gone {
                remove_erasure_note(&note)?;
            }
            Ok::<_, crate::local::LocalStoreError>(())
        })
        .await;
        let erased = record_gone
            && matches!(removed, Ok(Ok(())))
            && self.records.erasure_finished(user_id).is_ok();
        if erased {
            return Erasure::Done;
        }
        tracing::warn!(noted, "the erasure of a revoked device did not finish");
        if noted {
            Erasure::Noted
        } else {
            Erasure::Failed
        }
    }

    /// Finishes the erasures of revoked devices that did not finish (see
    /// [`InstanceClient::erase_revoked`]), on this computer, for this
    /// instance and profile. Asks nothing of the instance: called before it
    /// is reached at each start. What fails is logged and tried again at the
    /// next start: it never stops this one.
    pub async fn finish_erasures(&self) {
        let accounts = self.profile.local_data().join("accounts");
        let scope = self.erasure_scope();
        let pending = {
            let accounts = accounts.clone();
            blocking(move || pending_erasures(&accounts, &scope)).await
        };
        let mut pending = match pending {
            Ok(Ok(pending)) => pending,
            Ok(Err(error)) => {
                tracing::warn!(%error, "could not read the erasures to finish");
                Vec::new()
            }
            Err(_) => return,
        };
        let known = match self.records.known() {
            Ok(known) => known,
            Err(error) => {
                // Whose erasures these are cannot be told: none is finished.
                tracing::warn!(%error, "could not read the accounts of this computer");
                return;
            }
        };
        let name_of =
            |user: &Uuid| local_store::directory_name(self.records.scope(), user.as_bytes());
        for user in &known.erasing {
            let name = name_of(user);
            if !pending.contains(&name) {
                pending.push(name);
            }
        }
        for name in pending {
            let account = known
                .accounts
                .iter()
                .map(|account| account.user_id)
                .chain(known.erasing.iter().copied())
                .find(|user| name_of(user) == name);
            if let Some(user) = account
                && let Err(error) = self.records.forget_device(user)
            {
                tracing::warn!(%error, "could not finish the erasure of a revoked device");
                continue;
            }
            let directory = accounts.join(&name);
            let finished = blocking(move || {
                AccountDirectory(directory.clone(), String::new()).remove()?;
                remove_erasure_note(&erasure_note(&directory))
            })
            .await;
            let finished = match finished {
                Ok(Ok(())) => account.map_or(Ok(()), |user| self.records.erasure_finished(user)),
                Ok(Err(error)) => Err(error.into()),
                Err(error) => Err(error),
            };
            match finished {
                Ok(()) => tracing::info!("finished the erasure of a revoked device"),
                Err(error) => {
                    tracing::warn!(%error, "could not finish the erasure of a revoked device");
                }
            }
        }
    }

    /// Before a sign-in uses the record or the store of an account: the
    /// erasure of its revoked device that did not finish is finished, or the
    /// sign-in fails. Its note must never outlive it: the next start would
    /// erase the device enrolled since in its place.
    async fn finish_erasure_of(&self, user_id: Uuid) -> Result<(), ClientError> {
        let directory = self.account_directory(user_id);
        let note = erasure_note(&directory.0);
        let noted = note
            .try_exists()
            .map_err(crate::local::LocalStoreError::from)?;
        if !noted && !self.records.known()?.erasing.contains(&user_id) {
            return Ok(());
        }
        self.records.forget_device(user_id)?;
        blocking(move || {
            directory.remove()?;
            remove_erasure_note(&note)
        })
        .await??;
        self.records.erasure_finished(user_id)?;
        tracing::info!("finished the erasure of a revoked device");
        Ok(())
    }

    /// The instance this client talks to.
    pub fn instance(&self) -> &InstanceUrl {
        self.api.instance()
    }

    /// The accounts that have a device on this computer for this instance,
    /// to offer them at sign-in.
    pub fn known_accounts(&self) -> Result<KnownAccounts, ClientError> {
        self.records.known()
    }

    /// The handle last used on this computer for this instance, if any.
    pub fn remembered_handle(&self) -> Result<Option<String>, ClientError> {
        Ok(self.records.last_device()?.map(|device| device.handle))
    }

    /// Creates an account. Does not sign in: call [`InstanceClient::login`] next.
    ///
    /// Fails with [`ClientError::WeakPassword`] before contacting the
    /// instance when the password does not meet the strength requirement.
    pub async fn register(&self, input: NewAccount<'_>) -> Result<Registered, ClientError> {
        let handle = Handle::canonicalize(input.handle)?;
        password::check(input.password, &[handle.as_str(), input.display_name])
            .map_err(ClientError::WeakPassword)?;
        let password = Password::new(input.password);

        let (state, request) = Registration::start(&password)?;
        let response: RegistrationResponse = self
            .api
            .call(
                Method::POST,
                "v1/auth/register/start",
                Auth::None,
                &RegisterStartRequest {
                    invite_code: input.invite_code.to_owned(),
                    handle: handle.as_str().to_owned(),
                    registration_request: B64(request),
                },
            )
            .await?;

        let finish_handle = handle.clone();
        let output = blocking(move || {
            state.finish(
                &password,
                response.registration_response.as_slice(),
                &finish_handle,
            )
        })
        .await??;

        // The root secret is created here and leaves this function only
        // wrapped; the identity key is derived from it.
        let root = AccountRootSecret::generate();
        let identity = root.identity_key()?;
        let recovery_key = RecoveryKey::generate();
        let request = RegisterFinishRequest {
            invite_code: input.invite_code.to_owned(),
            handle: handle.as_str().to_owned(),
            display_name: input.display_name.to_owned(),
            registration_upload: B64(output.upload),
            identity_key: B64::from(identity.public().to_bytes()),
            wrapped_password_copy: B64(
                root.wrap(&WrappingKey::from_export_key(&output.export_key)?)?
            ),
            wrapped_recovery_copy: B64(root.wrap(&WrappingKey::from_recovery_key(&recovery_key)?)?),
        };
        let created: RegisterFinishResponse = self
            .api
            .call(
                Method::POST,
                "v1/auth/register/finish",
                Auth::None,
                &request,
            )
            .await?;

        Ok(Registered {
            user_id: created.user_id,
            handle,
            is_admin: created.is_admin,
            recovery_key,
        })
    }

    /// Runs the OPAQUE exchange and returns the instance's answer with the
    /// export key derived from the password.
    async fn opaque_login(
        &self,
        handle: &Handle,
        password: Password,
    ) -> Result<(LoginOutcome, B64, ExportKey), ClientError> {
        let (state, request) = Login::start(&password)?;
        let response: LoginStartResponse = self
            .api
            .call(
                Method::POST,
                "v1/auth/login/start",
                Auth::None,
                &LoginStartRequest {
                    handle: handle.as_str().to_owned(),
                    credential_request: B64(request),
                },
            )
            .await?;

        let finish_handle = handle.clone();
        let credential_response = response.credential_response;
        let output = blocking(move || {
            state.finish(&password, credential_response.as_slice(), &finish_handle)
        })
        .await??;

        let outcome: LoginOutcome = self
            .api
            .call(
                Method::POST,
                "v1/auth/login/finish",
                Auth::None,
                &LoginFinishRequest {
                    login_id: response.login_id.clone(),
                    credential_finalization: B64(output.finalization),
                },
            )
            .await?;
        Ok((outcome, response.login_id, output.export_key))
    }

    /// Signs in. A wrong handle and a wrong password give the same
    /// [`ClientError::InvalidCredentials`].
    pub async fn login(&self, handle: &str, password: &str) -> Result<LoginStep, ClientError> {
        // A handle that cannot exist is reported like a wrong password.
        let handle = Handle::canonicalize(handle).map_err(|_| ClientError::InvalidCredentials)?;
        let (outcome, login_id, export_key) =
            self.opaque_login(&handle, Password::new(password)).await?;
        match outcome {
            LoginOutcome::TotpRequired => Ok(LoginStep::TotpRequired(Box::new(PendingTotp {
                instance: self.clone(),
                login_id,
                export_key,
            }))),
            LoginOutcome::Ok(grant) => self
                .complete_login(grant, &export_key)
                .await
                .map(Box::new)
                .map(LoginStep::Done),
        }
    }

    /// Turns a grant into a session: reopens this device's session when the
    /// device is already enrolled for the account, enrols it otherwise. Either
    /// way the key of the local store ends up in memory and in the record.
    async fn complete_login(
        &self,
        grant: LoginGrant,
        export_key: &ExportKey,
    ) -> Result<SignedIn, ClientError> {
        let expected = IdentityPublicKey::from_bytes(grant.identity_key.as_slice())
            .map_err(|_| ClientError::UntrustedKeyMaterial)?;
        // Erased when this function returns.
        let root = AccountRootSecret::unwrap(
            grant.wrapped_password_copy.as_slice(),
            &WrappingKey::from_export_key(export_key)?,
            &expected,
        )
        .map_err(|error| {
            ClientError::from_wrapped_root(error, ClientError::UntrustedKeyMaterial)
        })?;

        self.finish_erasure_of(grant.user_id).await?;
        let known = self.records.device(grant.user_id)?;
        let (session, device_seed, wrapped, new_device, store_created) = match known {
            Some(device) => {
                let seed =
                    Secret::<32>::from_slice(device.device_seed.as_slice()).ok_or_else(|| {
                        ClientError::Store("stored device key is malformed".to_owned())
                    })?;
                match self.reopen(&grant, device.device_id, &seed).await {
                    Ok(session) => (
                        session,
                        device.device_seed,
                        Some(device.wrapped_store_key),
                        false,
                        device.local_store_created,
                    ),
                    Err(error) => {
                        if error.api_code() == Some(ErrorCode::InvalidProof) {
                            // The device was revoked. Forget it: the next
                            // login enrols this computer as a new device.
                            let erasure = self.erase_revoked(grant.user_id).await;
                            return Err(ClientError::DeviceRevoked(erasure));
                        }
                        return Err(error);
                    }
                }
            }
            None => {
                let (session, seed) = self.enrol(&grant, &root).await?;
                (session, B64::from(*seed.expose()), None, true, false)
            }
        };

        // The key of the local store: opened with the account's part and the
        // server's, or created with the device.
        let server_part = Secret::<32>::from_slice(session.local_store_share.as_slice())
            .ok_or(ClientError::ServerError)?;
        let account_part =
            root.local_store_part(grant.user_id.as_bytes(), session.device_id.as_bytes())?;
        let parts = StoreKeyParts {
            account_part: &account_part,
            server_part: &server_part,
            user_id: grant.user_id.as_bytes(),
            device_id: session.device_id.as_bytes(),
        };
        let opened = wrapped
            .as_ref()
            .and_then(|wrapped| parts.unwrap(wrapped.as_slice()).ok());
        let key_reset = wrapped.is_some() && opened.is_none();
        let (store_key, wrapped_store_key) = match (opened, wrapped) {
            (Some(store_key), Some(wrapped)) => (store_key, wrapped),
            _ => {
                let store_key = Secret::<32>::random();
                let wrapped = B64(parts.wrap(&store_key)?);
                (store_key, wrapped)
            }
        };

        let device = StoredDevice {
            user_id: grant.user_id,
            handle: grant.handle.clone(),
            device_id: session.device_id,
            device_seed,
            wrapped_store_key,
            session_token: Some(session.session_token.clone()),
            store_key: Some(B64::from(*store_key.expose())),
            // A new key cannot open what a store had before.
            local_store_created: store_created && !key_reset,
        };
        // Saved before the store is opened: if that fails, the next start
        // resumes this session and tries again, instead of enrolling anew.
        self.records.save_device(&device)?;
        let store_key = Arc::new(store_key);
        let (local, store_reset) = self
            .open_local_store(&device, &store_key, new_device || key_reset)
            .await?;
        // This account's identity key, as the unlock of the root secret
        // verified it (task 11, S): pinned, or compared with the key pinned
        // before, never replaced; another is the alarm of the account.
        let (me, own, now) = (grant.user_id, expected.to_bytes(), now_ms());
        local
            .transaction(move |transaction| {
                if !kept::pin_identity_key(transaction, me, &own, now)? {
                    kept::record_alarm(transaction, None, &own_identity_alarm(me, now))?;
                }
                Ok::<_, crate::local::LocalStoreError>(())
            })
            .await?;
        Ok(SignedIn {
            client: Client {
                instance: self.clone(),
                user_id: grant.user_id,
                device_id: session.device_id,
                session_token: session.session_token,
                store_key,
                local,
                key_packages: Arc::default(),
                clock_skew: Arc::new(std::sync::atomic::AtomicI64::new(i64::MIN)),
                unlocked_identity_key: Some(expected.to_bytes()),
            },
            new_device,
            store_reset: key_reset || store_reset,
        })
    }

    async fn reopen(
        &self,
        grant: &LoginGrant,
        device_id: Uuid,
        seed: &Secret<32>,
    ) -> Result<SessionResponse, ClientError> {
        let nonce: [u8; 32] = grant
            .session_nonce
            .as_slice()
            .try_into()
            .map_err(|_| ClientError::ServerError)?;
        let proof = DeviceKey::from_seed(seed).sign_session_proof(&SessionChallenge {
            nonce: &nonce,
            user_id: grant.user_id.as_bytes(),
            device_id: device_id.as_bytes(),
        });
        self.api
            .call(
                Method::POST,
                &format!("v1/devices/{device_id}/session"),
                Auth::Grant(&grant.enrolment_token),
                &ReopenSessionRequest {
                    proof: B64::from(proof),
                },
            )
            .await
    }

    /// Enrols this computer as a new device: derives the account identity
    /// key, certifies a fresh device key with it, and lets the identity key
    /// go out of scope, which erases it.
    async fn enrol(
        &self,
        grant: &LoginGrant,
        root: &AccountRootSecret,
    ) -> Result<(SessionResponse, Secret<32>), ClientError> {
        let identity = root.identity_key()?;

        let device_key = DeviceKey::generate();
        let device_id = Uuid::new_v4();
        let certificate = identity.certify_device(
            grant.user_id.as_bytes(),
            device_id.as_bytes(),
            &device_key.public(),
            now_ms(),
        );
        drop(identity);

        let session: SessionResponse = self
            .api
            .call(
                Method::POST,
                "v1/devices",
                Auth::Grant(&grant.enrolment_token),
                &EnrolDeviceRequest {
                    certificate: B64(certificate),
                    // Device names are encrypted for the user's own devices,
                    // which needs the MLS self-group of milestone M2.
                    name_encrypted: None,
                    platform: current_platform(),
                },
            )
            .await?;
        if session.device_id != device_id {
            return Err(ClientError::ServerError);
        }
        Ok((session, device_key.seed()))
    }

    /// Sets a new password with the recovery key, for a user who forgot
    /// theirs. Every session of the account ends; TOTP stays as it was.
    ///
    /// A malformed key, a key that does not belong to the account and an
    /// unknown handle all give [`ClientError::InvalidRecoveryKey`]. An
    /// account whose keys are in a retired format gives
    /// [`ClientError::AccountTooOld`].
    pub async fn recover(
        &self,
        handle: &str,
        recovery_key: &str,
        new_password: &str,
    ) -> Result<(), ClientError> {
        let handle = Handle::canonicalize(handle).map_err(|_| ClientError::InvalidRecoveryKey)?;
        let recovery_key =
            RecoveryKey::parse(recovery_key).map_err(|_| ClientError::InvalidRecoveryKey)?;
        password::check(new_password, &[handle.as_str()]).map_err(ClientError::WeakPassword)?;
        let password = Password::new(new_password);

        let (state, request) = Registration::start(&password)?;
        let start: RecoverStartResponse = self
            .api
            .call(
                Method::POST,
                "v1/auth/recover/start",
                Auth::None,
                &RecoverStartRequest {
                    handle: handle.as_str().to_owned(),
                    registration_request: B64(request),
                },
            )
            .await?;

        // For an unknown handle the instance returns decoys, which no key opens.
        let expected = IdentityPublicKey::from_bytes(start.identity_key.as_slice())
            .map_err(|_| ClientError::InvalidRecoveryKey)?;
        let root = AccountRootSecret::unwrap(
            start.wrapped_recovery_copy.as_slice(),
            &WrappingKey::from_recovery_key(&recovery_key)?,
            &expected,
        )
        .map_err(|error| ClientError::from_wrapped_root(error, ClientError::InvalidRecoveryKey))?;
        let challenge: [u8; 32] = start
            .challenge
            .as_slice()
            .try_into()
            .map_err(|_| ClientError::ServerError)?;

        let finish_handle = handle.clone();
        let registration_response = start.registration_response;
        let output = blocking(move || {
            state.finish(&password, registration_response.as_slice(), &finish_handle)
        })
        .await??;
        // The same root secret, wrapped under the new password: the identity
        // and the local stores of the account's devices are unchanged.
        let wrapped = root.wrap(&WrappingKey::from_export_key(&output.export_key)?)?;
        let signature = root
            .identity_key()?
            .sign_credential_update(&CredentialUpdate {
                purpose: CredentialUpdatePurpose::Recovery,
                challenge: &challenge,
                handle: &handle,
                opaque_upload: &output.upload,
                wrapped_password_copy: &wrapped,
                wrapped_recovery_copy: &[],
            });
        drop(root);

        self.api
            .call_empty(
                Method::POST,
                "v1/auth/recover/finish",
                Auth::None,
                &RecoverFinishRequest {
                    recovery_id: start.recovery_id,
                    registration_upload: B64(output.upload),
                    wrapped_password_copy: B64(wrapped),
                    signature: B64::from(signature),
                },
            )
            .await
            .map_err(|error| match error.api_code() {
                Some(ErrorCode::InvalidProof) => ClientError::InvalidRecoveryKey,
                _ => error,
            })
    }

    /// Resumes the session of the account used last on this computer, if it
    /// is still valid, and opens its local store. Needs neither the password
    /// nor, for the store, the instance's part of the key: a signed-in
    /// account keeps its store key in the record. Never a new device.
    pub async fn resume(&self) -> Result<Option<SignedIn>, ClientError> {
        // Before anything else: a revoked device whose erasure did not
        // finish is never resumed, nor offered.
        self.finish_erasures().await;
        let Some(mut device) = self.records.last_device()? else {
            return Ok(None);
        };
        let (Some(session_token), Some(store_key)) = (
            device.session_token.clone(),
            device
                .store_key
                .as_ref()
                .and_then(|key| Secret::<32>::from_slice(key.as_slice())),
        ) else {
            return Ok(None);
        };
        let me: Result<Me, ClientError> = self
            .api
            .fetch("v1/users/me", Auth::Session(&session_token))
            .await;
        match me {
            Ok(_) => {}
            Err(ClientError::SessionEnded) => {
                // Revoked while it was away (minor 10: the gateway tells
                // why, the REST API never does): its store can never be
                // opened again, it is deleted with the device's record.
                let url = self.api.instance().gateway_url()?;
                if crate::gateway::ended_session_reason(&url, &session_token).await
                    == Some(SessionEnd::Revoked)
                {
                    let erasure = self.erase_revoked(device.user_id).await;
                    return Err(ClientError::DeviceRevoked(erasure));
                }
                // Same as signing out: the device key stays, so the next
                // login reopens this device; the store key goes.
                device.sign_out();
                self.records.update_device(&device)?;
                return Ok(None);
            }
            Err(error) => return Err(error),
        }
        let store_key = Arc::new(store_key);
        let (local, store_reset) = self.open_local_store(&device, &store_key, false).await?;
        Ok(Some(SignedIn {
            client: Client {
                instance: self.clone(),
                user_id: device.user_id,
                device_id: device.device_id,
                session_token,
                store_key,
                local,
                key_packages: Arc::default(),
                clock_skew: Arc::new(std::sync::atomic::AtomicI64::new(i64::MIN)),
                unlocked_identity_key: None,
            },
            new_device: false,
            store_reset,
        }))
    }
}

/// Proof of a fresh password check, holding the account root secret in
/// memory for the one credential change it authorises. Erased when dropped.
pub struct Reauthenticated {
    handle: Handle,
    display_name: String,
    root: AccountRootSecret,
    challenge: [u8; 32],
    token: B64,
}

impl std::fmt::Debug for Reauthenticated {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Reauthenticated(<redacted>)")
    }
}

/// A signed-in device.
#[derive(Clone)]
pub struct Client {
    instance: InstanceClient,
    user_id: Uuid,
    device_id: Uuid,
    session_token: B64,
    /// Key of this device's local store.
    store_key: Arc<Secret<32>>,
    /// The local store, open while signed in.
    local: LocalStore,
    /// Held while the KeyPackages are kept up.
    key_packages: Arc<tokio::sync::Mutex<()>>,
    /// The instance's clock minus this device's, in milliseconds, measured
    /// at each connection of the gateway; `i64::MIN` until then.
    clock_skew: Arc<std::sync::atomic::AtomicI64>,
    /// The account's identity key as the unlock of the root secret verified
    /// it, at a sign-in with the password; unknown for a resumed session.
    /// Tells a wrong pin from a forged certificate (final review of task
    /// 11, important).
    unlocked_identity_key: Option<[u8; 32]>,
}

impl std::fmt::Debug for Client {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Client")
            .field("user_id", &self.user_id)
            .field("device_id", &self.device_id)
            .finish_non_exhaustive()
    }
}

impl Client {
    fn auth(&self) -> Auth<'_> {
        Auth::Session(&self.session_token)
    }

    /// This device's key, from the system keychain.
    fn device_key(&self) -> Result<DeviceKey, ClientError> {
        let device = self
            .instance
            .records
            .device(self.user_id)?
            .ok_or(ClientError::SessionEnded)?;
        let seed = Secret::<32>::from_slice(device.device_seed.as_slice())
            .ok_or_else(|| ClientError::Store("the device key is unreadable".to_owned()))?;
        Ok(DeviceKey::from_seed(&seed))
    }

    /// This device's certificate, as it enrolled: kept in the local store,
    /// read once from the instance's list of devices, and checked before it
    /// is kept: it must certify this device's key, for this account and
    /// this device, under the account's identity key. The instance checks
    /// it again at every upload of KeyPackages, which carry it.
    async fn certificate(&self) -> Result<Vec<u8>, ClientError> {
        if let Some(certificate) = self.local.certificate().await? {
            return Ok(certificate);
        }
        let certificate = self
            .devices()
            .await?
            .devices
            .into_iter()
            .find(|device| device.device_id == self.device_id)
            .ok_or(ClientError::ServerError)?
            .certificate
            .0;
        // Under the key pinned for this account (task 11, m2), from the
        // unlock of the root secret: never what `me` serves now.
        let pinned = self.own_identity_key().await?;
        let device_key = self.device_key()?;
        let checked = |key: &[u8]| {
            key_packages::check_certificate(
                key,
                &certificate,
                self.user_id,
                self.device_id,
                &device_key,
            )
        };
        if let Err(error) = checked(&pinned) {
            // A pin that differs from the account's key, as this sign-in
            // unlocked it, and a certificate of that key: the pin is wrong,
            // never the certificate (final review of task 11, important).
            return Err(match self.unlocked_identity_key {
                Some(unlocked) if unlocked[..] != pinned[..] && checked(&unlocked).is_ok() => {
                    ClientError::OwnKeyPinWrong
                }
                _ => error,
            });
        }
        self.local.set_certificate(certificate.clone()).await?;
        Ok(certificate)
    }

    /// This account's identity key as this device pinned it (task 11, S):
    /// from the unlock of the root secret at a sign-in with the password; a
    /// store from before version 10 that never pinned it pins what the
    /// instance serves, on first use, until the next such sign-in.
    async fn own_identity_key(&self) -> Result<Vec<u8>, ClientError> {
        let me = self.user_id;
        let pinned = self
            .local
            .transaction(move |transaction| kept::pinned_identity_keys(transaction, &[me]))
            .await?;
        if let Some((_, key)) = pinned.into_iter().next() {
            return Ok(key);
        }
        let trusted = crate::sync::trusted_identity_keys(self, &[me]).await?;
        trusted
            .keys
            .0
            .get(me.as_bytes())
            .map(|key| key.to_bytes().to_vec())
            .ok_or(ClientError::UntrustedKeyMaterial)
    }

    /// At each start (task 11, m2): this device's certificate, signed at its
    /// enrolment by the account's identity key, verifies under the key
    /// pinned for this account; otherwise the pin is not the account's key
    /// (a store whose pin came from the instance), and the alarm of the
    /// account is raised. Never a failure of the start.
    async fn check_own_pin(&self, certificate: &[u8]) {
        let pinned = match self.own_identity_key().await {
            Ok(pinned) => pinned,
            Err(error) => {
                tracing::warn!(%error, "cannot read this account's pinned identity key");
                return;
            }
        };
        let Ok(device_key) = self.device_key() else {
            return;
        };
        if key_packages::check_certificate(
            &pinned,
            certificate,
            self.user_id,
            self.device_id,
            &device_key,
        )
        .is_ok()
        {
            return;
        }
        tracing::warn!("this device's certificate does not verify under the pinned account key");
        let (me, now) = (self.user_id, now_ms());
        if let Err(error) = self
            .local
            .transaction(move |transaction| {
                kept::record_alarm(transaction, None, &own_identity_alarm(me, now)).map(|_| ())
            })
            .await
        {
            tracing::warn!(%error, "cannot record the alarm of the account");
        }
    }

    /// Keeps this device's KeyPackages up (ADR 0019, section 3; module
    /// `key_packages`): first forgets what is due, which never waits for the
    /// instance; then uploads the one-time packages missing on the instance,
    /// and a new last-resort package when due, or when a Welcome used it
    /// (`replace_last_resort`). Runs at each connection of the gateway, on
    /// `KeyPackagesLow` and every hour, one run at a time. The journal is
    /// erased whatever the outcome, once something was forgotten.
    ///
    /// When the instance refuses packages because this device's clock is
    /// off by more than an hour (they would not be valid yet), it fails
    /// with [`ClientError::ClockSkew`], and builds nothing more for a day
    /// unless the clock is right again: no loop of building and refusing.
    pub async fn maintain_key_packages(
        &self,
        replace_last_resort: bool,
    ) -> Result<(), ClientError> {
        let _one_at_a_time = self.key_packages.lock().await;
        let forgot = key_packages::forget_due(&self.local, now_ms()).await;
        let result = match forgot {
            Ok(_) => self.keep_key_packages_up(replace_last_resort).await,
            Err(error) => Err(error.into()),
        };
        // What was forgotten (or what a refusal made forget) leaves the
        // journal too, whatever happened after.
        if let Err(error) = self.local.erase_journal().await {
            tracing::warn!(%error, "cannot erase the journal of the local store");
        }
        result
    }

    /// The local part of the upkeep only: forgets the KeyPackages that are
    /// due, and erases the journal, without the instance. Runs as soon as
    /// the client starts, connected or not.
    async fn forget_due_key_packages(&self) {
        let _one_at_a_time = self.key_packages.lock().await;
        match key_packages::forget_due(&self.local, now_ms()).await {
            Ok(false) => {}
            Ok(true) => {
                if let Err(error) = self.local.erase_journal().await {
                    tracing::warn!(%error, "cannot erase the journal of the local store");
                }
            }
            Err(error) => tracing::warn!(%error, "cannot forget the KeyPackages due"),
        }
    }

    async fn keep_key_packages_up(&self, replace_last_resort: bool) -> Result<(), ClientError> {
        let refused_at = key_packages::refused_at(&self.local).await?;
        match key_packages::clock_gate(refused_at, self.clock_skew_ms(), now_ms()) {
            key_packages::ClockGate::Go => {}
            key_packages::ClockGate::ClockRight => {
                key_packages::set_refused_at(&self.local, None).await?;
            }
            // Measured at the next connection, whose upkeep follows.
            key_packages::ClockGate::NotMeasured => return Ok(()),
            key_packages::ClockGate::Skewed(offset_ms) => {
                return Err(ClientError::ClockSkew { offset_ms });
            }
        }
        let certificate = self.certificate().await?;
        let remaining = self.key_package_count().await?;
        let upload = key_packages::prepare(
            &self.local,
            self.device_key()?,
            certificate,
            remaining,
            replace_last_resort,
            now_ms(),
        )
        .await?;
        if upload.is_empty() {
            return Ok(());
        }
        let sent = self
            .upload_key_packages(
                upload
                    .one_time
                    .iter()
                    .map(|(_, bytes)| bytes.clone())
                    .collect(),
                upload.last_resort.as_ref().map(|(_, bytes)| bytes.clone()),
            )
            .await;
        let outcome = key_packages::Outcome::of(&sent);
        key_packages::settle(&self.local, &upload, outcome, now_ms()).await?;
        match sent {
            Ok(_) => Ok(()),
            Err(error) => match self.clock_skew_ms() {
                Some(skew)
                    if skew.unsigned_abs() > key_packages::CLOCK_TOLERANCE_MS
                        && error.api_code() == Some(ErrorCode::InvalidKeyPackage) =>
                {
                    key_packages::set_refused_at(&self.local, Some(now_ms())).await?;
                    Err(ClientError::ClockSkew { offset_ms: skew })
                }
                _ => Err(error),
            },
        }
    }

    /// How far this device's clock is behind the instance's (positive) or
    /// ahead of it (negative), in milliseconds, as last measured at the
    /// connection of the gateway.
    fn clock_skew_ms(&self) -> Option<i64> {
        let skew = self.clock_skew.load(std::sync::atomic::Ordering::Acquire);
        (skew != i64::MIN).then_some(skew)
    }

    fn api(&self) -> &Api {
        &self.instance.api
    }

    /// The account.
    pub fn user_id(&self) -> Uuid {
        self.user_id
    }

    /// This device.
    pub fn device_id(&self) -> Uuid {
        self.device_id
    }

    /// The key of this device's local store. It is the same after signing
    /// out and back in, and unknown to the instance.
    pub fn local_store_key(&self) -> &Secret<32> {
        &self.store_key
    }

    /// This device's local store for the account. Closed by signing out.
    pub fn local_store(&self) -> &LocalStore {
        &self.local
    }

    /// The signed-in account, as the instance sees it.
    pub async fn me(&self) -> Result<Me, ClientError> {
        self.api().fetch("v1/users/me", self.auth()).await
    }

    /// The active devices of the account.
    pub async fn devices(&self) -> Result<DeviceList, ClientError> {
        self.api().fetch("v1/devices", self.auth()).await
    }

    /// Uploads one-time KeyPackages of this device and, optionally, a new
    /// last-resort one, which replaces the current one (ADR 0019, section
    /// 3). Returns how many one-time packages the instance can still serve.
    pub async fn upload_key_packages(
        &self,
        one_time: Vec<Vec<u8>>,
        last_resort: Option<Vec<u8>>,
    ) -> Result<u32, ClientError> {
        let request = UploadKeyPackagesRequest {
            key_packages: one_time.into_iter().map(B64).collect(),
            last_resort: last_resort.map(B64),
        };
        let count: KeyPackageCount = self
            .api()
            .call(
                Method::POST,
                "v1/devices/me/key-packages",
                self.auth(),
                &request,
            )
            .await?;
        Ok(count.one_time)
    }

    /// How many one-time KeyPackages of this device the instance can still
    /// serve.
    pub async fn key_package_count(&self) -> Result<u32, ClientError> {
        let count: KeyPackageCount = self
            .api()
            .fetch("v1/devices/me/key-packages/count", self.auth())
            .await?;
        Ok(count.one_time)
    }

    /// Claims a KeyPackage for each active device of `user_id` (this device
    /// excepted), and checks each one against the identity key this device
    /// trusts for that user (`roster`) and the device the instance named for
    /// it. Only a [`ClaimedKeyPackage`] can be added to a group. A package
    /// whose identity does not verify (another identity key, a user outside
    /// the roster) fails the claim with [`ClientError::UntrustedKeyMaterial`]:
    /// the instance returned key material that does not verify. A package
    /// merely invalid (malformed, expired, another device's) is left out.
    pub async fn claim_key_packages(
        &self,
        user_id: Uuid,
        roster: &impl Roster,
    ) -> Result<Vec<ClaimedKeyPackage>, ClientError> {
        let claim: KeyPackageClaim = self
            .api()
            .call_without_body(
                Method::POST,
                &format!("v1/users/{user_id}/key-packages/claim"),
                self.auth(),
            )
            .await?;
        // Each package on its own (review of 10b, important 1): one whose
        // identity does not verify under the key this device trusts fails
        // the claim (an alarm for the engine); one merely invalid is left
        // out, its device joining later by external commit. The instance
        // spent them all with the claim.
        let mut valid = Vec::new();
        for served in claim.key_packages {
            let device = VerifiedLeaf {
                user_id: *user_id.as_bytes(),
                device_id: *served.device_id.as_bytes(),
            };
            if let Some(package) = claimed_package(
                key_package::validate_claimed(served.key_package.as_slice(), device, roster),
                roster,
            )? {
                valid.push(package);
            }
        }
        Ok(valid)
    }

    /// The user's friends, the requests they received and sent, and the
    /// users they block (ADR 0020).
    pub async fn friends(&self) -> Result<FriendList, ClientError> {
        self.api().fetch("v1/friends", self.auth()).await
    }

    /// Sends a friend request to the user with this handle, as typed. The
    /// instance answers `NOT_FOUND` for a handle no account has, and
    /// `BLOCKED` when this user blocks that one. A request crossing one from
    /// that user makes both friends at once.
    pub async fn send_friend_request(
        &self,
        handle: &str,
    ) -> Result<FriendRequestAnswer, ClientError> {
        let handle = Handle::canonicalize(handle)?;
        let request = FriendRequest {
            handle: handle.as_str().to_owned(),
        };
        self.api()
            .call(Method::POST, "v1/friends/requests", self.auth(), &request)
            .await
    }

    /// Accepts the friend request `user_id` sent.
    pub async fn accept_friend_request(&self, user_id: Uuid) -> Result<(), ClientError> {
        self.api()
            .act(
                Method::POST,
                &format!("v1/friends/requests/{user_id}/accept"),
                self.auth(),
            )
            .await
    }

    /// Declines the request `user_id` sent, or cancels the one sent to them.
    pub async fn remove_friend_request(&self, user_id: Uuid) -> Result<(), ClientError> {
        self.api()
            .act(
                Method::DELETE,
                &format!("v1/friends/requests/{user_id}"),
                self.auth(),
            )
            .await
    }

    /// Ends the friendship with `user_id`.
    pub async fn remove_friend(&self, user_id: Uuid) -> Result<(), ClientError> {
        self.api()
            .act(
                Method::DELETE,
                &format!("v1/friends/{user_id}"),
                self.auth(),
            )
            .await
    }

    /// Blocks `user_id`: a friendship or a request between the two ends, and
    /// they cannot reach this user any more. They are not told.
    pub async fn block(&self, user_id: Uuid) -> Result<(), ClientError> {
        self.api()
            .act(Method::PUT, &format!("v1/blocks/{user_id}"), self.auth())
            .await
    }

    /// Lifts the block on `user_id`. What they sent meanwhile is dropped.
    pub async fn unblock(&self, user_id: Uuid) -> Result<(), ClientError> {
        self.api()
            .act(Method::DELETE, &format!("v1/blocks/{user_id}"), self.auth())
            .await
    }

    /// Creates the DM with a friend, or returns it if it exists: there is
    /// one per pair of users. `NOT_FRIENDS` for anyone else. A DM whose
    /// `epoch` is `None` has no MLS group yet: this device builds it.
    pub async fn create_dm(&self, user_id: Uuid) -> Result<Conversation, ClientError> {
        self.api()
            .call(
                Method::POST,
                "v1/conversations",
                self.auth(),
                &CreateDmRequest { user_id },
            )
            .await
    }

    /// The user's conversations, oldest first.
    pub async fn conversations(&self) -> Result<ConversationList, ClientError> {
        self.api().fetch("v1/conversations", self.auth()).await
    }

    /// Revokes another device of the account. This one is refused: what
    /// becomes of its data must be told ([`Client::erase_device`]).
    pub async fn revoke_device(&self, device_id: Uuid) -> Result<(), ClientError> {
        if device_id == self.device_id {
            return Err(ClientError::OwnDevice);
        }
        self.revoke(device_id).await
    }

    async fn revoke(&self, device_id: Uuid) -> Result<(), ClientError> {
        self.api()
            .act(
                Method::DELETE,
                &format!("v1/devices/{device_id}"),
                self.auth(),
            )
            .await
    }

    /// This device was revoked: its store can never be opened again (the
    /// instance erased its part of the key), so it is closed and deleted
    /// with the device's record. The sync engine must be stopped first.
    async fn forget_revoked_device(&self) -> Erasure {
        self.local.close();
        self.instance.erase_revoked(self.user_id).await
    }

    /// Signs out and erases this device: it is revoked on the instance, which
    /// destroys its part of the local store key, and its record and its
    /// local store are deleted from this computer. The next sign-in enrols a
    /// new device, without history. This cannot be undone.
    ///
    /// An error means that the instance did not revoke it, and that nothing
    /// was erased. Once it is revoked, tells what became of its data here.
    pub async fn erase_device(self) -> Result<Erasure, ClientError> {
        self.revoke(self.device_id).await?;
        Ok(self.forget_revoked_device().await)
    }

    /// Signs out. The device stays enrolled and keeps its key and its wrapped
    /// store key: the next login to this account reopens the same device and
    /// its local store. Until then the store cannot be read.
    pub async fn logout(self) -> Result<(), ClientError> {
        let result = self
            .api()
            .act(Method::POST, "v1/auth/logout", self.auth())
            .await;
        self.forget_session()?;
        match result {
            Ok(()) | Err(ClientError::SessionEnded) => Ok(()),
            Err(error) => Err(error),
        }
    }

    /// After the instance ended this session (`ClientError::SessionEnded`
    /// from the REST API, which never says why): asks the gateway why
    /// (minor 10). A revoked device is forgotten with its keys and its local
    /// store, as if the gateway had told it first; any other end only signs
    /// it out, the device kept. The engine must be stopped first. Tells the
    /// reason, and what became of the device's data if it was to be erased.
    pub async fn session_ended(
        &self,
    ) -> Result<(Option<SessionEnd>, Option<Erasure>), ClientError> {
        let reason = self.end_reason().await;
        Ok((reason, self.settle_end(reason).await?))
    }

    /// The first half of [`Client::session_ended`]: closes the local store,
    /// and asks the gateway why the session ended (up to half a minute).
    pub async fn end_reason(&self) -> Option<SessionEnd> {
        self.local.close();
        let url = self.instance.instance().gateway_url().ok()?;
        crate::gateway::ended_session_reason(&url, &self.session_token).await
    }

    /// The second half: forgets the device if it was revoked, only the
    /// session otherwise. Nothing when the user signed in again since: the
    /// record is another session's then, or another device's. No sign-in
    /// may run at the same time (the shell holds its session meanwhile).
    /// Tells what became of the device's data, when it was to be erased.
    pub async fn settle_end(
        &self,
        reason: Option<SessionEnd>,
    ) -> Result<Option<Erasure>, ClientError> {
        let settled = self.settle_own_end(reason).await;
        if let Err(error) = &settled {
            tracing::warn!(%error, "the end of a session was not settled on this computer");
        }
        settled
    }

    async fn settle_own_end(
        &self,
        reason: Option<SessionEnd>,
    ) -> Result<Option<Erasure>, ClientError> {
        self.local.close();
        let later = self
            .instance
            .records
            .device(self.user_id)?
            .is_some_and(|record| {
                record.device_id != self.device_id
                    || record
                        .session_token
                        .is_some_and(|token| token != self.session_token)
            });
        if later {
            return Ok(None);
        }
        if reason == Some(SessionEnd::Revoked) {
            Ok(Some(self.forget_revoked_device().await))
        } else {
            self.forget_session()?;
            Ok(None)
        }
    }

    /// Closes the local store, and removes the session token and the store
    /// key from the record, keeping the device key. Also used when the
    /// instance ended the session.
    pub fn forget_session(&self) -> Result<(), ClientError> {
        self.local.close();
        let records = &self.instance.records;
        if let Some(mut device) = records.device(self.user_id)? {
            device.sign_out();
            records.update_device(&device)?;
        }
        Ok(())
    }

    /// The instance this client signed in to.
    pub(crate) fn instance_url(&self) -> &InstanceUrl {
        self.instance.instance()
    }

    /// Starts messaging on this device: the real-time connection, owned by
    /// the sync engine (ADR 0019, task 10b), which makes each conversation
    /// live and passes on what it does not handle itself, in order. At
    /// each connection, and on `KeyPackagesLow`, the device keeps its
    /// KeyPackages up by itself ([`Client::maintain_key_packages`]), and
    /// every hour whatever the connection. Needs this device's certificate,
    /// read from the instance once if the store does not keep it yet.
    pub async fn start_sync(
        &self,
    ) -> Result<
        (
            crate::sync::SyncEngine,
            tokio::sync::mpsc::Receiver<crate::sync::SyncEvent>,
        ),
        ClientError,
    > {
        self.start_sync_sized(crate::gateway::EVENT_QUEUE, EVENTS_TO_ENGINE)
            .await
    }

    /// Tests only: records `generation` as the instance generation this
    /// device saw last (task 10c, C), as if it had seen a later backup.
    #[cfg(feature = "test-faults")]
    pub async fn saw_instance_generation(&self, generation: u64) -> Result<(), ClientError> {
        key_packages::saw_generation(&self.local, generation)
            .await
            .map_err(Into::into)
    }

    /// Tests only: [`Client::start_sync`] with queues of these sizes, the
    /// gateway's and the engine's (small, so that a replay overflows them).
    #[cfg(feature = "test-faults")]
    pub async fn start_sync_with_queues(
        &self,
        gateway: usize,
        engine: usize,
    ) -> Result<
        (
            crate::sync::SyncEngine,
            tokio::sync::mpsc::Receiver<crate::sync::SyncEvent>,
        ),
        ClientError,
    > {
        self.start_sync_sized(gateway, engine).await
    }

    async fn start_sync_sized(
        &self,
        gateway_queue: usize,
        engine_queue: usize,
    ) -> Result<
        (
            crate::sync::SyncEngine,
            tokio::sync::mpsc::Receiver<crate::sync::SyncEvent>,
        ),
        ClientError,
    > {
        use crate::gateway::{Delivered, GatewayEvent, Missed, deliver};
        let signing = crate::sync::Signing {
            key: self.device_key()?,
            certificate: self.certificate().await?,
        };
        self.check_own_pin(&signing.certificate).await;
        let welcomes_dropped = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let (gateway, mut raw) = Gateway::start_with(
            self.api().instance().gateway_url()?,
            self.session_token.clone(),
            crate::gateway::REQUEST_TIMEOUT,
            gateway_queue,
            Arc::clone(&welcomes_dropped),
        )?;
        // Between the gateway and the engine: the clock's skew and the
        // upkeep of KeyPackages. Room for a whole replay of `Ready` (the
        // client's inbox holds 500 Welcomes): the gateway's own queue is
        // short, and an event that does not fit there closes the
        // connection; while the engine's reader writes a batch, the replay
        // waits here (task 10b, the replay of 500 Welcomes).
        let (events, gateway_events) = tokio::sync::mpsc::channel(engine_queue);
        let client = self.duplicate();
        // What is due locally at once, connected or not; the whole upkeep
        // every hour whatever the connection, the first an hour from now
        // (the connection runs one as it comes up), while the gateway lives.
        let hourly = key_packages::spawn_upkeep(
            key_packages::UPKEEP_INTERVAL,
            {
                let client = client.duplicate();
                move || {
                    let client = client.duplicate();
                    async move { client.forget_due_key_packages().await }
                }
            },
            {
                let (client, events) = (client.duplicate(), events.clone());
                move || {
                    let (client, events) = (client.duplicate(), events.clone());
                    async move { client.upkeep(&events).await }
                }
            },
        );
        let forwarder_dropped = Arc::clone(&welcomes_dropped);
        let checked = Arc::new(crate::sync::Checked::default());
        let live_checked = Arc::clone(&checked);
        tokio::spawn(async move {
            // As the gateway's own queue: notifications of sequences take a
            // bounded room and are dropped beyond it (`EventsMissed`), a
            // Welcome that does not fit is dropped (`WelcomesMissed`); any
            // other event waits for room (final review of 10b, minor 4).
            let mut missed = Missed::noting(forwarder_dropped);
            let mut tick = tokio::time::interval(Duration::from_secs(1));
            loop {
                let event = tokio::select! {
                    event = raw.recv() => match event {
                        Some(event) => event,
                        None => break,
                    },
                    _ = tick.tick(), if missed.owed() => {
                        if missed.tell(&events) == Delivered::Gone {
                            break;
                        }
                        continue;
                    }
                };
                // The instance generation, recorded and checked before
                // anything of this connection is handed on (task 10c, C):
                // gone back, everything stops (M2).
                if let GatewayEvent::Connected { connection, .. } = &event {
                    if let Some(went_back) = client.see_instance_generation(&event).await {
                        hourly.abort();
                        let _ = events.send(went_back).await;
                        break;
                    }
                    checked.passed(*connection);
                }
                if let GatewayEvent::Connected { server_time_ms, .. } = &event {
                    let skew = i64::try_from(*server_time_ms)
                        .unwrap_or(i64::MAX)
                        .saturating_sub(i64::try_from(now_ms()).unwrap_or(i64::MAX));
                    client
                        .clock_skew
                        .store(skew, std::sync::atomic::Ordering::Release);
                }
                if matches!(
                    event,
                    GatewayEvent::Connected { .. } | GatewayEvent::KeyPackagesLow { .. }
                ) {
                    let (client, events) = (client.duplicate(), events.clone());
                    tokio::spawn(async move { client.upkeep(&events).await });
                }
                match deliver(&events, event.clone(), &mut missed) {
                    Delivered::Yes | Delivered::Dropped => {}
                    Delivered::Overflow => {
                        if events.send(event).await.is_err() {
                            break;
                        }
                    }
                    Delivered::Gone => break,
                }
            }
            hourly.abort();
        });
        let live = Arc::new(crate::sync::Live::new(
            self.duplicate(),
            gateway,
            live_checked,
            welcomes_dropped,
        ));
        let (engine, received) = crate::sync::Engine::start(
            self.local.clone(),
            Arc::clone(&live),
            self.device_id,
            signing,
            gateway_events,
            now_ms,
            crate::sync::client_version(),
        );
        Ok((crate::sync::SyncEngine::new(engine, live), received))
    }

    /// The instance generation of `connected` (task 10c, C, R1 to R4),
    /// before it is handed on: recorded, a restore handled once (R2, in one
    /// transaction without the instance), tried again until the store takes
    /// it. Returns the event that stops everything if the instance went
    /// back (M2); nothing before gateway minor 7, whose instances say no
    /// generation.
    async fn see_instance_generation(
        &self,
        connected: &crate::gateway::GatewayEvent,
    ) -> Option<crate::gateway::GatewayEvent> {
        use crate::gateway::{GatewayEvent, SecurityNoticeKind};
        let GatewayEvent::Connected {
            instance_generation,
            protocol_minor,
            security_notices,
            ..
        } = connected
        else {
            return None;
        };
        if *protocol_minor < 7 {
            return None;
        }
        // The restore's notice this device has not acknowledged, with the
        // date of its backup, kept before it is.
        let notice = security_notices
            .iter()
            .filter(|notice| {
                matches!(
                    notice.kind,
                    SecurityNoticeKind::InstanceRestored
                        | SecurityNoticeKind::InstanceRestoredAdmin
                )
            })
            .max_by_key(|notice| notice.created_at_ms)
            .map(|notice| notice.backup_taken_at_ms);
        let mut wait = Duration::from_secs(1);
        let seen = loop {
            let result = {
                let _one_at_a_time = self.key_packages.lock().await;
                key_packages::see_generation(&self.local, *instance_generation, notice, now_ms())
                    .await
            };
            match result {
                Ok(seen) => break seen,
                Err(error) => {
                    tracing::warn!(%error, "cannot record the instance generation");
                    tokio::time::sleep(wait).await;
                    wait = (wait * 2).min(Duration::from_secs(60));
                }
            }
        };
        match seen {
            key_packages::Generation::Seen { restored } => {
                // The private parts forgotten leave the journal too.
                if restored && let Err(error) = self.local.erase_journal().await {
                    tracing::warn!(%error, "cannot erase the journal of the local store");
                }
                None
            }
            key_packages::Generation::WentBack { seen } => {
                tracing::error!(
                    seen,
                    announced = instance_generation,
                    "the instance went back to an earlier generation: the sync stops"
                );
                Some(GatewayEvent::InstanceWentBack {
                    seen,
                    announced: *instance_generation,
                })
            }
        }
    }

    /// One run of the upkeep of the KeyPackages, in the background: a
    /// failure is logged, and a clock that makes the instance refuse them
    /// is told to the application ([`crate::gateway::GatewayEvent::ClockSkew`]).
    async fn upkeep(&self, events: &tokio::sync::mpsc::Sender<crate::gateway::GatewayEvent>) {
        match self.maintain_key_packages(false).await {
            Ok(()) => {}
            Err(ClientError::ClockSkew { offset_ms }) => {
                tracing::warn!(
                    offset_ms,
                    "this device's clock makes the instance refuse its KeyPackages"
                );
                // Told once a day at most (the gate): waited for a while
                // rather than dropped when the application is busy (task
                // 12), never for long.
                let told = tokio::time::timeout(
                    CLOCK_SKEW_SEND,
                    events.send(crate::gateway::GatewayEvent::ClockSkew { offset_ms }),
                )
                .await;
                if !matches!(told, Ok(Ok(()))) {
                    tracing::warn!("the application could not be told of the clock's skew");
                }
            }
            Err(error) => tracing::warn!(%error, "cannot keep the KeyPackages up"),
        }
    }

    /// Another handle on this signed-in client, for its background tasks.
    fn duplicate(&self) -> Self {
        Self {
            instance: self.instance.clone(),
            user_id: self.user_id,
            device_id: self.device_id,
            session_token: self.session_token.clone(),
            store_key: Arc::clone(&self.store_key),
            local: self.local.clone(),
            key_packages: Arc::clone(&self.key_packages),
            clock_skew: Arc::clone(&self.clock_skew),
            unlocked_identity_key: self.unlocked_identity_key,
        }
    }

    // --- Credential changes ---

    /// Proves knowledge of the current password again (and of the second
    /// factor when TOTP is enabled). The result authorises exactly one
    /// credential change and expires after five minutes.
    pub async fn reauthenticate(
        &self,
        password: &str,
        totp_code: Option<&str>,
    ) -> Result<Reauthenticated, ClientError> {
        let me = self.me().await?;
        let handle = Handle::canonicalize(&me.handle).map_err(|_| ClientError::ServerError)?;
        let password = Password::new(password);

        let (state, request) = Login::start(&password)?;
        let start: LoginStartResponse = self
            .api()
            .call(
                Method::POST,
                "v1/auth/reauth/start",
                self.auth(),
                &ReauthStartRequest {
                    credential_request: B64(request),
                },
            )
            .await?;
        let finish_handle = handle.clone();
        let credential_response = start.credential_response;
        let output = blocking(move || {
            state.finish(&password, credential_response.as_slice(), &finish_handle)
        })
        .await??;

        let grant: ReauthGrant = self
            .api()
            .call(
                Method::POST,
                "v1/auth/reauth/finish",
                self.auth(),
                &ReauthFinishRequest {
                    login_id: start.login_id,
                    credential_finalization: B64(output.finalization),
                    totp_code: totp_code.map(str::to_owned),
                },
            )
            .await?;

        let expected = IdentityPublicKey::from_bytes(me.identity_key.as_slice())
            .map_err(|_| ClientError::UntrustedKeyMaterial)?;
        let root = AccountRootSecret::unwrap(
            grant.wrapped_password_copy.as_slice(),
            &WrappingKey::from_export_key(&output.export_key)?,
            &expected,
        )
        .map_err(|error| {
            ClientError::from_wrapped_root(error, ClientError::UntrustedKeyMaterial)
        })?;
        let challenge = grant
            .challenge
            .as_slice()
            .try_into()
            .map_err(|_| ClientError::ServerError)?;
        Ok(Reauthenticated {
            handle,
            display_name: me.display_name,
            root,
            challenge,
            token: grant.reauth_token,
        })
    }

    /// Changes the password. Every other device of the account is signed out
    /// and must sign in again with the new password; this device stays in.
    pub async fn change_password(
        &self,
        reauth: Reauthenticated,
        new_password: &str,
    ) -> Result<(), ClientError> {
        password::check(
            new_password,
            &[reauth.handle.as_str(), &reauth.display_name],
        )
        .map_err(ClientError::WeakPassword)?;
        let password = Password::new(new_password);

        let (state, request) = Registration::start(&password)?;
        let response: RegistrationResponse = self
            .api()
            .call(
                Method::POST,
                "v1/account/password/start",
                self.auth(),
                &PasswordStartRequest {
                    reauth_token: reauth.token.clone(),
                    registration_request: B64(request),
                },
            )
            .await?;
        let finish_handle = reauth.handle.clone();
        let output = blocking(move || {
            state.finish(
                &password,
                response.registration_response.as_slice(),
                &finish_handle,
            )
        })
        .await??;

        // The root secret is wrapped again under the new export key.
        let wrapped = reauth
            .root
            .wrap(&WrappingKey::from_export_key(&output.export_key)?)?;
        let identity = reauth.root.identity_key()?;
        let signature = identity.sign_credential_update(&CredentialUpdate {
            purpose: CredentialUpdatePurpose::PasswordChange,
            challenge: &reauth.challenge,
            handle: &reauth.handle,
            opaque_upload: &output.upload,
            wrapped_password_copy: &wrapped,
            wrapped_recovery_copy: &[],
        });
        self.api()
            .call_empty(
                Method::POST,
                "v1/account/password/finish",
                self.auth(),
                &PasswordFinishRequest {
                    reauth_token: reauth.token,
                    registration_upload: B64(output.upload),
                    wrapped_password_copy: B64(wrapped),
                    signature: B64::from(signature),
                },
            )
            .await
    }

    /// Replaces the recovery key. The previous one stops working at once.
    /// The new key must be shown to the user now: it is stored nowhere.
    pub async fn rotate_recovery_key(
        &self,
        reauth: Reauthenticated,
    ) -> Result<RecoveryKey, ClientError> {
        let recovery_key = RecoveryKey::generate();
        let wrapped = reauth
            .root
            .wrap(&WrappingKey::from_recovery_key(&recovery_key)?)?;
        let identity = reauth.root.identity_key()?;
        let signature = identity.sign_credential_update(&CredentialUpdate {
            purpose: CredentialUpdatePurpose::RecoveryKeyRotation,
            challenge: &reauth.challenge,
            handle: &reauth.handle,
            opaque_upload: &[],
            wrapped_password_copy: &[],
            wrapped_recovery_copy: &wrapped,
        });
        self.api()
            .call_empty(
                Method::POST,
                "v1/account/recovery-key",
                self.auth(),
                &RotateRecoveryKeyRequest {
                    reauth_token: reauth.token,
                    wrapped_recovery_copy: B64(wrapped),
                    signature: B64::from(signature),
                },
            )
            .await?;
        Ok(recovery_key)
    }

    // --- TOTP ---

    /// Starts enabling TOTP. Returns the secret to show as text and QR code.
    pub async fn totp_enable(&self) -> Result<TotpEnrolment, ClientError> {
        self.api()
            .call(Method::POST, "v1/account/totp/enable", self.auth(), &())
            .await
    }

    /// Confirms TOTP with a first code. Returns the recovery codes, to be
    /// shown once.
    pub async fn totp_confirm(&self, code: &str) -> Result<TotpRecoveryCodes, ClientError> {
        let request = TotpCodeRequest {
            code: code.to_owned(),
        };
        self.api()
            .call(
                Method::POST,
                "v1/account/totp/confirm",
                self.auth(),
                &request,
            )
            .await
    }

    /// Disables TOTP with a current code or a recovery code.
    pub async fn totp_disable(&self, code: &str) -> Result<(), ClientError> {
        let request = TotpCodeRequest {
            code: code.to_owned(),
        };
        self.api()
            .call_empty(
                Method::POST,
                "v1/account/totp/disable",
                self.auth(),
                &request,
            )
            .await
    }

    // --- Administration ---

    /// Creates an invitation code (administrators only).
    pub async fn create_invite(
        &self,
        max_uses: Option<u32>,
        expires_in_hours: Option<u32>,
    ) -> Result<CreatedInvite, ClientError> {
        let request = CreateInviteRequest {
            max_uses,
            expires_in_hours,
        };
        self.api()
            .call(Method::POST, "v1/admin/invites", self.auth(), &request)
            .await
    }

    /// Lists invitations (administrators only).
    pub async fn invites(&self) -> Result<InviteList, ClientError> {
        self.api().fetch("v1/admin/invites", self.auth()).await
    }

    /// Revokes an invitation (administrators only).
    pub async fn revoke_invite(&self, invite_id: Uuid) -> Result<(), ClientError> {
        self.api()
            .act(
                Method::DELETE,
                &format!("v1/admin/invites/{invite_id}"),
                self.auth(),
            )
            .await
    }

    /// Lists the accounts of the instance (administrators only).
    pub async fn users(&self) -> Result<AdminUserList, ClientError> {
        self.api().fetch("v1/admin/users", self.auth()).await
    }

    /// Disables or re-enables an account (administrators only).
    pub async fn set_user_disabled(
        &self,
        user_id: Uuid,
        disabled: bool,
    ) -> Result<(), ClientError> {
        let action = if disabled { "disable" } else { "enable" };
        self.api()
            .act(
                Method::POST,
                &format!("v1/admin/users/{user_id}/{action}"),
                self.auth(),
            )
            .await
    }

    /// Disables the TOTP of a user who lost their authenticator and recovery
    /// codes (administrators only). The user's devices are notified.
    pub async fn disable_user_totp(&self, user_id: Uuid) -> Result<(), ClientError> {
        self.api()
            .act(
                Method::POST,
                &format!("v1/admin/users/{user_id}/totp/disable"),
                self.auth(),
            )
            .await
    }
}

/// What a claimed KeyPackage comes to (review of 10b, important 1; ADR
/// 0019, task 11): kept if valid; one whose identity does not verify under
/// the key this device trusts, nor under one it recorded as served for that
/// user, fails the claim (an alarm); one certified under a recorded key
/// (a changed identity, kept or not) or carrying a key recorded for its
/// device is left out without an alarm (review of plan v2, Im1); a device
/// seen before with another key not recorded yet is an alarm about it;
/// one merely invalid, or of a later client, is left out, its device
/// joining later.
pub(crate) fn claimed_package(
    validated: Result<ClaimedKeyPackage, key_package::KeyPackageError>,
    roster: &impl Roster,
) -> Result<Option<ClaimedKeyPackage>, ClientError> {
    match validated {
        Ok(package) => Ok(Some(package)),
        Err(key_package::KeyPackageError::Leaf(
            LeafError::NotParticipant(_) | LeafError::Untrusted(_) | LeafError::KeyMismatch(_),
        )) => Err(ClientError::UntrustedKeyMaterial),
        // A device of a later client (issue #13, m4): left out, nothing
        // waits for it; it joins once this client is updated.
        Err(key_package::KeyPackageError::Leaf(LeafError::NewerVersion(_))) => {
            tracing::warn!("a KeyPackage of a later client is left out");
            Ok(None)
        }
        Err(key_package::KeyPackageError::Leaf(LeafError::ChangedIdentity(_))) => {
            tracing::warn!("a KeyPackage under a changed identity key is left out");
            Ok(None)
        }
        Err(key_package::KeyPackageError::Leaf(LeafError::PinnedKeyChanged {
            user,
            device,
            key,
        })) => {
            let leaf = VerifiedLeaf {
                user_id: user,
                device_id: device,
            };
            if roster.device_change_recorded(&leaf, &key) {
                tracing::warn!("a KeyPackage with a device's changed key is left out");
                return Ok(None);
            }
            Err(ClientError::DeviceKeyChanged {
                user: Uuid::from_bytes(user),
                device: Uuid::from_bytes(device),
                key,
            })
        }
        Err(error) => {
            tracing::warn!(%error, "a KeyPackage claimed is left out");
            Ok(None)
        }
    }
}

/// The alarm of the account: its own identity key served, or pinned,
/// differently from the account's (ADR 0019, task 11, S).
fn own_identity_alarm(me: Uuid, now: u64) -> kept::AlarmRecord {
    kept::AlarmRecord {
        cause: kept::AlarmCause::OwnIdentityChanged,
        device: None,
        user: Some(me),
        at_ms: now,
        lifted: false,
    }
}

#[cfg(test)]
mod erasure_tests {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};

    use tavern_protocol::rest::B64;
    use uuid::Uuid;
    use zeroize::Zeroizing;

    use super::{
        Erasure, InstanceClient, erasure_note, pending_erasures, remove_erasure_note,
        write_erasure_note,
    };
    use crate::error::ClientError;
    use crate::instance::InstanceUrl;
    use crate::local::ProfileLock;
    use crate::store::{DeletionFault, MemoryStore, SecretStore, StoredDevice};

    /// A secret store whose reads (a locked keychain) or changes fail on
    /// demand.
    #[derive(Debug, Default)]
    struct Locked {
        store: MemoryStore,
        locked: AtomicBool,
        read_only: AtomicBool,
    }

    impl Locked {
        fn change(&self) -> Result<(), ClientError> {
            if self.read_only.load(Ordering::SeqCst) {
                return Err(ClientError::Store("read only (test)".to_owned()));
            }
            Ok(())
        }
    }

    impl SecretStore for Locked {
        fn read(&self, key: &str) -> Result<Option<Zeroizing<Vec<u8>>>, ClientError> {
            if self.locked.load(Ordering::SeqCst) {
                return Err(ClientError::Store("locked (test)".to_owned()));
            }
            self.store.read(key)
        }

        fn write(&self, key: &str, secret: &[u8]) -> Result<(), ClientError> {
            self.change()?;
            self.store.write(key, secret)
        }

        fn delete(&self, key: &str) -> Result<(), ClientError> {
            self.change()?;
            self.store.delete(key)
        }
    }

    /// A computer with one account signed in, and its local store's
    /// directory. No instance answers there: none is asked.
    fn computer(
        data: &tempfile::TempDir,
        store: Arc<dyn SecretStore>,
    ) -> (InstanceClient, Uuid, std::path::PathBuf) {
        let lock = Arc::new(ProfileLock::acquire(data.path(), None).unwrap());
        let url = InstanceUrl::parse("http://127.0.0.1:9").unwrap();
        let instance = InstanceClient::new(url, store, lock).unwrap();
        let user = Uuid::from_u128(1);
        instance
            .records
            .save_device(&StoredDevice {
                user_id: user,
                handle: "alice".to_owned(),
                device_id: Uuid::from_u128(2),
                device_seed: B64(vec![0xAB; 32]),
                wrapped_store_key: B64(vec![0xEF; 73]),
                session_token: None,
                store_key: None,
                local_store_created: true,
            })
            .unwrap();
        let directory = instance.account_directory(user).0;
        std::fs::create_dir_all(&directory).unwrap();
        (instance, user, directory)
    }

    /// A record the credential store says it deleted, and still holds: the
    /// erasure is not done, its note stays, and the next start finishes it.
    #[tokio::test]
    async fn a_record_that_stays_keeps_the_erasure_to_finish() {
        for fault in [DeletionFault::Ignored, DeletionFault::Refused] {
            let data = tempfile::tempdir().unwrap();
            let store = Arc::new(MemoryStore::default());
            let (instance, user, directory) = computer(&data, store.clone());

            store.fail_deletions(fault, u32::MAX);
            assert_eq!(
                instance.erase_revoked(user).await,
                Erasure::Noted,
                "{fault:?}"
            );
            assert!(erasure_note(&directory).exists(), "{fault:?}: noted");
            assert!(instance.records.device(user).unwrap().is_some());
            // Still failing at the next start: noted still.
            instance.finish_erasures().await;
            assert!(erasure_note(&directory).exists(), "{fault:?}: noted still");

            store.fail_deletions(fault, 0);
            instance.finish_erasures().await;
            assert!(instance.records.device(user).unwrap().is_none());
            assert!(instance.known_accounts().unwrap().accounts.is_empty());
            assert!(!erasure_note(&directory).exists(), "{fault:?}: finished");
        }
    }

    /// No note can be written beside the store, which stays: the next start
    /// finishes the erasure all the same.
    #[cfg(unix)]
    #[tokio::test]
    async fn an_erasure_without_its_note_is_finished_at_the_next_start() {
        use std::os::unix::fs::PermissionsExt;
        let permissions = |mode| std::fs::Permissions::from_mode(mode);

        for keychain_refuses in [false, true] {
            let data = tempfile::tempdir().unwrap();
            let store = Arc::new(MemoryStore::default());
            let (instance, user, directory) = computer(&data, store.clone());
            std::fs::write(directory.join("store.db"), b"history").unwrap();
            let accounts = directory.parent().unwrap().to_owned();
            if keychain_refuses {
                store.fail_deletions(DeletionFault::Refused, u32::MAX);
            }
            std::fs::set_permissions(&directory, permissions(0o500)).unwrap();
            std::fs::set_permissions(&accounts, permissions(0o500)).unwrap();
            let told = instance.erase_revoked(user).await;
            std::fs::set_permissions(&accounts, permissions(0o700)).unwrap();
            std::fs::set_permissions(&directory, permissions(0o700)).unwrap();
            assert_eq!(told, Erasure::Noted, "in the credential store");
            assert!(!erasure_note(&directory).exists(), "no note");
            assert!(directory.exists(), "the store stays");

            store.fail_deletions(DeletionFault::Refused, 0);
            instance.finish_erasures().await;
            assert!(!directory.exists(), "keychain {keychain_refuses}: erased");
            assert!(instance.records.device(user).unwrap().is_none());
            assert!(instance.known_accounts().unwrap().accounts.is_empty());
        }
    }

    /// Noted in the credential store, then a sign-in in the same run: it
    /// finishes the erasure first, and leaves no note that the next start
    /// would follow against the device enrolled since.
    #[tokio::test]
    async fn a_sign_in_finishes_an_erasure_noted_in_the_credential_store() {
        let data = tempfile::tempdir().unwrap();
        let store = Arc::new(MemoryStore::default());
        let (instance, user, directory) = computer(&data, store.clone());
        instance.records.note_erasure(user).unwrap();
        // Whatever becomes of the record meanwhile, the note stays.
        instance.records.forget_device(user).unwrap();
        assert_eq!(instance.records.known().unwrap().erasing, [user]);

        instance.finish_erasure_of(user).await.unwrap();
        assert!(!directory.exists());
        assert!(instance.records.known().unwrap().erasing.is_empty());
    }

    /// Neither the disk nor the credential store takes anything: said as
    /// such, and the record is still there for the next start.
    #[cfg(unix)]
    #[tokio::test]
    async fn an_erasure_noted_nowhere_has_failed() {
        use std::os::unix::fs::PermissionsExt;
        let permissions = |mode| std::fs::Permissions::from_mode(mode);

        let data = tempfile::tempdir().unwrap();
        let store = Arc::new(Locked::default());
        let (instance, user, directory) = computer(&data, store.clone());
        let accounts = directory.parent().unwrap().to_owned();
        store.read_only.store(true, Ordering::SeqCst);
        std::fs::set_permissions(&accounts, permissions(0o500)).unwrap();
        let told = instance.erase_revoked(user).await;
        std::fs::set_permissions(&accounts, permissions(0o700)).unwrap();
        assert_eq!(told, Erasure::Failed);
        assert!(instance.records.device(user).unwrap().is_some());
    }

    /// The index cannot be read: whose erasure it is cannot be told, so
    /// nothing is said to be finished.
    #[tokio::test]
    async fn an_index_that_cannot_be_read_keeps_the_erasure_to_finish() {
        let data = tempfile::tempdir().unwrap();
        let store = Arc::new(Locked::default());
        let (instance, user, directory) = computer(&data, store.clone());
        write_erasure_note(&erasure_note(&directory), &instance.erasure_scope()).unwrap();

        store.locked.store(true, Ordering::SeqCst);
        instance.finish_erasures().await;
        assert!(erasure_note(&directory).exists(), "noted still");

        store.locked.store(false, Ordering::SeqCst);
        instance.finish_erasures().await;
        assert!(instance.records.device(user).unwrap().is_none());
        assert!(!erasure_note(&directory).exists());
    }

    #[test]
    fn only_the_notes_of_this_instance_and_profile_are_pending() {
        let accounts = tempfile::tempdir().unwrap();
        let mine = accounts.path().join("aaaa");
        let theirs = accounts.path().join("bbbb");
        std::fs::create_dir(&mine).unwrap();
        std::fs::create_dir(&theirs).unwrap();
        std::fs::create_dir(accounts.path().join("cccc")).unwrap();
        write_erasure_note(&erasure_note(&mine), "scope-1").unwrap();
        write_erasure_note(&erasure_note(&theirs), "scope-2").unwrap();

        assert_eq!(
            pending_erasures(accounts.path(), "scope-1").unwrap(),
            ["aaaa"]
        );
        assert_eq!(
            pending_erasures(accounts.path(), "scope-2").unwrap(),
            ["bbbb"]
        );
        remove_erasure_note(&erasure_note(&mine)).unwrap();
        remove_erasure_note(&erasure_note(&mine)).unwrap();
        assert!(
            pending_erasures(accounts.path(), "scope-1")
                .unwrap()
                .is_empty()
        );
    }

    #[test]
    fn nothing_is_pending_without_a_directory() {
        let accounts = tempfile::tempdir().unwrap();
        let missing = accounts.path().join("accounts");
        assert!(pending_erasures(&missing, "scope").unwrap().is_empty());
    }
}
