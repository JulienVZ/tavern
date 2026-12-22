// SPDX-License-Identifier: AGPL-3.0-or-later

//! Errors of the client core.

use tavern_crypto::CryptoError;
use tavern_protocol::handle::HandleError;
use tavern_protocol::rest::ErrorCode;

use crate::password::PasswordIssue;

/// Something the client tried failed.
#[derive(Debug, thiserror::Error)]
pub enum ClientError {
    /// The instance could not be reached (DNS, TCP, TLS or timeout).
    #[error("the instance cannot be reached")]
    Unreachable(#[source] reqwest::Error),
    /// Something answered at this address, but it is not a Tavern instance.
    /// Only reported while an address is being checked for the first time.
    #[error("the server at this address is not a Tavern instance")]
    NotTavern,
    /// The instance does not know a route or a message this client uses: it
    /// runs an older (or otherwise incompatible) version of the server.
    #[error("the instance runs a version that is too old for this client")]
    IncompatibleServer,
    /// The instance speaks a newer major version than this client supports.
    #[error("this client is too old for the instance")]
    ClientTooOld,
    /// The instance failed (5xx) or sent an answer that makes no sense.
    #[error("the instance reported an internal error")]
    ServerError,
    /// The instance refused the request.
    #[error("the instance refused the request ({code:?})")]
    Api {
        /// Why.
        code: ErrorCode,
        /// When to retry, for rate limits.
        retry_after_ms: Option<u64>,
    },
    /// The handle typed by the user is not acceptable.
    #[error("invalid handle: {0}")]
    InvalidHandle(#[from] HandleError),
    /// The password does not meet the strength requirement.
    #[error("the password is too weak")]
    WeakPassword(PasswordIssue),
    /// The handle or password is wrong. Deliberately not more precise.
    #[error("wrong handle or password")]
    InvalidCredentials,
    /// The recovery key typed by the user is malformed or does not belong to
    /// this account.
    #[error("the recovery key is not valid for this account")]
    InvalidRecoveryKey,
    /// The session ended: the user must log in again.
    #[error("the session ended")]
    SessionEnded,
    /// The instance no longer knows this device: it was revoked from
    /// another device, or the instance was restored from a backup older
    /// than its enrolment (task 10c, m1). What became of its keys and local
    /// store on this computer comes with it; once they are erased, logging
    /// in again enrols this computer as a new device.
    #[error("this device was revoked")]
    DeviceRevoked(crate::account::Erasure),
    /// This device is not revoked as the others are: it is erased.
    #[error("this device is erased, not revoked")]
    OwnDevice,
    /// The instance returned key material that does not verify. Either the
    /// data is corrupted or the instance is misbehaving.
    #[error("the instance returned invalid key material")]
    UntrustedKeyMaterial,
    /// This device pinned another identity key for its own account than
    /// the account's, as the unlock of the root secret found it, and its
    /// certificate verifies under the account's key only (final review of
    /// task 11, important): the pin is wrong, never replaced, so this
    /// device's store cannot be used. The only way out is to erase this
    /// device. A certificate that verifies under neither key stays
    /// [`ClientError::UntrustedKeyMaterial`].
    #[error("this device pinned another identity key for its own account")]
    OwnKeyPinWrong,
    /// A KeyPackage claimed for a device this device saw before carries
    /// another key than the one it pinned (ADR 0019, task 11): an alarm.
    #[error("a device seen before shows up with another key")]
    DeviceKeyChanged {
        user: uuid::Uuid,
        device: uuid::Uuid,
        key: [u8; 32],
    },
    /// A decision of trust the state of this device does not allow (ADR
    /// 0019, task 11).
    #[error("this decision of trust is refused: {0:?}")]
    TrustRefused(TrustRefusal),
    #[error("this action on a message is refused: {0:?}")]
    MessageRefused(MessageRefusal),
    /// The account's keys are stored in a format that this client no longer
    /// reads: the account was created by a much older version of Tavern and
    /// cannot be used any more. Not a sign of tampering.
    #[error("the account was created by a version of Tavern that is too old")]
    AccountTooOld,
    /// A cryptographic operation failed.
    #[error("cryptographic failure: {0}")]
    Crypto(CryptoError),
    /// The operating system's credential store failed.
    #[error("the system keychain is unavailable: {0}")]
    Store(String),
    /// The local store of the account could not be opened or used.
    #[error("local store: {0}")]
    LocalStore(#[from] crate::local::LocalStoreError),

    /// This device's clock is off by more than an hour from the instance's:
    /// the instance refuses the KeyPackages it builds. The user must set
    /// the clock right.
    #[error("this device's clock is off by {offset_ms} ms from the instance's")]
    ClockSkew {
        /// The instance's clock minus this device's.
        offset_ms: i64,
    },

    /// An MLS operation of this device failed.
    #[error("MLS: {0}")]
    Mls(#[from] tavern_crypto::mls::MlsError),
    /// A background task was cancelled.
    #[error("the operation was interrupted")]
    Interrupted,
}

impl ClientError {
    /// The API error code, when the instance refused the request.
    pub fn api_code(&self) -> Option<ErrorCode> {
        match self {
            Self::Api { code, .. } => Some(*code),
            _ => None,
        }
    }
}

impl ClientError {
    /// Why a wrapped copy of the account root secret did not open. A format
    /// this client does not read is reported as such, never as tampering;
    /// any other failure becomes `otherwise`.
    pub(crate) fn from_wrapped_root(error: CryptoError, otherwise: ClientError) -> ClientError {
        match error {
            CryptoError::RetiredVersion => Self::AccountTooOld,
            // Written by a newer client: this one must be updated.
            CryptoError::UnsupportedVersion => Self::ClientTooOld,
            _ => otherwise,
        }
    }
}

impl From<CryptoError> for ClientError {
    fn from(error: CryptoError) -> Self {
        match error {
            CryptoError::AuthenticationFailed => Self::InvalidCredentials,
            other => Self::Crypto(other),
        }
    }
}

/// Why an action on a message is refused (task 12).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MessageRefusal {
    /// Larger than the content a message can hold (64 KiB less the length
    /// of the padding's header), in UTF-8 bytes.
    TooLong,
    /// No such message waits on this device.
    NoSuchMessage,
    /// Only a message that failed, or past the retention, is deleted.
    NotFailed,
    /// Past the retention since its first send: never sent again.
    Expired,
    /// The instance refused it for good: never sent again as it is.
    RefusedPermanently,
    /// Rows before one number and after another are asked at once.
    BeforeAndAfter,
}

/// Why a decision of trust is refused (ADR 0019, task 11).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrustRefusal {
    /// An alarm about a changed identity key or device key is open in the
    /// conversation: only keeping the pinned key lifts it (D3').
    KeepThePinnedKey,
    /// No such alarm is open.
    NoSuchAlarm,
    /// The instance still serves another identity key for this account than
    /// the pinned one: the alarm of the account stays (m3).
    KeyServedDifferently,
    /// No identity key is pinned for this user on this device.
    NoKeyPinned,
    /// The instance cannot be reached: the identity key it serves for this
    /// account cannot be read again, so the alarm of the account stays.
    InstanceUnreachable,
}
