// SPDX-License-Identifier: AGPL-3.0-or-later

//! Tavern client logic, independent of any user interface.
//!
//! The desktop shell (`apps/desktop/src-tauri`) is a thin layer over this
//! crate: accounts (registration, login, device enrolment, sessions, TOTP,
//! administration of invitations) and, from M2, messaging: the sync engine
//! on the real-time connection ([`Client::start_sync`]).
//!
//! Keys and passwords never leave this crate towards the interface: the
//! interface passes what the user typed and receives results to display.

pub mod account;
mod api;
pub mod error;
pub mod gateway;
pub mod instance;
mod key_packages;
mod leaves;
pub mod local;
pub mod password;
pub mod qr;
pub mod store;
mod sync;

pub use account::{
    Client, Erasure, InstanceClient, LoginStep, NewAccount, PendingTotp, Registered, SignedIn,
};
pub use error::{ClientError, MessageRefusal, TrustRefusal};
pub use gateway::{
    Gateway, GatewayEvent, NewDevice, Relation, RequestError, SecurityNotice, SecurityNoticeKind,
    SessionEnd,
};
pub use instance::{
    Compatibility, InstanceUrl, InstanceUrlError, compatibility, fetch_health, fetch_version,
};
pub use store::{
    KeychainStore, KnownAccount, KnownAccounts, MemoryStore, SecretStore, StoredDevice,
};
pub use sync::{
    AlarmKind, AlarmView, ConversationState, ConversationSummary, ConversationView,
    GenerationCause, MessageContent, MessageView, OutgoingFailure, OutgoingStatus, OutgoingView,
    PinnedDeviceView, ResyncRetryView, SyncEngine, SyncEvent, TrustEventView, TrustLevel,
    UserNameView, UserTrustView,
};
#[cfg(feature = "test-faults")]
pub mod measure;
#[cfg(feature = "test-faults")]
pub use sync::{CommitSent, CrashPoint, FaultCommit, MessageSent};
