// SPDX-License-Identifier: AGPL-3.0-or-later

//! The local store: one encrypted SQLite database per account on this
//! computer ([ADR 0018](../../../../docs/adr/0018-local-store-encryption.md)).
//!
//! It is encrypted by SQLCipher with the store key of
//! [ADR 0017](../../../../docs/adr/0017-device-identity-and-sign-out.md),
//! given as a raw 256-bit key, and opened only while the account is signed
//! in. Nothing in it is ever written in clear: pages, journal and indexes all
//! go through SQLCipher, and temporary data stays in memory.
//!
//! # Frozen SQLCipher parameters
//!
//! The file format is SQLCipher 4 and must stay readable by every later
//! version of the client, on every system and whichever crypto library
//! SQLCipher uses there. It is fixed by [`connect`] and checked by tests,
//! including against a file committed in the repository:
//!
//! - `PRAGMA key = "x'…'"`: the 32-byte store key used as the encryption key
//!   itself. No PBKDF2 stretching of the key: it is already random. (SQLCipher
//!   derives the per-database HMAC key from it with two PBKDF2 iterations;
//!   that is part of the format.)
//! - `PRAGMA cipher_compatibility = 4`: AES-256-CBC, HMAC-SHA512 on every
//!   page, 4096-byte pages, no plaintext header.
//!
//! # Where it lives
//!
//! `<local data directory>/accounts/<name>/store.db`, where `<name>` is a
//! hash of the instance, profile and account
//! ([`tavern_crypto::local_store::directory_name`]): the directory listing
//! reveals neither the instance nor the account.

mod migrations;
pub mod mls;
pub(crate) mod sync;

use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use rusqlite::config::DbConfig;
use rusqlite::{Connection, ErrorCode, OpenFlags, OptionalExtension};
use tavern_crypto::secret::Secret;
use uuid::Uuid;
use zeroize::Zeroizing;

pub use migrations::LATEST_VERSION;

/// File name of the database in an account's directory.
pub const DATABASE_FILE: &str = "store.db";
/// File name a database that could not be opened is moved to, so that a
/// fresh one can be created. Replaced the next time it happens.
pub const UNREADABLE_FILE: &str = "unreadable.db";
/// SQLite's page cache per connection, in KiB: the client's memory budget
/// (CLAUDE.md §6) leaves no room for the default.
const PAGE_CACHE_KIB: i64 = 2048;
/// How long a write waits for another connection (another window of the
/// same profile) to finish.
const BUSY_TIMEOUT: Duration = Duration::from_secs(5);
/// How long a checkpoint of the journal waits for a reader, at most.
const CHECKPOINT_WAIT: Duration = Duration::from_millis(50);

/// Empties the journal into the file and truncates it, waiting for a reader
/// [`CHECKPOINT_WAIT`] at most: whether it is done.
fn checkpoint(connection: &Connection) -> Result<bool, LocalStoreError> {
    connection
        .busy_timeout(CHECKPOINT_WAIT)
        .map_err(|error| database(&error))?;
    let busy = connection
        .query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |row| {
            row.get::<_, i64>(0)
        })
        .map_err(|error| database(&error));
    connection
        .busy_timeout(BUSY_TIMEOUT)
        .map_err(|error| database(&error))?;
    Ok(busy? == 0)
}
/// The files SQLite may create next to a database.
const COMPANION_SUFFIXES: [&str; 3] = ["-wal", "-shm", "-journal"];

/// Why the local store could not be used.
#[derive(Debug, thiserror::Error)]
pub enum LocalStoreError {
    /// The file does not open with this key: wrong key, damaged file, or not
    /// a database encrypted by this client (a plain SQLite file included).
    #[error("the local store cannot be read with this key")]
    Unreadable,
    /// The file opens, but belongs to another account or device.
    #[error("the local store belongs to another account or device")]
    OtherDevice,
    /// A newer version of the client upgraded the file.
    #[error(
        "the local store was written by a newer version of Tavern (schema {found}, known {known})"
    )]
    TooNew {
        /// Schema version of the file.
        found: u32,
        /// Latest version this client knows.
        known: u32,
    },
    /// The account signed out: the store is closed and its key forgotten.
    #[error("the local store is closed")]
    Closed,
    /// Another connection (another window of the same profile) kept the
    /// journal from being emptied: what was deleted may still be in it
    /// until the next try.
    #[error("the journal of the local store could not be emptied yet")]
    Busy,
    /// SQLite failed. Holds the error code only, never any SQL.
    #[error("the local store failed ({0})")]
    Database(String),
    /// The files of the store could not be created, moved or removed.
    #[error("the files of the local store cannot be accessed: {0}")]
    Io(#[from] std::io::Error),
    /// The store is not in the profile this window holds: another profile's,
    /// or outside its data directory.
    #[error("the local store is not in the profile this window holds")]
    WrongProfile,
    /// Another window of this application has this profile open: one
    /// window per profile ([`ProfileLock`]).
    #[error("this profile is already open in another window of Tavern")]
    ProfileInUse,
}

/// The exclusive hold of one profile's local data by one window of the
/// application, for as long as it runs: a second window on the same
/// profile is refused (decided 2026-11-26), so that a store has one writer
/// and one reader, and its journal is always emptied at once. Released when
/// dropped, and by the system when the process ends, however it ends.
#[derive(Debug)]
pub struct ProfileLock {
    _file: std::fs::File,
    local_data: PathBuf,
    profile: Option<String>,
}

impl ProfileLock {
    /// Takes the lock of `profile` (`None`: the default one) in the
    /// application's local data directory, without waiting:
    /// [`LocalStoreError::ProfileInUse`] if another window holds it.
    pub fn acquire(local_data: &Path, profile: Option<&str>) -> Result<Self, LocalStoreError> {
        let directory = local_data.join("profiles");
        std::fs::create_dir_all(&directory)?;
        let file = std::fs::OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .open(directory.join(format!("{}.lock", profile_file_name(profile))))?;
        match file.try_lock() {
            Ok(()) => Ok(Self {
                _file: file,
                local_data: local_data.to_owned(),
                profile: profile.map(str::to_owned),
            }),
            Err(std::fs::TryLockError::WouldBlock) => Err(LocalStoreError::ProfileInUse),
            Err(std::fs::TryLockError::Error(error)) => Err(LocalStoreError::Io(error)),
        }
    }

    /// The application's local data directory this lock holds a profile of.
    pub fn local_data(&self) -> &Path {
        &self.local_data
    }

    /// The profile held (`None`: the default one).
    pub fn profile(&self) -> Option<&str> {
        self.profile.as_deref()
    }

    /// The file of the profile's settings of the interface (task 12: the
    /// theme), readable before any sign-in; never a secret.
    pub fn settings_file(&self) -> PathBuf {
        self.local_data.join("profiles").join(format!(
            "{}.settings.json",
            profile_file_name(self.profile.as_deref())
        ))
    }
}

/// Any profile name, as a file name: its bytes in hexadecimal.
fn profile_file_name(profile: Option<&str>) -> String {
    profile.map_or_else(
        || "default".to_owned(),
        |profile| {
            let hex: String = profile.bytes().map(|byte| format!("{byte:02x}")).collect();
            format!("profile-{hex}")
        },
    )
}

/// What a store belongs to besides its account and device: the profile this
/// window holds (its name, and the data directory the store must lie under)
/// and the instance. Recorded in `store_info` at the first opening, checked
/// at every opening after.
#[derive(Debug, Clone, Copy)]
pub struct StoreScope<'a> {
    /// This window's hold of its profile.
    pub profile: &'a ProfileLock,
    /// The instance, as its URL.
    pub instance: &'a str,
}

/// Whether the file at `path` lies under `root`, both resolved now: a path
/// with `..` or links is judged by where it leads.
fn lies_under(path: &Path, root: &Path) -> Result<bool, LocalStoreError> {
    let directory = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let directory = std::fs::canonicalize(directory)?;
    let root = std::fs::canonicalize(root)?;
    Ok(directory.starts_with(root))
}

/// Records the store's profile and instance at its first opening (also for
/// a store created before schema 4), and checks them at every one after.
fn check_scope(connection: &Connection, scope: StoreScope<'_>) -> Result<(), LocalStoreError> {
    let (recorded, profile, instance): (bool, Option<String>, Option<String>) = connection
        .query_row(
            "SELECT scope_recorded, profile, instance FROM store_info WHERE id = 1",
            [],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )
        .map_err(|error| database(&error))?;
    if !recorded {
        connection
            .execute(
                "UPDATE store_info SET scope_recorded = 1, profile = ?1, instance = ?2 WHERE id = 1",
                (scope.profile.profile(), scope.instance),
            )
            .map_err(|error| database(&error))?;
        return Ok(());
    }
    if profile.as_deref() != scope.profile.profile() || instance.as_deref() != Some(scope.instance)
    {
        return Err(LocalStoreError::WrongProfile);
    }
    Ok(())
}

/// The instance the tests' stores belong to.
#[cfg(test)]
pub(crate) const TEST_INSTANCE: &str = "https://tavern.test/";

/// The scope of the tests' stores: [`test_lock`] and [`TEST_INSTANCE`].
#[cfg(test)]
pub(crate) fn test_scope() -> StoreScope<'static> {
    StoreScope {
        profile: test_lock(),
        instance: TEST_INSTANCE,
    }
}

/// A profile lock for the tests of this crate, held for the whole run.
#[cfg(test)]
pub(crate) fn test_lock() -> &'static ProfileLock {
    static LOCK: std::sync::OnceLock<ProfileLock> = std::sync::OnceLock::new();
    // The system's temporary directory, which holds every temporary
    // directory of the tests, under a profile of this process alone.
    LOCK.get_or_init(|| {
        ProfileLock::acquire(
            &std::env::temp_dir(),
            Some(&format!("tavern-client-core-tests-{}", std::process::id())),
        )
        .unwrap()
    })
}

/// Keeps the SQLite error code and drops the rest: some rusqlite errors carry
/// the SQL text, and the statement that sets the key contains the key.
fn database(error: &rusqlite::Error) -> LocalStoreError {
    match error.sqlite_error_code() {
        Some(ErrorCode::NotADatabase | ErrorCode::DatabaseCorrupt) => LocalStoreError::Unreadable,
        Some(code) => LocalStoreError::Database(format!("{code:?}")),
        None => LocalStoreError::Database("rusqlite".to_owned()),
    }
}

/// Which account and device a store belongs to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Binding {
    /// The account.
    pub user_id: Uuid,
    /// This device.
    pub device_id: Uuid,
}

/// What a store says about itself.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StoreInfo {
    /// The account and device it belongs to.
    pub binding: Binding,
    /// When it was created, in milliseconds since the Unix epoch.
    pub created_at_ms: u64,
    /// Its schema version.
    pub schema_version: u32,
}

/// An open local store. Cheap to clone; every clone is closed by
/// [`LocalStore::close`].
#[derive(Clone)]
pub struct LocalStore {
    inner: Arc<Inner>,
}

struct Inner {
    path: PathBuf,
    connection: Mutex<Option<Connection>>,
    /// The journal may still hold what was deleted: its last checkpoint
    /// was incomplete. Tried again at the next upkeep and at closing.
    journal_to_erase: std::sync::atomic::AtomicBool,
}

impl std::fmt::Debug for LocalStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LocalStore")
            .field("path", &self.inner.path)
            .finish_non_exhaustive()
    }
}

impl LocalStore {
    /// Opens the database at `path` with `key`, creating it if the file does
    /// not exist, and brings its schema up to date. A new store is bound to
    /// `binding`; an existing one must already be.
    ///
    /// Never opens anything in clear: a plain SQLite file, a file encrypted
    /// with another key and a damaged file all give
    /// [`LocalStoreError::Unreadable`]. Blocking; see [`open_in`].
    ///
    /// `profile`: this window's hold of the profile, which a store is never
    /// opened without (one window per profile, [`ProfileLock`]).
    pub fn open(
        path: &Path,
        key: &Secret<32>,
        binding: Binding,
        now_ms: u64,
        scope: StoreScope<'_>,
    ) -> Result<Self, LocalStoreError> {
        // The lock covers this store: it lies under the lock's data
        // directory, both paths resolved now (`..`, links).
        if !lies_under(path, scope.profile.local_data())? {
            return Err(LocalStoreError::WrongProfile);
        }
        let mut connection = connect(path, key)?;
        migrations::bring_up_to_date(&mut connection, binding, now_ms)?;
        let info = read_info(&connection)?;
        if info.binding != binding {
            return Err(LocalStoreError::OtherDevice);
        }
        check_scope(&connection, scope)?;
        Ok(Self {
            inner: Arc::new(Inner {
                journal_to_erase: std::sync::atomic::AtomicBool::new(false),
                path: path.to_owned(),
                connection: Mutex::new(Some(connection)),
            }),
        })
    }

    /// Records that this store replaced one this device had (task 11, T).
    /// Blocking.
    fn mark_reset(&self, now_ms: u64) -> Result<(), LocalStoreError> {
        let guard = self.lock();
        let connection = guard.as_ref().ok_or(LocalStoreError::Closed)?;
        sync::mark_store_reset(connection, now_ms)
    }

    /// A store without encryption, for the tests that read what the file
    /// holds: SQLCipher without a key is plain SQLite, configured as the
    /// encrypted store is (`secure_delete`, write-ahead log), so what they
    /// find in the file is what the encrypted pages hold.
    #[cfg(test)]
    pub(crate) fn open_unencrypted(
        path: &Path,
        binding: Binding,
        now_ms: u64,
    ) -> Result<Self, LocalStoreError> {
        let mut connection = Connection::open(path).map_err(|error| database(&error))?;
        configure(&connection).map_err(|error| database(&error))?;
        migrations::bring_up_to_date(&mut connection, binding, now_ms)?;
        Ok(Self {
            inner: Arc::new(Inner {
                journal_to_erase: std::sync::atomic::AtomicBool::new(false),
                path: path.to_owned(),
                connection: Mutex::new(Some(connection)),
            }),
        })
    }

    /// The database file.
    pub fn path(&self) -> &Path {
        &self.inner.path
    }

    /// Whether the store is still open.
    pub fn is_open(&self) -> bool {
        self.lock().is_some()
    }

    /// What the store says about itself.
    pub async fn info(&self) -> Result<StoreInfo, LocalStoreError> {
        self.run(|connection| read_info(connection)).await
    }

    /// Closes the store: SQLite checkpoints the journal into the file and
    /// SQLCipher erases the key from memory. Every later use fails with
    /// [`LocalStoreError::Closed`]. Closing twice does nothing.
    pub fn close(&self) {
        let connection = self.lock().take();
        // What was deleted leaves the journal before the store closes, if a
        // checkpoint was left incomplete.
        if let Some(connection) = &connection
            && self.inner.journal_to_erase.load(Ordering::Acquire)
            && matches!(checkpoint(connection), Ok(true))
        {
            self.inner.journal_to_erase.store(false, Ordering::Release);
        }
        if let Some(Err((connection, error))) = connection.map(Connection::close) {
            tracing::warn!(error = %database(&error), "local store did not close cleanly");
            // Dropping it closes it anyway, without reporting.
            drop(connection);
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Option<Connection>> {
        // A panic while holding the lock leaves the connection usable.
        self.inner
            .connection
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    /// Runs `work` in one transaction, on a thread where blocking is
    /// allowed: committed if it returns `Ok`, rolled back otherwise. What
    /// OpenMLS writes through [`mls::SqlStorage`] over the transaction, and
    /// what the caller writes next to it, commit or fail together.
    pub(crate) async fn transaction<T, E, F>(&self, work: F) -> Result<T, E>
    where
        T: Send + 'static,
        E: From<LocalStoreError> + Send + 'static,
        F: FnOnce(&rusqlite::Transaction<'_>) -> Result<T, E> + Send + 'static,
    {
        let store = self.clone();
        tokio::task::spawn_blocking(move || {
            let mut guard = store.lock();
            let connection = guard.as_mut().ok_or(LocalStoreError::Closed)?;
            let transaction = connection
                .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
                .map_err(|error| database(&error))?;
            let done = work(&transaction)?;
            transaction.commit().map_err(|error| database(&error))?;
            Ok(done)
        })
        .await
        .map_err(|_| E::from(LocalStoreError::Closed))?
    }

    /// Empties the write-ahead log into the database file and truncates it.
    /// With `secure_delete`, what was deleted is then overwritten in the
    /// file, and no longer held by earlier frames of the log: the secrets
    /// OpenMLS deleted, the text of deleted messages. Called after each
    /// batch that deletes them, on its error paths too. A reader (none
    /// is expected: one window per profile, [`ProfileLock`]) may keep the
    /// log from being emptied: the checkpoint waits for it [`CHECKPOINT_WAIT`]
    /// at most, never holding the store longer, then
    /// [`LocalStoreError::Busy`] says it is incomplete, and it is tried
    /// again at the next call (the next upkeep) and when the store closes.
    pub async fn erase_journal(&self) -> Result<(), LocalStoreError> {
        let emptied = self.run(|connection| checkpoint(connection)).await?;
        self.inner
            .journal_to_erase
            .store(!emptied, Ordering::Release);
        if emptied {
            Ok(())
        } else {
            Err(LocalStoreError::Busy)
        }
    }

    /// Whether the journal may still hold what was deleted (its last
    /// checkpoint incomplete).
    pub fn journal_to_erase(&self) -> bool {
        self.inner.journal_to_erase.load(Ordering::Acquire)
    }

    /// Deletes the text of a message, which `secure_delete` overwrites in
    /// the file (gone from the log at the next [`LocalStore::erase_journal`]).
    /// Returns whether there was one.
    pub async fn delete_message(
        &self,
        conversation: Uuid,
        seq: u64,
    ) -> Result<bool, LocalStoreError> {
        self.run(move |connection| {
            let deleted = connection
                .execute(
                    "DELETE FROM messages WHERE conversation_id = ?1 AND seq = ?2",
                    (
                        conversation.as_bytes().as_slice(),
                        i64::try_from(seq).unwrap_or(i64::MAX),
                    ),
                )
                .map_err(|error| database(&error))?;
            Ok(deleted > 0)
        })
        .await
    }

    /// This device's certificate, if the store has it yet.
    pub(crate) async fn certificate(&self) -> Result<Option<Vec<u8>>, LocalStoreError> {
        self.run(|connection| {
            connection
                .query_row(
                    "SELECT certificate FROM device_certificate WHERE id = 1",
                    [],
                    |row| row.get(0),
                )
                .optional()
                .map_err(|error| database(&error))
        })
        .await
    }

    /// Records this device's certificate.
    pub(crate) async fn set_certificate(
        &self,
        certificate: Vec<u8>,
    ) -> Result<(), LocalStoreError> {
        self.run(move |connection| {
            connection
                .execute(
                    "INSERT INTO device_certificate (id, certificate) VALUES (1, ?1) \
                     ON CONFLICT (id) DO UPDATE SET certificate = excluded.certificate",
                    [certificate],
                )
                .map(|_| ())
                .map_err(|error| database(&error))
        })
        .await
    }

    /// Runs `work` on the connection, on a thread where blocking is allowed.
    pub(crate) async fn run<T, F>(&self, work: F) -> Result<T, LocalStoreError>
    where
        T: Send + 'static,
        F: FnOnce(&mut Connection) -> Result<T, LocalStoreError> + Send + 'static,
    {
        let store = self.clone();
        tokio::task::spawn_blocking(move || {
            let mut guard = store.lock();
            let connection = guard.as_mut().ok_or(LocalStoreError::Closed)?;
            work(connection)
        })
        .await
        .map_err(|_| LocalStoreError::Closed)?
    }
}

/// Tests only (`test-faults`): SQL on the store, to set up what a test
/// needs (a state rolled back, a date moved) and to read what it checks.
#[cfg(any(test, feature = "test-faults"))]
impl LocalStore {
    /// Runs `sql` in one transaction.
    pub async fn execute_for_tests(&self, sql: &str) -> Result<(), LocalStoreError> {
        let sql = sql.to_owned();
        self.transaction(move |transaction| {
            transaction
                .execute_batch(&sql)
                .map_err(|error| database(&error))
        })
        .await
    }

    /// The first column of each row `sql` gives, as an integer.
    pub async fn integers_for_tests(&self, sql: &str) -> Result<Vec<i64>, LocalStoreError> {
        let sql = sql.to_owned();
        self.transaction(move |transaction| {
            let mut statement = transaction
                .prepare(&sql)
                .map_err(|error| database(&error))?;
            let rows = statement
                .query_map([], |row| row.get::<_, i64>(0))
                .map_err(|error| database(&error))?;
            rows.collect::<Result<Vec<_>, _>>()
                .map_err(|error| database(&error))
        })
        .await
    }

    /// The first column of each row `sql` gives, as bytes.
    pub async fn blobs_for_tests(&self, sql: &str) -> Result<Vec<Vec<u8>>, LocalStoreError> {
        let sql = sql.to_owned();
        self.transaction(move |transaction| {
            let mut statement = transaction
                .prepare(&sql)
                .map_err(|error| database(&error))?;
            let rows = statement
                .query_map([], |row| row.get::<_, Vec<u8>>(0))
                .map_err(|error| database(&error))?;
            rows.collect::<Result<Vec<_>, _>>()
                .map_err(|error| database(&error))
        })
        .await
    }
}

/// A message's text, written in the transaction that processed it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct StoredText<'a> {
    pub(crate) conversation: Uuid,
    pub(crate) seq: u64,
    pub(crate) sender_device: Option<Uuid>,
    /// The user of the credential the engine verified (task 12).
    pub(crate) sender_user: Option<Uuid>,
    pub(crate) sent_at_ms: u64,
    pub(crate) body: &'a [u8],
}

/// Writes a message's text, in the caller's transaction.
pub(crate) fn store_text(
    transaction: &rusqlite::Transaction<'_>,
    text: &StoredText<'_>,
) -> Result<(), LocalStoreError> {
    // An unreadable row at its number gives way to the text, as it does to
    // an outbox entry (review of 361a116..463d1e0, K1).
    transaction
        .execute(
            "DELETE FROM messages WHERE conversation_id = ?1 AND seq = ?2 AND kind = 2",
            (
                text.conversation.as_bytes().as_slice(),
                i64::try_from(text.seq).unwrap_or(i64::MAX),
            ),
        )
        .map_err(|error| database(&error))?;
    transaction
        .execute(
            "INSERT INTO messages (conversation_id, seq, sender_device_id, sent_at_ms, body, \
                 sender_user) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            (
                text.conversation.as_bytes().as_slice(),
                i64::try_from(text.seq).unwrap_or(i64::MAX),
                text.sender_device.map(|device| device.as_bytes().to_vec()),
                i64::try_from(text.sent_at_ms).unwrap_or(i64::MAX),
                text.body,
                text.sender_user.map(|user| user.as_bytes().to_vec()),
            ),
        )
        .map(|_| ())
        .map_err(|error| database(&error))
}

/// Opens a connection to an encrypted database with the frozen parameters
/// (module documentation), and checks that the key opens it.
fn connect(path: &Path, key: &Secret<32>) -> Result<Connection, LocalStoreError> {
    let connection = Connection::open_with_flags(
        path,
        OpenFlags::SQLITE_OPEN_READ_WRITE
            | OpenFlags::SQLITE_OPEN_CREATE
            | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )
    .map_err(|error| database(&error))?;

    // Process-wide, and can only be turned on: SQLCipher wipes every block
    // SQLite frees, including the text of the statement below.
    connection
        .execute_batch("PRAGMA cipher_memory_security = ON;")
        .map_err(|error| database(&error))?;
    set_key(&connection, key)?;
    connection
        .execute_batch("PRAGMA cipher_compatibility = 4;")
        .map_err(|error| database(&error))?;
    // The first read decrypts page 1: a wrong key, a plain file or a damaged
    // file fail here.
    connection
        .query_row("SELECT count(*) FROM sqlite_master", [], |row| {
            row.get::<_, i64>(0)
        })
        .map_err(|error| database(&error))?;

    configure(&connection).map_err(|error| database(&error))?;
    Ok(connection)
}

/// `PRAGMA key = "x'<64 hex digits>'"`: a raw key, used as is.
///
/// rusqlite has no safe binding for `sqlite3_key`, and `unsafe` is avoided.
/// The statement is built in a buffer that never reallocates and is erased
/// when dropped; SQLite's own copy is erased by memory security.
fn set_key(connection: &Connection, key: &Secret<32>) -> Result<(), LocalStoreError> {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut statement = Zeroizing::new(String::with_capacity(96));
    statement.push_str("PRAGMA key = \"x'");
    for byte in key.expose() {
        statement.push(char::from(HEX[usize::from(byte >> 4)]));
        statement.push(char::from(HEX[usize::from(byte & 0x0f)]));
    }
    statement.push_str("'\";");
    // Not `database()`: whatever happens, say nothing about this statement.
    connection
        .execute_batch(&statement)
        .map_err(|_| LocalStoreError::Database("key".to_owned()))
}

fn configure(connection: &Connection) -> rusqlite::Result<()> {
    connection.set_db_config(DbConfig::SQLITE_DBCONFIG_DEFENSIVE, true)?;
    connection.set_db_config(DbConfig::SQLITE_DBCONFIG_TRUSTED_SCHEMA, false)?;
    connection.busy_timeout(BUSY_TIMEOUT)?;
    // WAL: encrypted by SQLCipher like the pages; lets two windows of one
    // profile read while the other writes.
    let mode: String =
        connection.pragma_update_and_check(None, "journal_mode", "WAL", |row| row.get(0))?;
    if !mode.eq_ignore_ascii_case("wal") {
        return Err(rusqlite::Error::InvalidQuery);
    }
    // FULL: a committed transaction is on disk before the commit returns,
    // power cut included. Whatever the instance learns afterwards (an
    // acknowledgement, an upload of KeyPackages, a commit) comes after a
    // local write that survives (decided 2026-11-25, after the review of
    // task 10a). On macOS, `fsync` leaves the data in the drive's cache:
    // `fullfsync` flushes it (about 4 ms a commit, measured), as FULL does
    // elsewhere.
    #[cfg(target_os = "macos")]
    connection.execute_batch("PRAGMA fullfsync = ON; PRAGMA checkpoint_fullfsync = ON;")?;
    // `recursive_triggers`: a REPLACE then fires the triggers that keep the
    // alarms and the pinned keys (store version 10, task 11; review of plan
    // v2, m5): set here, on every connection, the tests' included.
    connection.execute_batch(&format!(
        "PRAGMA synchronous = FULL;
         PRAGMA recursive_triggers = ON;
         PRAGMA foreign_keys = ON;
         PRAGMA secure_delete = ON;
         PRAGMA temp_store = MEMORY;
         PRAGMA cache_size = -{PAGE_CACHE_KIB};"
    ))
}

fn read_info(connection: &Connection) -> Result<StoreInfo, LocalStoreError> {
    let row = connection
        .query_row(
            "SELECT user_id, device_id, created_at_ms FROM store_info WHERE id = 1",
            [],
            |row| {
                Ok((
                    row.get::<_, Vec<u8>>(0)?,
                    row.get::<_, Vec<u8>>(1)?,
                    row.get::<_, i64>(2)?,
                ))
            },
        )
        .optional()
        .map_err(|error| database(&error))?;
    let Some((user_id, device_id, created_at_ms)) = row else {
        return Err(LocalStoreError::OtherDevice);
    };
    let id = |bytes: Vec<u8>| Uuid::from_slice(&bytes).map_err(|_| LocalStoreError::OtherDevice);
    Ok(StoreInfo {
        binding: Binding {
            user_id: id(user_id)?,
            device_id: id(device_id)?,
        },
        created_at_ms: u64::try_from(created_at_ms).unwrap_or(0),
        schema_version: migrations::version(connection)?,
    })
}

/// How an account's store was opened at sign-in.
#[derive(Debug)]
pub(crate) struct Opened {
    pub(crate) store: LocalStore,
    /// The store this device had could not be opened or was gone: it starts
    /// empty, and the user must be told.
    pub(crate) reset: bool,
}

/// Where the store of an account lives, and what to do with what is there.
#[derive(Debug, Clone)]
pub(crate) struct AccountDirectory(
    pub(crate) PathBuf,
    /// The instance the account is on.
    pub(crate) String,
);

impl AccountDirectory {
    fn database(&self) -> PathBuf {
        self.0.join(DATABASE_FILE)
    }

    /// Opens the store of a signed-in account. Blocking.
    ///
    /// - `fresh`: the store key was just created (new device, or the old key
    ///   could not be opened). Whatever is in the directory is unreadable by
    ///   construction and is deleted first.
    /// - `existed`: this device had created a store before. If it is gone,
    ///   or no longer opens, the new empty store is reported as a reset.
    ///
    /// A file that does not open is moved aside (`unreadable.db`), never
    /// deleted: it may be the victim of a bug that a later version fixes.
    /// Other failures (disk, permissions, a newer schema) are errors, and
    /// nothing is touched.
    pub(crate) fn open(
        &self,
        key: &Secret<32>,
        binding: Binding,
        fresh: bool,
        existed: bool,
        now_ms: u64,
        profile: &ProfileLock,
    ) -> Result<Opened, LocalStoreError> {
        let scope = StoreScope {
            profile,
            instance: &self.1,
        };
        if fresh {
            self.remove()?;
        }
        create_private_dir(&self.0)?;
        let database = self.database();
        let opened = if database.exists() {
            match LocalStore::open(&database, key, binding, now_ms, scope) {
                Ok(store) => Opened {
                    store,
                    reset: false,
                },
                Err(LocalStoreError::Unreadable | LocalStoreError::OtherDevice) => {
                    tracing::warn!("the local store could not be opened; starting an empty one");
                    self.set_aside()?;
                    let store = LocalStore::open(&database, key, binding, now_ms, scope)?;
                    Opened { store, reset: true }
                }
                Err(error) => return Err(error),
            }
        } else {
            Opened {
                store: LocalStore::open(&database, key, binding, now_ms, scope)?,
                reset: existed && !fresh,
            }
        };
        // This device had a store, now empty: erased with a key that no
        // longer opened, gone, or set aside unreadable. Its pinned keys,
        // marks and alarms went with it (task 11, T): when, for the warning
        // that keys were pinned again.
        if opened.reset || (fresh && existed) {
            opened.store.mark_reset(now_ms)?;
        }
        Ok(opened)
    }

    fn set_aside(&self) -> Result<(), LocalStoreError> {
        let database = self.database();
        let unreadable = self.0.join(UNREADABLE_FILE);
        std::fs::rename(&database, &unreadable)?;
        for suffix in COMPANION_SUFFIXES {
            let companion = with_suffix(&database, suffix);
            if !companion.exists() {
                continue;
            }
            if suffix == "-wal" {
                // Pages not yet checkpointed belong with their database.
                std::fs::rename(&companion, with_suffix(&unreadable, suffix))?;
            } else {
                std::fs::remove_file(&companion)?;
            }
        }
        Ok(())
    }

    /// Deletes the directory and everything in it. Not an error if it does
    /// not exist. The store must be closed first.
    pub(crate) fn remove(&self) -> Result<(), LocalStoreError> {
        match std::fs::remove_dir_all(&self.0) {
            Ok(()) => Ok(()),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(error) => Err(error.into()),
        }
    }
}

fn with_suffix(path: &Path, suffix: &str) -> PathBuf {
    let mut name = path.as_os_str().to_owned();
    name.push(suffix);
    PathBuf::from(name)
}

/// Creates a directory that only the current user can enter (Unix; on
/// Windows the local application data directory is already private).
fn create_private_dir(path: &Path) -> std::io::Result<()> {
    let mut builder = std::fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder.create(path)
}

#[cfg(test)]
mod mls_tests;
#[cfg(test)]
mod screens_tests;
#[cfg(test)]
mod sync_tests;
#[cfg(test)]
mod tests;
