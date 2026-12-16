// SPDX-License-Identifier: AGPL-3.0-or-later

//! Harness for the end-to-end tests: starts the real server in-process on an
//! ephemeral port, against a real PostgreSQL database, and hands out real
//! clients (`tavern-client-core`) with in-memory secret stores.
//!
//! Nothing here is used in production. The tests need PostgreSQL:
//!
//! ```sh
//! TAVERN_TEST_DATABASE_URL=postgres://... cargo test -p tavern-e2e-tests -- --ignored
//! ```

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::missing_panics_doc,
    reason = "a test harness panics on set-up failure"
)]

pub mod messaging;
pub mod proxy;

use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use tavern_client_core::local::ProfileLock;
use tavern_client_core::{GatewayEvent, InstanceClient, InstanceUrl, MemoryStore, SyncEvent};
use tavern_server::secrets::InstanceSecrets;
use tavern_server::{AppState, Settings, app, db, routes};
use tokio::net::TcpListener;
use tokio::sync::mpsc::Receiver;

/// Environment variable holding the test database URL.
pub const DATABASE_URL_VAR: &str = "TAVERN_TEST_DATABASE_URL";

/// How long a request of a test server waits for a database connection.
/// The tests share one PostgreSQL, which at times is slow to open their
/// connections (right after a build, under load): five seconds, the
/// server's own limit, made registrations fail for that reason alone.
pub const ACQUIRE_TIMEOUT: Duration = Duration::from_secs(60);
/// The URL of the test database, from `TAVERN_TEST_DATABASE_URL`.
///
/// Tests create accounts by the hundred and rewrite rows at will, so they
/// refuse any database whose name does not end in `_test`: the database of a
/// development stack, with the accounts used for manual testing, is never
/// touched. `deploy/scripts/test-db.sh` creates one and prints its URL.
pub fn database_url() -> String {
    let url = std::env::var(DATABASE_URL_VAR)
        .unwrap_or_else(|_| panic!("{DATABASE_URL_VAR} must be set to run this test"));
    let name = url
        .rsplit('/')
        .next()
        .and_then(|rest| rest.split('?').next())
        .unwrap_or_default();
    assert!(
        name.ends_with("_test"),
        "{DATABASE_URL_VAR} names the database \"{name}\": tests only run on a database \
         whose name ends in _test (see deploy/scripts/test-db.sh)"
    );
    url
}

/// A password that meets the strength requirement.
pub const PASSWORD: &str = "tournesol-vexant-42-brume";

/// A computer's local data directory and a profile.
type ProfileKey = (PathBuf, Option<String>);

/// A running server.
pub struct Server {
    /// Where it listens.
    pub addr: SocketAddr,
    /// Its state, for assertions on the database.
    pub state: AppState,
    /// The local data directories of the simulated computers, deleted with
    /// the server.
    data: tempfile::TempDir,
    /// The hold of each profile of each computer: one per window of the
    /// application, shared here by the clients of one computer and profile.
    locks: std::sync::Mutex<HashMap<ProfileKey, Arc<ProfileLock>>>,
    /// The instance's secrets, the same across a restart (a backup holds
    /// them).
    secrets: HashMap<String, String>,
    /// Stops serving, once the connections in flight are done.
    stop: Option<tokio::sync::oneshot::Sender<()>>,
    serving: Option<tokio::task::JoinHandle<()>>,
}

impl Server {
    /// Starts a server with fresh instance secrets, on the test database.
    pub async fn spawn() -> Self {
        Self::spawn_on(&database_url()).await
    }

    /// The same, on the database at `url` (one of [`fresh_database`]).
    pub async fn spawn_on(url: &str) -> Self {
        let secrets: HashMap<String, String> = InstanceSecrets::generate()
            .into_iter()
            .map(|(k, v)| (k.to_owned(), v))
            .collect();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let state = state_on(url, &secrets).await;
        let (stop, serving) = serve(listener, &state);
        let data = tempfile::tempdir().expect("a temporary directory");
        Self {
            addr,
            state,
            data,
            locks: std::sync::Mutex::default(),
            secrets,
            stop: Some(stop),
            serving: Some(serving),
        }
    }

    /// Stops the server as a restart does: no new connection, the
    /// connections in flight finished (the clients' engines stopped before),
    /// and the database left without any connection of its own, so that a
    /// copy of it can be made.
    pub async fn shut_down(&mut self) {
        if let Some(stop) = self.stop.take() {
            let _ = stop.send(());
        }
        if let Some(serving) = self.serving.take() {
            serving.await.unwrap();
        }
        self.state.db.close().await;
    }

    /// Starts it again on the database at `url`, at the same address and
    /// with the same secrets, after what the server does at start-up with a
    /// restored database (`restore::handle`, without a marker).
    pub async fn restart_on(&mut self, url: &str) -> tavern_server::restore::Start {
        let pool = db::connect_with_acquire_timeout(url, 5, ACQUIRE_TIMEOUT)
            .await
            .unwrap();
        let start = tavern_server::restore::handle(&pool, None).await.unwrap();
        pool.close().await;
        let listener = TcpListener::bind(self.addr).await.unwrap();
        self.state = state_on(url, &self.secrets).await;
        let (stop, serving) = serve(listener, &self.state);
        (self.stop, self.serving) = (Some(stop), Some(serving));
        start
    }

    /// A client on a computer that has never been used: empty secret store.
    pub fn new_computer(&self) -> InstanceClient {
        self.new_computer_with_store().0
    }

    /// Same, with access to the computer's secret store, to check what it
    /// keeps.
    pub fn new_computer_with_store(&self) -> (InstanceClient, Arc<MemoryStore>) {
        let store = Arc::new(MemoryStore::default());
        (self.computer(&store, None), store)
    }

    /// Another client on a computer whose secret store is `store`, under
    /// `profile`. A computer is its secret store: the same store always comes
    /// with the same local data directory.
    pub fn computer(&self, store: &Arc<MemoryStore>, profile: Option<&str>) -> InstanceClient {
        self.computer_at(store, profile, self.addr)
    }

    /// The same, reaching the server at `addr` (a proxy in front of it).
    pub fn computer_at(
        &self,
        store: &Arc<MemoryStore>,
        profile: Option<&str>,
        addr: SocketAddr,
    ) -> InstanceClient {
        let url = InstanceUrl::parse(&format!("http://{addr}")).unwrap();
        let local_data = self.local_data(store);
        let lock = Arc::clone(
            self.locks
                .lock()
                .unwrap()
                .entry((local_data.clone(), profile.map(str::to_owned)))
                .or_insert_with(|| Arc::new(ProfileLock::acquire(&local_data, profile).unwrap())),
        );
        InstanceClient::new(url, store.clone(), lock).unwrap()
    }

    /// A computer whose secret store is `store` and whose local data lie in
    /// `local_data`, with a profile lock of its own (another process of the
    /// test held it before).
    pub fn computer_in(
        &self,
        store: &Arc<MemoryStore>,
        local_data: &std::path::Path,
    ) -> InstanceClient {
        let url = InstanceUrl::parse(&format!("http://{}", self.addr)).unwrap();
        let lock = Arc::new(ProfileLock::acquire(local_data, None).unwrap());
        InstanceClient::new(url, store.clone(), lock).unwrap()
    }

    /// Lets go of this computer's profile lock (held for its clients), so
    /// that another process of the test can take it.
    pub fn release(&self, store: &Arc<MemoryStore>, profile: Option<&str>) {
        self.locks
            .lock()
            .unwrap()
            .remove(&(self.local_data(store), profile.map(str::to_owned)));
    }

    /// The local data directory of the computer whose secret store is `store`.
    pub fn local_data(&self, store: &Arc<MemoryStore>) -> PathBuf {
        self.data
            .path()
            .join(format!("computer-{:p}", Arc::as_ptr(store)))
    }

    /// Creates an invitation on the host, as `create-admin.sh` does.
    pub async fn host_invite(&self, grants_admin: bool) -> String {
        routes::admin::insert_invite(&self.state.db, None, 1, 24, grants_admin)
            .await
            .unwrap()
            .code
    }
}

/// The state of a server on the database at `url`, migrated, with
/// `secrets`.
async fn state_on(url: &str, secrets: &HashMap<String, String>) -> AppState {
    let pool = db::connect_with_acquire_timeout(url, 5, ACQUIRE_TIMEOUT)
        .await
        .expect("database must be reachable");
    db::migrate(&pool).await.expect("migrations must apply");
    let secrets = InstanceSecrets::from_lookup(|name| secrets.get(name).cloned()).unwrap();
    AppState::new(
        pool,
        secrets,
        Settings {
            // Scenarios sign in many times with one account. Rate limiting
            // itself is covered by the server's own tests.
            auth_per_ip_per_minute: 10_000,
            auth_per_handle_per_minute: 10_000,
            ..Settings::new(None, false, Duration::from_secs(3600))
        },
    )
}

/// Serves `state` on `listener` until told to stop.
fn serve(
    listener: TcpListener,
    state: &AppState,
) -> (
    tokio::sync::oneshot::Sender<()>,
    tokio::task::JoinHandle<()>,
) {
    let router = app(state.clone());
    let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
    let serving = tokio::spawn(async move {
        axum::serve(
            listener,
            router.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .with_graceful_shutdown(async move {
            let _ = stopped.await;
        })
        .await
        .unwrap();
    });
    (stop, serving)
}

/// A database of its own, migrated by the server that uses it, for a test
/// that changes the whole instance (a restore revokes every session and
/// raises the instance generation): the other tests share the test
/// database. Named after it, so it ends in `_test` too; [`drop_database`]
/// removes it.
pub async fn fresh_database() -> String {
    let base = database_url();
    let (prefix, name) = base.rsplit_once('/').unwrap();
    let name = name.split('?').next().unwrap();
    let own = format!(
        "{}_{}_test",
        name.trim_end_matches("_test"),
        &uuid::Uuid::new_v4().simple().to_string()[..12]
    );
    admin(&format!("CREATE DATABASE {own}")).await;
    format!("{prefix}/{own}")
}

/// A database of [`fresh_database`], dropped when this goes, the test
/// failed or not (on a thread of its own: `Drop` cannot wait).
pub struct OwnDatabase(pub String);

impl OwnDatabase {
    pub async fn new() -> Self {
        Self(fresh_database().await)
    }
}

impl Drop for OwnDatabase {
    fn drop(&mut self) {
        let url = self.0.clone();
        let _ = std::thread::spawn(move || {
            tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap()
                .block_on(drop_database(&url));
        })
        .join();
    }
}

/// A copy of the database at `url` as it is now: what a backup holds. Its
/// server shut down first ([`Server::shut_down`]).
pub async fn copy_database(url: &str) -> String {
    let copy = fresh_database().await;
    drop_database(&copy).await;
    let (source, target) = (name_of(url), name_of(&copy));
    admin(&format!("CREATE DATABASE {target} TEMPLATE {source}")).await;
    copy
}

/// What `restore.sh` does with `backup`: the database at `url` replaced by
/// a copy of it, then the next instance generation with the date of the
/// backup. Its server shut down first.
pub async fn restore_database(url: &str, backup: &str, backup_taken_at_ms: u64) {
    drop_database(url).await;
    admin(&format!(
        "CREATE DATABASE {} TEMPLATE {}",
        name_of(url),
        name_of(backup)
    ))
    .await;
    let pool = db::connect_with_acquire_timeout(url, 1, ACQUIRE_TIMEOUT)
        .await
        .unwrap();
    sqlx::query(
        "UPDATE instance_state SET generation = generation + 1, \
             backup_taken_at = to_timestamp($1::double precision / 1000)",
    )
    .bind(i64::try_from(backup_taken_at_ms).unwrap())
    .execute(&pool)
    .await
    .unwrap();
    pool.close().await;
}

/// Drops a database made by [`fresh_database`], with whatever still uses it;
/// never the shared test database.
pub async fn drop_database(url: &str) {
    assert_ne!(
        name_of(url),
        name_of(&database_url()),
        "the shared test database is never dropped"
    );
    admin(&format!(
        "DROP DATABASE IF EXISTS {} WITH (FORCE)",
        name_of(url)
    ))
    .await;
}

/// The name of the database at `url`; only those of the tests.
fn name_of(url: &str) -> &str {
    let name = url.rsplit('/').next().unwrap();
    let name = name.split('?').next().unwrap();
    assert!(
        name.ends_with("_test") && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_'),
        "not a test database: {name}"
    );
    name
}

/// Runs `statement` (on databases, made of test names only) on the test
/// database's server.
async fn admin(statement: &str) {
    let admin = db::connect_with_acquire_timeout(&database_url(), 1, ACQUIRE_TIMEOUT)
        .await
        .unwrap();
    sqlx::query(sqlx::AssertSqlSafe(statement.to_owned()))
        .execute(&admin)
        .await
        .unwrap();
    admin.close().await;
}

/// A handle that no other test uses.
pub fn random_handle(prefix: &str) -> String {
    use std::sync::atomic::{AtomicU64, Ordering};
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    // 48 random bits: the shared test database keeps every account of
    // every run, and the nanoseconds of the clock used before repeated
    // often enough there to give a taken handle now and then.
    let random = uuid::Uuid::new_v4().as_u128() & 0xffff_ffff_ffff;
    format!(
        "{prefix}_{}_{random:012x}",
        COUNTER.fetch_add(1, Ordering::Relaxed)
    )
}

/// Waits for the next event of the gateway the sync engine passes on (its
/// own events skipped), failing the test after five seconds.
pub async fn next_event(events: &mut Receiver<SyncEvent>) -> GatewayEvent {
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            match events.recv().await.expect("the engine stopped") {
                SyncEvent::Gateway(event) => return event,
                SyncEvent::Conversation(_) | SyncEvent::Reload | SyncEvent::Account => {}
            }
        }
    })
    .await
    .expect("no gateway event arrived in time")
}
