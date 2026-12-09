// SPDX-License-Identifier: AGPL-3.0-or-later

//! Messaging between real clients, each driven by its sync engine, against
//! the real server (ADR 0019, task 10b, commit 6b).

use std::future::Future;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use tavern_client_core::{
    Client, ConversationState, GatewayEvent, InstanceClient, LoginStep, MemoryStore,
    MessageContent, NewAccount, SyncEngine, SyncEvent,
};
use uuid::Uuid;

use crate::{PASSWORD, Server, random_handle};

/// A user with one device, signed in on a computer of their own.
pub struct Person {
    pub client: Client,
    pub handle: String,
    pub store: Arc<MemoryStore>,
    pub computer: InstanceClient,
}

impl Person {
    pub fn user_id(&self) -> Uuid {
        self.client.user_id()
    }

    pub fn device_id(&self) -> Uuid {
        self.client.device_id()
    }
}

/// Logs of the test, shown only if it fails (the test writer: libtest
/// keeps them with the test's output, threads it spawned included):
/// filtered by `RUST_LOG`, else the warnings and every transition of the
/// sync engines (`sync transition`), so that a failure tells its story
/// (review of the plan of 10c).
pub fn logs() {
    let filter = tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| {
        tracing_subscriber::EnvFilter::new("warn,tavern_client_core::sync::transition=debug")
    });
    let _ = tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_ansi(false)
        .with_test_writer()
        .try_init();
}

/// A new user, signed in on a new computer that reaches the server at
/// `addr` (the server itself, or a proxy in front of it).
pub async fn person_at(server: &Server, addr: SocketAddr, prefix: &str) -> Person {
    logs();
    let store = Arc::new(MemoryStore::default());
    let computer = server.computer_at(&store, None, addr);
    let invite = server.host_invite(false).await;
    let handle = computer
        .register(NewAccount {
            invite_code: &invite,
            handle: &random_handle(prefix),
            display_name: "Messaging Test",
            password: PASSWORD,
        })
        .await
        .unwrap()
        .handle
        .as_str()
        .to_owned();
    let client = sign_in(&computer, &handle).await;
    Person {
        client,
        handle,
        store,
        computer,
    }
}

/// A new user on a new computer.
pub async fn person(server: &Server, prefix: &str) -> Person {
    person_at(server, server.addr, prefix).await
}

/// Signs in to `handle` on `computer`.
pub async fn sign_in(computer: &InstanceClient, handle: &str) -> Client {
    match computer.login(handle, PASSWORD).await.unwrap() {
        LoginStep::Done(signed_in) => signed_in.client,
        LoginStep::TotpRequired(_) => panic!("unexpected TOTP step"),
    }
}

/// Makes `a` and `b` friends.
pub async fn befriend(a: &Person, b: &Person) {
    a.client.send_friend_request(&b.handle).await.unwrap();
    b.client.accept_friend_request(a.user_id()).await.unwrap();
}

/// A running engine, and every event it told, kept for the test (read at
/// once: the application never falls behind).
pub struct Running {
    pub sync: SyncEngine,
    pub log: Arc<Mutex<Vec<SyncEvent>>>,
}

impl Running {
    /// The events told so far.
    pub fn events(&self) -> Vec<SyncEvent> {
        self.log
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// How many connections the engine saw.
    pub fn connections(&self) -> usize {
        self.events()
            .iter()
            .filter(|event| matches!(event, SyncEvent::Gateway(GatewayEvent::Connected { .. })))
            .count()
    }

    /// Where `conversation` stands.
    pub async fn state(&self, conversation: Uuid) -> Option<ConversationState> {
        self.sync
            .conversation(conversation)
            .await
            .unwrap()
            .map(|view| view.state)
    }

    /// The texts of `conversation`, in order.
    pub async fn texts(&self, conversation: Uuid) -> Vec<String> {
        self.sync
            .messages(conversation, None, 10_000)
            .await
            .unwrap()
            .into_iter()
            .filter_map(|row| match row.content {
                MessageContent::Text(text) => Some(text),
                _ => None,
            })
            .collect()
    }

    /// The gaps of `conversation`: (first number, last number).
    pub async fn gaps(&self, conversation: Uuid) -> Vec<(u64, u64)> {
        self.sync
            .messages(conversation, None, 10_000)
            .await
            .unwrap()
            .into_iter()
            .filter_map(|row| match row.content {
                MessageContent::Gap { until } => Some((row.seq, until)),
                _ => None,
            })
            .collect()
    }

    /// Waits until `conversation` is in `state`.
    pub async fn reaches(&self, conversation: Uuid, state: ConversationState) {
        until(&format!("{state:?}"), Duration::from_secs(120), || async {
            self.state(conversation).await == Some(state)
        })
        .await;
    }

    /// Waits until `conversation` shows `text`.
    pub async fn reads(&self, conversation: Uuid, text: &str) {
        until(
            &format!("reads {text}"),
            Duration::from_secs(120),
            || async {
                self.texts(conversation)
                    .await
                    .iter()
                    .any(|kept| kept == text)
            },
        )
        .await;
    }

    /// Stops the engine and waits for it.
    pub async fn stop(self) {
        self.sync.stop().await;
    }
}

/// Starts the engine of `person`, connected, its KeyPackages on the
/// instance.
pub async fn start(person: &Person) -> Running {
    start_with(person, |_| {}).await
}

/// The same, `prepare` called on the engine before it connects (to arm a
/// fault).
pub async fn start_with(person: &Person, prepare: impl FnOnce(&SyncEngine)) -> Running {
    let (sync, mut events) = person.client.start_sync().await.unwrap();
    prepare(&sync);
    let log: Arc<Mutex<Vec<SyncEvent>>> = Arc::default();
    let kept = Arc::clone(&log);
    tokio::spawn(async move {
        while let Some(event) = events.recv().await {
            kept.lock()
                .unwrap_or_else(PoisonError::into_inner)
                .push(event);
        }
    });
    let running = Running { sync, log };
    until("connected", Duration::from_secs(30), || async {
        running.connections() > 0
    })
    .await;
    until("KeyPackages uploaded", Duration::from_secs(30), || async {
        person.client.key_package_count().await.unwrap_or(0) >= 20
    })
    .await;
    running
}

/// The DM of `creator` (running) with `other`, created by `creator`.
pub async fn dm(creator: &Running, other: &Person) -> Uuid {
    creator
        .sync
        .create_dm(other.user_id())
        .await
        .unwrap()
        .conversation_id
}

/// Waits, in real time, until `done` holds; fails the test after `limit`.
pub async fn until<F, Fut>(what: &str, limit: Duration, mut done: F)
where
    F: FnMut() -> Fut,
    Fut: Future<Output = bool>,
{
    let started = Instant::now();
    while !done().await {
        assert!(started.elapsed() < limit, "never: {what}");
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
}

/// Alice and Bob, friends, both running, their DM created by Alice and
/// joined by both, each leaf updated.
pub async fn joined_dm(server: &Server) -> (Person, Person, Running, Running, Uuid) {
    let (alice, bob) = (person(server, "al").await, person(server, "bo").await);
    befriend(&alice, &bob).await;
    let (alice_sync, bob_sync) = (start(&alice).await, start(&bob).await);
    let conversation = dm(&alice_sync, &bob).await;
    alice_sync
        .reaches(conversation, ConversationState::Joined)
        .await;
    bob_sync
        .reaches(conversation, ConversationState::Joined)
        .await;
    settled(&alice_sync, &bob_sync, conversation).await;
    (alice, bob, alice_sync, bob_sync, conversation)
}

/// Waits until both read each other's messages: every commit in flight
/// merged on both sides.
pub async fn settled(alice: &Running, bob: &Running, conversation: Uuid) {
    let (ping, pong) = (
        format!("ping-{}", Uuid::new_v4()),
        format!("pong-{}", Uuid::new_v4()),
    );
    alice.sync.send_text(conversation, &ping).await.unwrap();
    bob.reads(conversation, &ping).await;
    bob.sync.send_text(conversation, &pong).await.unwrap();
    alice.reads(conversation, &pong).await;
}
