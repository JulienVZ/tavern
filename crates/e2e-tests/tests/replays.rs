// SPDX-License-Identifier: AGPL-3.0-or-later

//! Replays of `Ready` and the pace of the engine, against the real server
//! (final review of task 10b; bounded runs the maintainer authorised): the
//! Welcomes that do not fit in the queues, the token bucket, and fifty real
//! Welcomes joined at one connection.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "tests panic on failure"
)]

use std::io::Write as _;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use tavern_client_core::{ConversationState, FaultCommit, SyncEvent};
use tavern_e2e_tests::Server;
use tavern_e2e_tests::messaging::{Person, Running, befriend, dm, person, person_at, start, until};
use tavern_e2e_tests::proxy::Proxy;
use uuid::Uuid;

const LIMIT: Duration = Duration::from_secs(600);

/// `count` Welcomes waiting for `person`'s device, for conversations it is
/// not in (bytes that are no Welcome: read, dropped, acknowledged).
async fn waiting_welcomes(server: &Server, person: &Person, count: i64) {
    sqlx::query(
        "WITH made AS ( \
             INSERT INTO conversations (kind) SELECT 'dm' FROM generate_series(1, $2) \
             RETURNING id) \
         INSERT INTO welcomes (conversation_id, recipient_device_id, payload, expires_at, joined_seq) \
         SELECT id, $1, '\\x42424242'::bytea, now() + interval '30 days', 1 FROM made",
    )
    .bind(person.device_id())
    .bind(count)
    .execute(&server.state.db)
    .await
    .unwrap();
}

async fn unacknowledged(server: &Server, person: &Person) -> i64 {
    sqlx::query_scalar(
        "SELECT count(*) FROM welcomes WHERE recipient_device_id = $1 AND acked_at IS NULL",
    )
    .bind(person.device_id())
    .fetch_one(&server.state.db)
    .await
    .unwrap()
}

/// Starts the engine of `person` with queues of these sizes, keeping its
/// events.
async fn start_small(person: &Person, gateway: usize, engine: usize) -> Running {
    let (sync, mut events) = person
        .client
        .start_sync_with_queues(gateway, engine)
        .await
        .unwrap();
    let log: Arc<Mutex<Vec<SyncEvent>>> = Arc::default();
    let kept = Arc::clone(&log);
    tokio::spawn(async move {
        while let Some(event) = events.recv().await {
            kept.lock()
                .unwrap_or_else(PoisonError::into_inner)
                .push(event);
        }
    });
    Running { sync, log }
}

/// Welcomes beyond the queues at a connection (final review of 10b): queues
/// of 16 places, 100 Welcomes, then Bob's real one; Alice behind the proxy,
/// which counts the real `Hello`s (WebSocket upgrades), the close codes and
/// the errors of the server. At each `Connected` the Welcomes still to
/// acknowledge are counted: they decrease strictly, round after round, to
/// none; each round moves on by at least the gateway's queue less its
/// `Connected`, which bounds the rounds. As many upgrades as `Connected`,
/// never a close 4007, never a `Hello` refused; no external commit, Bob's
/// Welcome joined.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL"]
async fn welcomes_beyond_the_queues_converge() {
    const QUEUE: usize = 16;
    let server = Server::spawn().await;
    let proxy = Proxy::spawn(server.addr).await;
    let (alice, bob) = (
        person_at(&server, proxy.addr, "al").await,
        person(&server, "bo").await,
    );
    befriend(&alice, &bob).await;
    start(&alice).await.stop().await;
    let bob_sync = start(&bob).await;
    waiting_welcomes(&server, &alice, 100).await;
    // Bob's DM with Alice, away: its Welcome comes after the others, so it
    // is dropped at the first round, while the list already shows Alice in
    // the group.
    let conversation = dm(&bob_sync, &alice).await;
    until("Bob's creation", LIMIT, || async {
        bob_sync
            .sync
            .commits_sent()
            .iter()
            .any(|sent| sent.kind == FaultCommit::Creation && sent.outcome == "accepted")
    })
    .await;
    let upgrades_before = proxy.seen().upgrades;

    let alice_sync = start_small(&alice, QUEUE, QUEUE).await;
    // At each `Connected`: the Welcomes still to acknowledge.
    let mut at_connected: Vec<i64> = Vec::new();
    let started = Instant::now();
    loop {
        while alice_sync.connections() > at_connected.len() {
            at_connected.push(unacknowledged(&server, &alice).await);
        }
        if unacknowledged(&server, &alice).await == 0 {
            break;
        }
        assert!(
            started.elapsed() < LIMIT,
            "never all acknowledged: {at_connected:?}"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    alice_sync
        .reaches(conversation, ConversationState::Joined)
        .await;

    // Strictly fewer at each round, to none; each round by at least the
    // gateway's queue less its `Connected`: the rounds are bounded by it.
    let mut left = at_connected.clone();
    left.push(0);
    let least = i64::try_from(QUEUE).unwrap() - 1;
    assert!(
        left.windows(2)
            .all(|pair| pair[0] - pair[1] >= least.min(pair[0])),
        "each round moves on by {least} at least, or to none: {at_connected:?}"
    );
    let rounds = at_connected.len() as i64;
    assert!(rounds >= 2, "the queues overflowed: {at_connected:?}");
    assert!(
        rounds <= (at_connected[0] + least - 1) / least,
        "{at_connected:?}"
    );
    let seen = proxy.seen();
    assert_eq!(
        seen.upgrades - upgrades_before,
        at_connected.len(),
        "a Hello per connection"
    );
    assert!(
        !seen.closes.contains(&4007),
        "never closed for its pace: {:?}",
        seen.closes
    );
    assert!(
        !seen
            .errors
            .contains(&(tavern_protocol::gateway::v1::ErrorCode::RateLimited as i32)),
        "never a Hello turned away: {:?}",
        seen.errors
    );
    assert!(
        alice_sync
            .sync
            .commits_sent()
            .iter()
            .all(|sent| !matches!(sent.kind, FaultCommit::Join | FaultCommit::Resync)),
        "no external commit"
    );
    writeln!(
        std::io::stdout(),
        "MEASURE welcomes=101 queues={QUEUE} left_at_each_connection={at_connected:?}"
    )
    .unwrap();
    alice_sync.stop().await;
    bob_sync.stop().await;
}

/// Alice and Bob in their DM, both running, every commit merged.
async fn joined_dm(server: &Server) -> (Person, Person, Running, Running, Uuid) {
    let (alice, bob) = (person(server, "al").await, person(server, "bo").await);
    befriend(&alice, &bob).await;
    let (alice_sync, bob_sync) = (start(&alice).await, start(&bob).await);
    let conversation = dm(&alice_sync, &bob).await;
    bob_sync
        .reaches(conversation, ConversationState::Joined)
        .await;
    alice_sync
        .sync
        .send_text(conversation, "ping")
        .await
        .unwrap();
    bob_sync.reads(conversation, "ping").await;
    bob_sync.sync.send_text(conversation, "pong").await.unwrap();
    alice_sync.reads(conversation, "pong").await;
    (alice, bob, alice_sync, bob_sync, conversation)
}

/// The bucket: 40 messages typed in 2 seconds go at the engine's pace, the
/// instance never refusing one `RATE_LIMITED`; each read once.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL"]
async fn forty_messages_in_two_seconds_are_never_rate_limited() {
    let server = Server::spawn().await;
    let (_alice, _bob, alice_sync, bob_sync, conversation) = joined_dm(&server).await;
    let started = Instant::now();
    for n in 0..40 {
        alice_sync
            .sync
            .send_text(conversation, &format!("burst {n}"))
            .await
            .unwrap();
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(started.elapsed() < Duration::from_secs(3));
    until("all read", LIMIT, || async {
        bob_sync
            .texts(conversation)
            .await
            .iter()
            .filter(|text| text.starts_with("burst"))
            .count()
            == 40
    })
    .await;
    let sent = alice_sync.sync.messages_sent();
    assert!(
        sent.iter().all(|sent| sent.outcome != "RateLimited"),
        "{sent:?}"
    );
    writeln!(
        std::io::stdout(),
        "MEASURE burst=40 read_in_s={:.1}",
        started.elapsed().as_secs_f64()
    )
    .unwrap();
    alice_sync.stop().await;
    bob_sync.stop().await;
}

/// The reserve of the bucket: while a replay acknowledges its Welcomes, a
/// message typed goes in under a second.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL"]
async fn a_message_typed_during_a_replay_goes_at_once() {
    let server = Server::spawn().await;
    let (alice, _bob, alice_sync, bob_sync, conversation) = joined_dm(&server).await;
    alice_sync.stop().await;
    waiting_welcomes(&server, &alice, 300).await;
    let alice_sync = start(&alice).await;
    until("the replay acknowledging", LIMIT, || async {
        let left = unacknowledged(&server, &alice).await;
        left > 0 && left < 280
    })
    .await;
    let before = alice_sync.sync.messages_sent().len();
    let typed = Instant::now();
    alice_sync
        .sync
        .send_text(conversation, "during the replay")
        .await
        .unwrap();
    until("sent", LIMIT, || async {
        alice_sync.sync.messages_sent()[before..]
            .iter()
            .any(|sent| sent.outcome.starts_with("accepted"))
    })
    .await;
    let took = typed.elapsed();
    assert!(unacknowledged(&server, &alice).await > 0, "still replaying");
    assert!(took < Duration::from_secs(1), "{took:?}");
    writeln!(
        std::io::stdout(),
        "MEASURE typed_during_replay_ms={:.0}",
        took.as_secs_f64() * 1000.0
    )
    .unwrap();
    alice_sync.stop().await;
    bob_sync.stop().await;
}

/// Fifty real Welcomes at one connection (fifty friends each created a DM
/// with Alice while she was away): all joined (OpenMLS, one transaction in
/// `FULL` each), all acknowledged, on one connection.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL"]
async fn fifty_real_welcomes_are_joined() {
    let server = Server::spawn().await;
    let alice = person(&server, "al").await;
    start(&alice).await.stop().await;
    let mut conversations = Vec::new();
    for n in 0..50 {
        let friend = person(&server, &format!("f{n}")).await;
        befriend(&friend, &alice).await;
        let friend_sync = start(&friend).await;
        let conversation = dm(&friend_sync, &alice).await;
        until("created", LIMIT, || async {
            friend_sync
                .sync
                .commits_sent()
                .iter()
                .any(|sent| sent.kind == FaultCommit::Creation && sent.outcome == "accepted")
        })
        .await;
        friend_sync.stop().await;
        conversations.push(conversation);
    }
    let started = Instant::now();
    let alice_sync = start(&alice).await;
    for conversation in &conversations {
        alice_sync
            .reaches(*conversation, ConversationState::Joined)
            .await;
    }
    let joined = started.elapsed();
    until("acknowledged", LIMIT, || async {
        unacknowledged(&server, &alice).await == 0
    })
    .await;
    assert_eq!(alice_sync.connections(), 1);
    writeln!(
        std::io::stdout(),
        "MEASURE real_welcomes=50 joined_in_s={:.1} acknowledged_in_s={:.1}",
        joined.as_secs_f64(),
        started.elapsed().as_secs_f64()
    )
    .unwrap();
    alice_sync.stop().await;
}
