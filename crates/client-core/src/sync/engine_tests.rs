// SPDX-License-Identifier: AGPL-3.0-or-later

//! The engine against a fake instance (ADR 0019, task 10b): live events in
//! any order, the passes of each connection, the barrier, many Welcomes,
//! grouped acknowledgements, gaps, and its stop.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "tests panic on failure"
)]

use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use tavern_protocol::gateway::v1 as proto;
use tavern_protocol::gateway::v1::client_frame::Payload as ClientPayload;
use tokio::sync::mpsc;
use uuid::Uuid;

use super::testing::{CONVERSATION, Dm, FakeInstance, NOW_MS, now};
use super::*;
use crate::local::sync::{self as kept, Conversation, State};

pub(super) fn connected(minor: u32) -> GatewayEvent {
    GatewayEvent::Connected {
        new_devices: Vec::new(),
        security_notices: Vec::new(),
        instance_generation: 0,
        key_packages_remaining: 20,
        server_time_ms: NOW_MS,
        protocol_minor: minor,
        message_retention_days: 30,
        connection: 1,
    }
}

/// Alice's conversation, joined at the creation (number 1).
pub(super) async fn joined(dm: &Dm) {
    let mut conversation = Conversation::new(CONVERSATION, State::Joined, NOW_MS);
    conversation.cursor = 1;
    conversation.acked_seq = 1;
    // Its leaf updated as it joined: not due before 7 days (task 10c,
    // decision 3).
    conversation.leaf_updated_at_ms = Some(NOW_MS);
    dm.alice
        .store
        .transaction(move |transaction| kept::put_conversation(transaction, &conversation, NOW_MS))
        .await
        .unwrap();
}

pub(super) struct Running {
    pub(super) engine: Engine<FakeInstance>,
    pub(super) instance: Arc<FakeInstance>,
    pub(super) gateway: mpsc::Sender<GatewayEvent>,
    pub(super) events: mpsc::Receiver<SyncEvent>,
}

pub(super) fn start(dm: &Dm, instance: &Arc<FakeInstance>) -> Running {
    start_as(dm, instance, super::client_version())
}

/// [`start`], as a client of `version` (issue #13).
pub(super) fn start_as(dm: &Dm, instance: &Arc<FakeInstance>, version: u64) -> Running {
    let (gateway, gateway_events) = mpsc::channel(1024);
    let (engine, events) = Engine::start(
        dm.alice.store.clone(),
        Arc::clone(instance),
        dm.alice.device_id,
        dm.alice.signing(),
        gateway_events,
        now,
        version,
    );
    Running {
        engine,
        instance: Arc::clone(instance),
        gateway,
        events,
    }
}

pub(super) async fn kept_conversation(dm: &Dm) -> Option<Conversation> {
    dm.alice
        .store
        .transaction(|transaction| kept::conversation(transaction, CONVERSATION))
        .await
        .unwrap()
}

/// Waits (in simulated time) until `done` holds.
pub(super) async fn until<F, Fut>(what: &str, mut done: F)
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = bool>,
{
    for _ in 0..10_000 {
        if done().await {
            return;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("never: {what}");
}

pub(super) async fn texts(dm: &Dm) -> Vec<(u64, Vec<u8>)> {
    dm.alice
        .store
        .transaction(|transaction| {
            let mut statement = transaction
                .prepare("SELECT seq, body FROM messages WHERE kind = 1 ORDER BY seq")
                .map_err(|error| LocalStoreError::Database(error.to_string()))?;
            let rows = statement
                .query_map([], |row| Ok((row.get::<_, i64>(0)?, row.get(1)?)))
                .map_err(|error| LocalStoreError::Database(error.to_string()))?
                .collect::<Result<Vec<(i64, Vec<u8>)>, _>>()
                .map_err(|error| LocalStoreError::Database(error.to_string()))?;
            Ok::<_, LocalStoreError>(
                rows.into_iter()
                    .map(|(seq, body)| (seq as u64, body))
                    .collect(),
            )
        })
        .await
        .unwrap()
}

/// Stops the engine: its tasks end, in bounded time.
pub(super) async fn stop(engine: Engine<FakeInstance>) {
    tokio::time::timeout(Duration::from_secs(60), engine.stop())
        .await
        .expect("the engine stops, its tasks ended");
}

pub(super) fn is_fetch(payload: &ClientPayload) -> bool {
    matches!(payload, ClientPayload::FetchMessages(_))
}

/// Live notifications in any order: each number read once, in order; one
/// ahead of the cursor makes the engine fetch what lies between.
#[tokio::test(start_paused = true)]
async fn live_events_are_read_in_order_whatever_their_order() {
    let mut dm = Dm::new().await;
    joined(&dm).await;
    let two = dm.bob_sends(b"two").await;
    let three = dm.bob_sends(b"three").await;
    let four = dm.bob_sends(b"four").await;
    let instance = FakeInstance::of(&dm);
    *instance.conversations.lock().unwrap() = vec![dm.listed().await];
    let running = start(&dm, &instance);
    // The members come from the list.
    running.gateway.send(connected(9)).await.unwrap();
    until("the pass read the list", || async {
        !instance
            .sent(|payload| matches!(payload, ClientPayload::Heartbeat(_)))
            .is_empty()
    })
    .await;
    for message in [three, two, four] {
        running
            .gateway
            .send(GatewayEvent::Sequenced(message))
            .await
            .unwrap();
    }
    until("read up to 4", || async {
        kept_conversation(&dm).await.unwrap().cursor == 4
    })
    .await;
    assert_eq!(
        texts(&dm).await,
        [
            (2, b"two".to_vec()),
            (3, b"three".to_vec()),
            (4, b"four".to_vec())
        ]
    );
    stop(running.engine).await;
}

/// Each `Connected` opens a full pass, a `Disconnected` before it or not:
/// the list, the barrier, then the sequences.
#[tokio::test(start_paused = true)]
async fn every_connection_opens_a_pass() {
    let mut dm = Dm::new().await;
    joined(&dm).await;
    dm.bob_sends(b"two").await;
    let instance = FakeInstance::of(&dm);
    *instance.conversations.lock().unwrap() = vec![dm.listed().await];
    let running = start(&dm, &instance);
    for round in 1..=2 {
        running.gateway.send(connected(9)).await.unwrap();
        until("the pass fetched", || async {
            instance.sent(is_fetch).len() >= round
        })
        .await;
    }
    let requests: Vec<_> = instance
        .requests
        .lock()
        .unwrap()
        .iter()
        .map(|(_, payload)| payload.clone())
        .collect();
    let first_barrier = requests
        .iter()
        .position(|payload| matches!(payload, ClientPayload::Heartbeat(_)))
        .unwrap();
    let first_fetch = requests.iter().position(is_fetch).unwrap();
    assert!(
        first_barrier < first_fetch,
        "the barrier before the sequences"
    );
    let lists = instance.lists.lock().unwrap().clone();
    assert_eq!(lists.len(), 2, "the list read at each connection");
    assert!(lists[0] <= first_barrier, "the list before the barrier");
    assert_eq!(
        instance
            .sent(|payload| matches!(payload, ClientPayload::Heartbeat(_)))
            .len(),
        2
    );
    until("read", || async {
        kept_conversation(&dm).await.unwrap().cursor == 2
    })
    .await;
    stop(running.engine).await;
}

/// The barrier: a device the list says is in the group, with no Welcome
/// once the barrier came back, resyncs; with its Welcome in the inbox, it
/// waits for the join.
#[tokio::test(start_paused = true)]
async fn the_barrier_tells_a_missing_welcome() {
    for with_welcome in [false, true] {
        let dm = Dm::new().await;
        let instance = FakeInstance::of(&dm);
        *instance.conversations.lock().unwrap() = vec![dm.listed_other(OTHER).await];
        let running = start(&dm, &instance);
        if with_welcome {
            running.gateway.send(welcome(&dm).await).await.unwrap();
        }
        running.gateway.send(connected(9)).await.unwrap();
        let expected = if with_welcome {
            State::Joined
        } else {
            State::Resyncing
        };
        until("the barrier's outcome", || async {
            other(&dm)
                .await
                .is_some_and(|other| other.state == expected)
        })
        .await;
        assert_eq!(group_infos(&instance) > 0, !with_welcome, "a resync");
        stop(running.engine).await;
    }
}

/// Another conversation, whose group Bob creates with Alice's device.
const OTHER: Uuid = Uuid::from_u128(0x0e);

/// The Welcome of Bob's creation of [`OTHER`], as the gateway delivers it.
async fn welcome(dm: &Dm) -> GatewayEvent {
    GatewayEvent::Welcome(proto::WelcomeEvent {
        welcome_id: Uuid::from_u128(0xee).as_bytes().to_vec(),
        conversation_id: OTHER.as_bytes().to_vec(),
        mls_welcome: dm.welcome_from_bob(OTHER).await,
        joined_seq: 1,
    })
}

async fn other(dm: &Dm) -> Option<Conversation> {
    dm.alice
        .store
        .transaction(|transaction| kept::conversation(transaction, OTHER))
        .await
        .unwrap()
}

/// How many times the GroupInfo was asked for: a resync.
fn group_infos(instance: &FakeInstance) -> usize {
    instance
        .sent(|payload| matches!(payload, ClientPayload::FetchGroupInfo(_)))
        .len()
}

/// Many Welcomes replayed at a connection: all kept and acknowledged, each
/// once, at the pace (never more than 25 requests in 10 seconds).
#[tokio::test(start_paused = true)]
async fn many_welcomes_are_kept_and_acknowledged_at_the_pace() {
    let dm = Dm::new().await;
    let instance = FakeInstance::of(&dm);
    let running = start(&dm, &instance);
    running.gateway.send(connected(9)).await.unwrap();
    for n in 0..500u128 {
        running
            .gateway
            .send(GatewayEvent::Welcome(proto::WelcomeEvent {
                welcome_id: Uuid::from_u128(0x1000 + n).as_bytes().to_vec(),
                conversation_id: Uuid::from_u128(0x2000 + n % 7).as_bytes().to_vec(),
                mls_welcome: vec![2; 64],
                joined_seq: 1,
            }))
            .await
            .unwrap();
    }
    until("all acknowledged", || async {
        instance
            .sent(|payload| matches!(payload, ClientPayload::AckWelcome(_)))
            .len()
            >= 500
    })
    .await;
    let acked: std::collections::HashSet<Vec<u8>> = instance
        .sent(|payload| matches!(payload, ClientPayload::AckWelcome(_)))
        .into_iter()
        .map(|payload| match payload {
            ClientPayload::AckWelcome(ack) => ack.welcome_id,
            _ => unreachable!(),
        })
        .collect();
    assert_eq!(acked.len(), 500, "each once");
    let times: Vec<_> = instance
        .requests
        .lock()
        .unwrap()
        .iter()
        .map(|(at, _)| *at)
        .collect();
    // The bucket: never more than 25 + 2.5 a second (the instance allows a
    // burst of 60, then 3 a second).
    let window = Duration::from_secs(10);
    for (i, start) in times.iter().enumerate() {
        let within = times[i..]
            .iter()
            .take_while(|at| **at < *start + window)
            .count();
        let allowed = pace::CAPACITY + window.as_secs_f64() * pace::REFILL_PER_SECOND;
        assert!(within as f64 <= allowed, "{within} requests in 10 seconds");
    }
    let unacknowledged = dm
        .alice
        .store
        .transaction(|transaction| kept::unacknowledged_welcomes(transaction))
        .await
        .unwrap();
    assert!(unacknowledged.is_empty());
    stop(running.engine).await;
}

/// `AckMessages` is grouped, and never above what is processed.
#[tokio::test(start_paused = true)]
async fn acknowledgements_are_grouped() {
    let mut dm = Dm::new().await;
    joined(&dm).await;
    for _ in 0..30 {
        dm.bob_sends(b"text").await;
    }
    let instance = FakeInstance::of(&dm);
    *instance.conversations.lock().unwrap() = vec![dm.listed().await];
    let running = start(&dm, &instance);
    running.gateway.send(connected(9)).await.unwrap();
    until("acknowledged up to 31", || async {
        kept_conversation(&dm).await.unwrap().acked_seq == 31
    })
    .await;
    let acks: Vec<u64> = instance
        .sent(|payload| matches!(payload, ClientPayload::AckMessages(_)))
        .into_iter()
        .map(|payload| match payload {
            ClientPayload::AckMessages(ack) => ack.up_to_seq,
            _ => unreachable!(),
        })
        .collect();
    assert!(acks.len() <= 3, "{acks:?}");
    assert_eq!(acks.last(), Some(&31));
    assert!(acks.windows(2).all(|pair| pair[0] < pair[1]));
    stop(running.engine).await;
}

/// A gap the instance cannot fill: written, and the device resyncs.
#[tokio::test(start_paused = true)]
async fn a_gap_resyncs() {
    let mut dm = Dm::new().await;
    joined(&dm).await;
    dm.bob_sends(b"two").await;
    dm.bob_sends(b"lost").await;
    dm.bob_sends(b"four").await;
    let instance = FakeInstance::of(&dm);
    instance.sequence.lock().unwrap().remove(2);
    *instance.conversations.lock().unwrap() = vec![dm.listed().await];
    let running = start(&dm, &instance);
    running.gateway.send(connected(9)).await.unwrap();
    until("resyncing", || async {
        kept_conversation(&dm).await.unwrap().state == State::Resyncing
    })
    .await;
    let conversation = kept_conversation(&dm).await.unwrap();
    assert_eq!(conversation.cursor, 2);
    assert_eq!(texts(&dm).await, [(2, b"two".to_vec())]);
    stop(running.engine).await;
}

/// Offline, nothing is requested, and nothing is spent; the next
/// connection reads.
#[tokio::test(start_paused = true)]
async fn offline_nothing_is_requested() {
    let mut dm = Dm::new().await;
    joined(&dm).await;
    let two = dm.bob_sends(b"two").await;
    let instance = FakeInstance::of(&dm);
    *instance.conversations.lock().unwrap() = vec![dm.listed().await];
    instance.connected.store(false, Ordering::Release);
    let running = start(&dm, &instance);
    running
        .gateway
        .send(GatewayEvent::Sequenced(two.clone()))
        .await
        .unwrap();
    running
        .gateway
        .send(GatewayEvent::Disconnected)
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_secs(5)).await;
    assert!(instance.requests.lock().unwrap().is_empty());
    instance.connected.store(true, Ordering::Release);
    running.gateway.send(connected(9)).await.unwrap();
    until("read", || async {
        kept_conversation(&dm).await.unwrap().cursor == 2
    })
    .await;
    stop(running.engine).await;
}

/// The engine passes on the events it does not handle, and stops with its
/// tasks: nothing is processed after its stop, and the store can close.
#[tokio::test(start_paused = true)]
async fn the_engine_passes_events_on_and_stops_cleanly() {
    let mut dm = Dm::new().await;
    joined(&dm).await;
    let two = dm.bob_sends(b"two").await;
    let instance = FakeInstance::of(&dm);
    *instance.conversations.lock().unwrap() = vec![dm.listed().await];
    let mut running = start(&dm, &instance);
    running
        .gateway
        .send(GatewayEvent::DeviceAdded(Uuid::from_u128(5)))
        .await
        .unwrap();
    assert_eq!(
        running.events.recv().await.unwrap(),
        SyncEvent::Gateway(GatewayEvent::DeviceAdded(Uuid::from_u128(5)))
    );
    running
        .gateway
        .send(GatewayEvent::SessionEnded(
            crate::gateway::SessionEnd::Revoked,
        ))
        .await
        .unwrap();
    assert_eq!(
        running.events.recv().await.unwrap(),
        SyncEvent::Gateway(GatewayEvent::SessionEnded(
            crate::gateway::SessionEnd::Revoked
        ))
    );
    stop(running.engine).await;
    let _ = running.gateway.send(connected(9)).await;
    let _ = running.gateway.send(GatewayEvent::Sequenced(two)).await;
    tokio::time::sleep(Duration::from_secs(30)).await;
    assert!(
        running.instance.requests.lock().unwrap().is_empty(),
        "nothing after the stop"
    );
    assert_eq!(kept_conversation(&dm).await.unwrap().cursor, 1);
    dm.alice.store.close();
}

fn heartbeats(instance: &FakeInstance) -> usize {
    instance
        .sent(|payload| matches!(payload, ClientPayload::Heartbeat(_)))
        .len()
}

/// Review of v2, e: a conversation that starts awaiting a Welcome after the
/// pass's barrier (here, created while connected) sends its own barrier,
/// and only a barrier sent after its entry concludes.
#[tokio::test(start_paused = true)]
async fn awaiting_a_welcome_has_its_own_barrier() {
    let dm = Dm::new().await;
    let instance = FakeInstance::of(&dm);
    let running = start(&dm, &instance);
    running.gateway.send(connected(9)).await.unwrap();
    until("the pass's barrier", || async {
        heartbeats(&instance) == 1
    })
    .await;
    // Created while connected: listed, joined, no Welcome yet.
    *instance.conversations.lock().unwrap() = vec![dm.listed().await];
    let created = GatewayEvent::ConversationCreated {
        conversation_id: CONVERSATION,
        members: vec![dm.alice.user_id, dm.bob.user_id],
    };
    running.gateway.send(created.clone()).await.unwrap();
    until("its own barrier, then a resync", || async {
        heartbeats(&instance) == 2
            && kept_conversation(&dm)
                .await
                .is_some_and(|conversation| conversation.state == State::Resyncing)
    })
    .await;
    stop(running.engine).await;

    // A barrier sent before the entry concludes nothing.
    let dm = Dm::new().await;
    let instance = FakeInstance::of(&dm);
    let running = start(&dm, &instance);
    running.gateway.send(connected(9)).await.unwrap();
    until("the pass's barrier", || async {
        heartbeats(&instance) == 1
    })
    .await;
    *instance.conversations.lock().unwrap() = vec![dm.listed().await];
    // Its own barrier cannot be sent.
    instance.connected.store(false, Ordering::Release);
    running.gateway.send(created).await.unwrap();
    until("awaiting a Welcome", || async {
        kept_conversation(&dm)
            .await
            .is_some_and(|conversation| conversation.state == State::AwaitingWelcome)
    })
    .await;
    running.engine.shared.send(CONVERSATION, Input::Barrier(1));
    tokio::time::sleep(Duration::from_secs(5)).await;
    assert_eq!(
        kept_conversation(&dm).await.unwrap().state,
        State::AwaitingWelcome,
        "the pass's barrier came before the entry"
    );
    // The next connection's pass concludes.
    instance.connected.store(true, Ordering::Release);
    running.gateway.send(connected(9)).await.unwrap();
    until("a resync", || async {
        kept_conversation(&dm).await.unwrap().state == State::Resyncing
    })
    .await;
    stop(running.engine).await;
}

/// Review of v2, minor 7: an external commit waiting for another epoch is
/// tried again when a number of the sequence shows one.
#[tokio::test(start_paused = true)]
async fn a_new_epoch_in_the_sequence_ends_the_wait() {
    let mut dm = Dm::new().await;
    let mut waiting = Conversation::new(CONVERSATION, State::Resyncing, NOW_MS);
    waiting.cursor = 1;
    waiting.failed_epoch = Some(1);
    dm.alice
        .store
        .transaction(move |transaction| kept::put_conversation(transaction, &waiting, NOW_MS))
        .await
        .unwrap();
    let same = dm.bob_sends(b"same epoch").await;
    let update = dm.bob_updates().await;
    assert_eq!((same.epoch, update.epoch), (1, 1));
    let instance = FakeInstance::of(&dm);
    let running = start(&dm, &instance);
    running
        .gateway
        .send(GatewayEvent::Sequenced(same))
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_secs(5)).await;
    assert_eq!(
        kept_conversation(&dm).await.unwrap().failed_epoch,
        Some(1),
        "the same epoch"
    );
    // A commit at epoch 1 moves the group to epoch 2.
    running
        .gateway
        .send(GatewayEvent::Sequenced(update))
        .await
        .unwrap();
    until("tried again", || async {
        kept_conversation(&dm).await.unwrap().failed_epoch.is_none()
    })
    .await;
    assert_eq!(
        kept_conversation(&dm).await.unwrap().state,
        State::Resyncing
    );
    stop(running.engine).await;
}

/// Review of v2, minor 6: a local failure (the store) is tried again later
/// and later, never a resync nor a broken conversation.
#[tokio::test(start_paused = true)]
async fn a_local_failure_is_tried_again_later_and_later() {
    let dm = Dm::new().await;
    let outside = Conversation::new(CONVERSATION, State::Outside, NOW_MS);
    dm.alice
        .store
        .transaction(move |transaction| kept::put_conversation(transaction, &outside, NOW_MS))
        .await
        .unwrap();
    let instance = FakeInstance::of(&dm);
    let running = start(&dm, &instance);
    running.gateway.send(connected(9)).await.unwrap();
    until("the pass's barrier", || async {
        heartbeats(&instance) == 1
    })
    .await;
    // The store fails each step of this conversation for 20 seconds.
    let schema = |sql: &'static str| {
        dm.alice.store.transaction(move |transaction| {
            transaction
                .execute_batch(sql)
                .map_err(|error| LocalStoreError::Database(error.to_string()))
        })
    };
    schema("DROP TABLE resyncs").await.unwrap();
    let started = tokio::time::Instant::now();
    running
        .gateway
        .send(GatewayEvent::JoinConversation {
            conversation_id: CONVERSATION,
        })
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_secs(20)).await;
    assert_eq!(kept_conversation(&dm).await.unwrap().state, State::Outside);
    schema(
        "CREATE TABLE resyncs (conversation_id BLOB NOT NULL \
             REFERENCES conversations (conversation_id) ON DELETE CASCADE, \
             at_ms INTEGER NOT NULL) STRICT",
    )
    .await
    .unwrap();
    until("joining", || async {
        kept_conversation(&dm).await.unwrap().state == State::Joining
    })
    .await;
    // Tried at 1, 3, 7, 15 and 31 seconds: not at 21.
    let elapsed = started.elapsed();
    assert!(
        elapsed >= Duration::from_secs(30) && elapsed < Duration::from_secs(33),
        "{elapsed:?}"
    );
    stop(running.engine).await;
}

/// Runs `sql` on Alice's store.
pub(super) async fn exec(dm: &Dm, sql: &'static str) {
    dm.alice
        .store
        .transaction(move |transaction| {
            transaction
                .execute_batch(sql)
                .map_err(|error| LocalStoreError::Database(error.to_string()))
        })
        .await
        .unwrap();
}

/// The transitions to `state` (its code in the store) fail.
async fn fail_transitions_to(dm: &Dm, code: u8) {
    let sql: &'static str = match code {
        6 => {
            "CREATE TRIGGER failing BEFORE UPDATE OF state ON conversations \
             WHEN NEW.state = 6 BEGIN SELECT RAISE(ABORT, 'injected'); END"
        }
        8 => {
            "CREATE TRIGGER failing BEFORE UPDATE OF state ON conversations \
             WHEN NEW.state = 8 BEGIN SELECT RAISE(ABORT, 'injected'); END"
        }
        _ => unreachable!(),
    };
    exec(dm, sql).await;
}

/// Review of a19dd6d..a8b802d, 1: the transition that stops a batch is
/// written in the batch's transaction. Its write failing, nothing of the
/// batch is kept; after a restart, the batch is read again and the
/// transition made.
#[tokio::test(start_paused = true)]
async fn the_transition_that_stops_a_batch_is_written_with_it() {
    let mut dm = Dm::new().await;
    joined(&dm).await;
    dm.bob_sends(b"before").await;
    dm.server_removes_alice();
    fail_transitions_to(&dm, 8).await;
    let instance = FakeInstance::of(&dm);
    *instance.conversations.lock().unwrap() = vec![dm.listed().await];
    let running = start(&dm, &instance);
    running.gateway.send(connected(9)).await.unwrap();
    until("read", || async { !instance.sent(is_fetch).is_empty() }).await;
    tokio::time::sleep(Duration::from_secs(5)).await;
    let kept = kept_conversation(&dm).await.unwrap();
    assert_eq!(
        (kept.state, kept.cursor),
        (State::Joined, 1),
        "nothing of the batch kept"
    );
    assert!(texts(&dm).await.is_empty());
    stop(running.engine).await;

    exec(&dm, "DROP TRIGGER failing").await;
    let running = start(&dm, &instance);
    running.gateway.send(connected(9)).await.unwrap();
    until("joining again", || async {
        kept_conversation(&dm).await.unwrap().state == State::Joining
    })
    .await;
    assert_eq!(texts(&dm).await, [(2, b"before".to_vec())]);
    stop(running.engine).await;
}

/// Review of a19dd6d..a8b802d, 1: a device whose state holds its own
/// removal, the cursor past it, told by the list that it is not a member:
/// it reads, sees its removal, and joins again.
#[tokio::test(start_paused = true)]
async fn a_removal_behind_the_cursor_is_found_from_the_list() {
    let mut dm = Dm::new().await;
    joined(&dm).await;
    let removal = dm.server_removes_alice();
    // The removal read, the transition lost (as before the correction).
    let (participants, keys, device) =
        (dm.participants.clone(), dm.keys.clone(), dm.alice.device_id);
    dm.alice
        .store
        .transaction(move |transaction| {
            let conversation = kept::conversation(transaction, CONVERSATION)?.unwrap();
            let reader = read::Reader {
                device,
                user: Uuid::from_u128(1),
                expected: super::testing::expected(&participants),
                roster: &keys,
                now_ms: NOW_MS,
                neutral: false,
            };
            read::read_batch(transaction, &reader, &conversation, None, &[removal])
        })
        .await
        .unwrap();
    let lost = kept_conversation(&dm).await.unwrap();
    assert_eq!((lost.state, lost.cursor), (State::Joined, 2));

    let instance = FakeInstance::of(&dm);
    let mut listed = dm.listed().await;
    listed.joined = false;
    *instance.conversations.lock().unwrap() = vec![listed];
    let running = start(&dm, &instance);
    running.gateway.send(connected(9)).await.unwrap();
    until("joining again", || async {
        kept_conversation(&dm).await.unwrap().state == State::Joining
    })
    .await;
    stop(running.engine).await;
}

/// Review of a19dd6d..a8b802d, 2: an alarm is recorded apart, and nothing
/// takes the conversation out of it: a recreation is noted for later, a
/// Welcome dropped.
#[tokio::test(start_paused = true)]
async fn an_alarm_is_recorded_and_holds() {
    let dm = Dm::new().await;
    joined(&dm).await;
    let instance = FakeInstance::of(&dm);
    *instance.conversations.lock().unwrap() = vec![dm.listed().await];
    let running = start(&dm, &instance);
    running.gateway.send(connected(9)).await.unwrap();
    until("the pass", || async { heartbeats(&instance) >= 1 }).await;
    let bob = dm.bob.device_id;
    running.engine.shared.send(
        CONVERSATION,
        Input::Trigger(Trigger::Alarm {
            cause: kept::AlarmCause::UnknownProposal,
            device: Some(bob),
            user: Some(dm.bob.user_id),
        }),
    );
    until("broken by the alarm", || async {
        kept_conversation(&dm).await.unwrap().state == State::Broken(kept::BrokenCause::Alarm)
    })
    .await;
    running
        .gateway
        .send(GatewayEvent::RecreateConversation {
            conversation_id: CONVERSATION,
        })
        .await
        .unwrap();
    running
        .gateway
        .send(GatewayEvent::Welcome(proto::WelcomeEvent {
            welcome_id: Uuid::from_u128(0xee).as_bytes().to_vec(),
            conversation_id: CONVERSATION.as_bytes().to_vec(),
            mls_welcome: vec![1; 32],
            joined_seq: 1,
        }))
        .await
        .unwrap();
    until("the Welcome dropped", || async {
        dm.alice
            .store
            .transaction(|transaction| kept::waiting_welcomes(transaction))
            .await
            .unwrap()
            .is_empty()
            && kept_conversation(&dm).await.unwrap().recreation_requested
    })
    .await;
    let kept_now = kept_conversation(&dm).await.unwrap();
    assert_eq!(kept_now.state, State::Broken(kept::BrokenCause::Alarm));
    let alarms = dm
        .alice
        .store
        .transaction(|transaction| kept::alarms(transaction, CONVERSATION))
        .await
        .unwrap();
    assert_eq!(alarms.len(), 1);
    assert_eq!(alarms[0].cause, kept::AlarmCause::UnknownProposal);
    assert_eq!(alarms[0].device, Some(bob));
    assert_eq!(alarms[0].user, Some(dm.bob.user_id));
    assert!(!alarms[0].lifted);
    stop(running.engine).await;
}

/// The conversation [`OTHER`] joined by its Welcome.
async fn welcome_kept(dm: &Dm) -> bool {
    other(dm)
        .await
        .is_some_and(|other| other.state == State::Joined)
}

/// Review of a19dd6d..a8b802d, 3: the reader of events concludes a barrier
/// once every event queued before its answer is written. A slow reader,
/// busy when the Welcome and the barrier's answer come: the Welcome first.
#[tokio::test(start_paused = true)]
async fn a_slow_reader_writes_the_welcome_before_the_barrier_concludes() {
    let dm = Dm::new().await;
    let instance = FakeInstance::of(&dm);
    *instance.conversations.lock().unwrap() = vec![dm.listed_other(OTHER).await];
    let running = start(&dm, &instance);
    *instance.gateway.lock().unwrap() = Some(running.gateway.clone());
    *instance.before_heartbeat.lock().unwrap() = vec![
        GatewayEvent::DeviceAdded(Uuid::from_u128(5)),
        welcome(&dm).await,
    ];
    *lock(&running.engine.shared.reader_delay) = Duration::from_secs(2);
    running.gateway.send(connected(9)).await.unwrap();
    until("joined by the Welcome", || async {
        welcome_kept(&dm).await
    })
    .await;
    tokio::time::sleep(Duration::from_secs(10)).await;
    assert_eq!(
        group_infos(&instance),
        0,
        "never resynced over a Welcome on its way"
    );
    stop(running.engine).await;
}

/// Review of a19dd6d..a8b802d, 3 and minor 6: the reader of events never
/// waits for the application. It takes nothing here: the Welcome after many
/// events is still kept before the barrier concludes; past the relay's
/// limit, the connection is replayed.
#[tokio::test(start_paused = true)]
async fn the_reader_never_waits_for_the_application() {
    let dm = Dm::new().await;
    let instance = FakeInstance::of(&dm);
    *instance.conversations.lock().unwrap() = vec![dm.listed_other(OTHER).await];
    let running = start(&dm, &instance);
    *instance.gateway.lock().unwrap() = Some(running.gateway.clone());
    let mut queued: Vec<GatewayEvent> = (0..300)
        .map(|n| GatewayEvent::DeviceAdded(Uuid::from_u128(n)))
        .collect();
    queued.push(welcome(&dm).await);
    *instance.before_heartbeat.lock().unwrap() = queued;
    running.gateway.send(connected(9)).await.unwrap();
    until("joined by the Welcome", || async {
        welcome_kept(&dm).await
    })
    .await;
    tokio::time::sleep(Duration::from_secs(10)).await;
    assert_eq!(group_infos(&instance), 0, "never resynced");
    assert_eq!(instance.replays.load(Ordering::Acquire), 0);
    for n in 0..1100 {
        running
            .gateway
            .send(GatewayEvent::DeviceAdded(Uuid::from_u128(1000 + n)))
            .await
            .unwrap();
    }
    until("replayed", || async {
        instance.replays.load(Ordering::Acquire) > 0
    })
    .await;
    stop(running.engine).await;
}

/// Review of a19dd6d..a8b802d, minor 4: Welcomes dropped from a full inbox
/// make the engine read the list again.
#[tokio::test(start_paused = true)]
async fn dropped_welcomes_make_the_list_read() {
    let dm = Dm::new().await;
    let instance = FakeInstance::of(&dm);
    let running = start(&dm, &instance);
    for n in 0..=kept::INBOX_LIMIT as u128 {
        running
            .gateway
            .send(GatewayEvent::Welcome(proto::WelcomeEvent {
                welcome_id: Uuid::from_u128(0x1_0000 + n).as_bytes().to_vec(),
                conversation_id: Uuid::from_u128(0x2_0000 + n).as_bytes().to_vec(),
                mls_welcome: vec![1; 8],
                joined_seq: 1,
            }))
            .await
            .unwrap();
    }
    until("the list read", || async {
        !instance.lists.lock().unwrap().is_empty()
    })
    .await;
    stop(running.engine).await;
}

/// Review of a19dd6d..a8b802d, 6: a creation that could not be made is
/// tried again when the other user becomes a friend again, and when the
/// user asks.
#[tokio::test(start_paused = true)]
async fn a_failed_creation_is_tried_again() {
    let dm = Dm::new().await;
    let mut failed = Conversation::new(CONVERSATION, State::NoGroup, NOW_MS - 7 * state::DAY_MS);
    failed.creations_refused = state::CREATIONS;
    let row = failed.clone();
    dm.alice
        .store
        .transaction(move |transaction| kept::put_conversation(transaction, &row, NOW_MS))
        .await
        .unwrap();
    let instance = FakeInstance::of(&dm);
    let mut listed = dm.listed().await;
    (listed.generation, listed.epoch, listed.joined) = (None, None, false);
    *instance.conversations.lock().unwrap() = vec![listed];
    let running = start(&dm, &instance);
    running.gateway.send(connected(9)).await.unwrap();
    until("the pass", || async { heartbeats(&instance) >= 1 }).await;
    tokio::time::sleep(Duration::from_secs(2)).await;
    assert!(kept_conversation(&dm).await.unwrap().creation_failed());
    running
        .gateway
        .send(GatewayEvent::FriendshipChanged {
            user_id: dm.bob.user_id,
            relation: crate::gateway::Relation::Friends,
        })
        .await
        .unwrap();
    until("created again", || async {
        kept_conversation(&dm).await.unwrap().state == State::Creating
    })
    .await;
    stop(running.engine).await;

    // Asked by the user.
    let row = failed.clone();
    dm.alice
        .store
        .transaction(move |transaction| kept::put_conversation(transaction, &row, NOW_MS))
        .await
        .unwrap();
    *instance.conversations.lock().unwrap() = vec![];
    let running = start(&dm, &instance);
    running.gateway.send(connected(9)).await.unwrap();
    until("the pass", || async { heartbeats(&instance) >= 2 }).await;
    running.engine.retry_creation(CONVERSATION);
    until("created again", || async {
        kept_conversation(&dm).await.unwrap().state == State::Creating
    })
    .await;
    stop(running.engine).await;
}

/// Review of a19dd6d..a8b802d, 4: a step that fails locally again and
/// again shows it, and holds no global transition behind it.
#[tokio::test(start_paused = true)]
async fn a_failing_step_shows_and_holds_no_global_transition() {
    let dm = Dm::new().await;
    let outside = Conversation::new(CONVERSATION, State::Outside, NOW_MS);
    dm.alice
        .store
        .transaction(move |transaction| kept::put_conversation(transaction, &outside, NOW_MS))
        .await
        .unwrap();
    fail_transitions_to(&dm, 6).await;
    let instance = FakeInstance::of(&dm);
    let running = start(&dm, &instance);
    running.gateway.send(connected(9)).await.unwrap();
    until("the pass", || async { heartbeats(&instance) >= 1 }).await;
    running
        .gateway
        .send(GatewayEvent::JoinConversation {
            conversation_id: CONVERSATION,
        })
        .await
        .unwrap();
    // Failed at 0, 1 and 3 seconds: shown.
    tokio::time::sleep(Duration::from_millis(3500)).await;
    assert!(running.engine.stalled(CONVERSATION));
    // Told to recreate, the engine reads the list (only the list starts a
    // recreation, review of the plan of 10c, I1): it asks for one.
    let mut needs = dm.listed().await;
    needs.needs_recreation = true;
    *instance.conversations.lock().unwrap() = vec![needs];
    running
        .gateway
        .send(GatewayEvent::RecreateConversation {
            conversation_id: CONVERSATION,
        })
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert_eq!(
        kept_conversation(&dm).await.unwrap().state,
        State::NeedsRecreation,
        "not held behind the failing step"
    );
    // The failing step, tried at 7 seconds, now changes nothing: no longer
    // shown.
    until("no longer stalled", || async {
        !running.engine.stalled(CONVERSATION)
    })
    .await;
    stop(running.engine).await;
}

/// Review of a19dd6d..a8b802d, minor 3: a pending commit lost to another
/// device's commit of its epoch is built again once the batch is read.
#[tokio::test(start_paused = true)]
async fn a_pending_commit_lost_to_another_is_built_again_after_the_batch() {
    let mut dm = Dm::new().await;
    joined(&dm).await;
    let (keys, epoch) = (dm.keys.clone(), dm.epoch().await);
    let mine = dm
        .alice
        .mls(move |provider, signer, _| {
            let mut group = Group::load(provider, super::testing::identity())?.unwrap();
            Ok(group.self_update(provider, signer, &keys)?)
        })
        .await
        .unwrap();
    let lost = tavern_crypto::token::hash(&mine.commit);
    dm.alice
        .store
        .transaction(move |transaction| {
            kept::keep_pending_commit(
                transaction,
                CONVERSATION,
                &kept::PendingCommit {
                    kind: kept::CommitKind::Member,
                    generation: 0,
                    epoch,
                    commit_hash: tavern_crypto::token::hash(&mine.commit),
                    commit: mine.commit,
                    welcome: None,
                    group_info: mine.group_info,
                    seq: None,
                    first_sent: None,
                },
                NOW_MS,
            )
        })
        .await
        .unwrap();
    dm.bob_updates().await;
    let instance = FakeInstance::of(&dm);
    *instance.conversations.lock().unwrap() = vec![dm.listed().await];
    let running = start(&dm, &instance);
    running.gateway.send(connected(9)).await.unwrap();
    until("built again at the new epoch", || async {
        dm.alice
            .store
            .transaction(|transaction| kept::pending_commit(transaction, CONVERSATION))
            .await
            .unwrap()
            .is_some_and(|pending| pending.epoch == epoch + 1 && pending.commit_hash != lost)
    })
    .await;
    assert_eq!(kept_conversation(&dm).await.unwrap().cursor, 2);
    stop(running.engine).await;
}

/// Review of a8b802d..da59e63, 1: the application takes nothing while
/// thousands of events come and the gateway connects again and again. The
/// queue is replaced by one reload and the connection replayed once; once
/// the application emptied the queue, the next overflow replays again.
#[tokio::test(start_paused = true)]
async fn an_application_behind_is_replayed_once() {
    let dm = Dm::new().await;
    let instance = FakeInstance::of(&dm);
    let mut running = start(&dm, &instance);
    for round in 0..5u128 {
        running.gateway.send(connected(9)).await.unwrap();
        for n in 0..1500u128 {
            running
                .gateway
                .send(GatewayEvent::DeviceAdded(Uuid::from_u128(
                    round * 10_000 + n,
                )))
                .await
                .unwrap();
        }
    }
    tokio::time::sleep(Duration::from_secs(5)).await;
    assert_eq!(instance.replays.load(Ordering::Acquire), 1);
    // The application catches up: one reload, never more than the limit.
    let mut received = Vec::new();
    while let Ok(Some(event)) =
        tokio::time::timeout(Duration::from_secs(1), running.events.recv()).await
    {
        received.push(event);
    }
    assert_eq!(
        received
            .iter()
            .filter(|event| **event == SyncEvent::Reload)
            .count(),
        1
    );
    assert!(received.len() <= RELAY_LIMIT + 260);
    // Behind again: replayed again.
    for n in 0..1500u128 {
        running
            .gateway
            .send(GatewayEvent::DeviceAdded(Uuid::from_u128(100_000 + n)))
            .await
            .unwrap();
    }
    tokio::time::sleep(Duration::from_secs(5)).await;
    assert_eq!(instance.replays.load(Ordering::Acquire), 2);
    stop(running.engine).await;
}

/// Review of a8b802d..da59e63, 1: a `Connected` never replays the
/// connection, even past the limit: it is what a reload stands for.
#[tokio::test(start_paused = true)]
async fn a_connection_never_replays() {
    let dm = Dm::new().await;
    let instance = FakeInstance::of(&dm);
    let mut running = start(&dm, &instance);
    for _ in 0..1400 {
        running.gateway.send(connected(9)).await.unwrap();
    }
    tokio::time::sleep(Duration::from_secs(5)).await;
    assert_eq!(instance.replays.load(Ordering::Acquire), 0);
    let mut reloads = 0;
    while let Ok(Some(event)) =
        tokio::time::timeout(Duration::from_secs(1), running.events.recv()).await
    {
        reloads += usize::from(event == SyncEvent::Reload);
    }
    assert_eq!(reloads, 1);
    stop(running.engine).await;
}

/// Review of a8b802d..da59e63, minor 1: `JoinConversation` while joined
/// reads first; while the reading stops short (never sent though
/// connected), the device does not leave, and it reads again later; once
/// the reading reaches the end, it joins again.
#[tokio::test(start_paused = true)]
async fn join_conversation_waits_for_the_reading_to_end() {
    let dm = Dm::new().await;
    joined(&dm).await;
    let instance = FakeInstance::of(&dm);
    *instance.conversations.lock().unwrap() = vec![dm.listed().await];
    let running = start(&dm, &instance);
    running.gateway.send(connected(9)).await.unwrap();
    until("the pass read", || async {
        !instance.sent(is_fetch).is_empty()
    })
    .await;
    tokio::time::sleep(Duration::from_secs(2)).await;
    instance
        .fetch_errors
        .lock()
        .unwrap()
        .extend([RequestError::NotSent, RequestError::TimedOut]);
    let fetches = instance.sent(is_fetch).len();
    running
        .gateway
        .send(GatewayEvent::JoinConversation {
            conversation_id: CONVERSATION,
        })
        .await
        .unwrap();
    until("read once", || async {
        instance.sent(is_fetch).len() > fetches
    })
    .await;
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert_eq!(kept_conversation(&dm).await.unwrap().state, State::Joined);
    assert_eq!(group_infos(&instance), 0, "not left before the end");
    until("joining once read to the end", || async {
        group_infos(&instance) > 0
    })
    .await;
    assert!(instance.sent(is_fetch).len() >= fetches + 3);
    stop(running.engine).await;
}

/// Review of a8b802d..da59e63, minor 2: an unreadable Welcome, come with the
/// barrier to a conversation awaiting one, is dropped and the device
/// resyncs; it never waits forever.
#[tokio::test(start_paused = true)]
async fn an_unreadable_welcome_awaited_resyncs() {
    let dm = Dm::new().await;
    let mut awaiting = Conversation::new(OTHER, State::AwaitingWelcome, NOW_MS);
    awaiting.generation = 0;
    dm.alice
        .store
        .transaction(move |transaction| kept::put_conversation(transaction, &awaiting, NOW_MS))
        .await
        .unwrap();
    let instance = FakeInstance::of(&dm);
    *instance.conversations.lock().unwrap() = vec![dm.listed_other(OTHER).await];
    let running = start(&dm, &instance);
    // The reader busy when the Welcome and the barrier's answer come: the
    // barrier concludes while the Welcome still waits in the inbox, before
    // the actor drops it (the order the review found).
    *lock(&running.engine.shared.reader_delay) = Duration::from_secs(2);
    *instance.gateway.lock().unwrap() = Some(running.gateway.clone());
    *instance.before_heartbeat.lock().unwrap() = vec![GatewayEvent::Welcome(proto::WelcomeEvent {
        welcome_id: Uuid::from_u128(0xef).as_bytes().to_vec(),
        conversation_id: OTHER.as_bytes().to_vec(),
        mls_welcome: vec![0x42; 64],
        joined_seq: 1,
    })];
    running.gateway.send(connected(9)).await.unwrap();
    until("resyncing", || async {
        other(&dm)
            .await
            .is_some_and(|other| other.state != State::AwaitingWelcome)
    })
    .await;
    assert!(!welcome_kept(&dm).await);
    stop(running.engine).await;
}

/// Review of a8b802d..da59e63, minor 5: a commit accepted without a state of
/// the group to merge it into resyncs (`NoState`), never fails locally
/// again and again.
#[tokio::test(start_paused = true)]
async fn an_accepted_commit_without_a_group_resyncs() {
    let dm = Dm::new().await;
    let mut resyncing = Conversation::new(OTHER, State::Resyncing, NOW_MS);
    resyncing.cursor = 3;
    let (before, step) = dm
        .alice
        .store
        .transaction(move |transaction| {
            kept::put_conversation(transaction, &resyncing, NOW_MS)?;
            kept::keep_pending_commit(
                transaction,
                OTHER,
                &kept::PendingCommit {
                    kind: kept::CommitKind::Resync,
                    generation: 0,
                    epoch: 4,
                    commit: vec![1; 16],
                    commit_hash: [1; 32],
                    welcome: None,
                    group_info: vec![2; 16],
                    seq: None,
                    first_sent: None,
                },
                NOW_MS,
            )?;
            let transitioned = transition(
                transaction,
                OTHER,
                Trigger::CommitAnswered(state::Answer::Accepted { seq: 9 }),
                Known {
                    minor: 9,
                    instance_generation: 0,
                },
                NOW_MS,
            )?;
            assert!(kept::pending_commit(transaction, OTHER)?.is_none());
            Ok::<_, Failure>(transitioned)
        })
        .await
        .unwrap();
    assert_eq!(before.state, State::Resyncing);
    assert_eq!(step.conversation.state, State::Resyncing);
    assert!(
        step.actions
            .contains(&Action::ExternalCommit(kept::CommitKind::Resync))
    );
    assert_eq!(kept_other_state(&dm).await, Some(State::Resyncing));
}

async fn kept_other_state(dm: &Dm) -> Option<State> {
    other(dm).await.map(|other| other.state)
}

/// Final review of 10b, minor 5: a replay the gateway does not take (its
/// queue of commands full) is asked again at the next overflow.
#[tokio::test(start_paused = true)]
async fn a_replay_not_taken_is_asked_again() {
    let dm = Dm::new().await;
    let instance = FakeInstance::of(&dm);
    instance.replays_refused.store(true, Ordering::Release);
    let running = start(&dm, &instance);
    for n in 0..1500u128 {
        running
            .gateway
            .send(GatewayEvent::DeviceAdded(Uuid::from_u128(n)))
            .await
            .unwrap();
    }
    tokio::time::sleep(Duration::from_secs(5)).await;
    assert_eq!(instance.replays.load(Ordering::Acquire), 0);
    instance.replays_refused.store(false, Ordering::Release);
    for n in 0..1500u128 {
        running
            .gateway
            .send(GatewayEvent::DeviceAdded(Uuid::from_u128(10_000 + n)))
            .await
            .unwrap();
    }
    tokio::time::sleep(Duration::from_secs(5)).await;
    assert_eq!(instance.replays.load(Ordering::Acquire), 1);
    stop(running.engine).await;
}

/// Final review of 10b: Welcomes dropped at a connection. The barrier is not
/// concluded (no resync of a conversation awaiting one); once the Welcomes
/// kept are acknowledged, the connection is replayed once.
#[tokio::test(start_paused = true)]
async fn missed_welcomes_hold_the_barrier_and_replay_once() {
    let dm = Dm::new().await;
    let mut awaiting = Conversation::new(OTHER, State::AwaitingWelcome, NOW_MS);
    awaiting.generation = 0;
    dm.alice
        .store
        .transaction(move |transaction| kept::put_conversation(transaction, &awaiting, NOW_MS))
        .await
        .unwrap();
    let instance = FakeInstance::of(&dm);
    *instance.conversations.lock().unwrap() = vec![dm.listed_other(OTHER).await];
    let running = start(&dm, &instance);
    *instance.gateway.lock().unwrap() = Some(running.gateway.clone());
    // One Welcome kept (of another conversation), the others dropped, all
    // before the barrier's answer; the drop known at once, its signal
    // later.
    instance.welcomes_dropped.store(true, Ordering::Release);
    *instance.before_heartbeat.lock().unwrap() = vec![
        GatewayEvent::Welcome(proto::WelcomeEvent {
            welcome_id: Uuid::from_u128(0xe1).as_bytes().to_vec(),
            conversation_id: Uuid::from_u128(0xe2).as_bytes().to_vec(),
            mls_welcome: vec![0x42; 8],
            joined_seq: 1,
        }),
        GatewayEvent::WelcomesMissed,
    ];
    running.gateway.send(connected(9)).await.unwrap();
    until("acknowledged", || async {
        !instance
            .sent(|payload| matches!(payload, ClientPayload::AckWelcome(_)))
            .is_empty()
    })
    .await;
    until("replayed", || async {
        instance.replays.load(Ordering::Acquire) == 1
    })
    .await;
    tokio::time::sleep(Duration::from_secs(30)).await;
    assert_eq!(instance.replays.load(Ordering::Acquire), 1, "once");
    assert_eq!(group_infos(&instance), 0, "the barrier never concluded");
    assert_eq!(other(&dm).await.unwrap().state, State::AwaitingWelcome);
    stop(running.engine).await;
}

/// Final review of 10b, minor 1: a reading waiting for its next try does not
/// swallow the reading that `JoinConversation` asks for: both are tried
/// again, and the device leaves once its reading reaches the end.
#[tokio::test(start_paused = true)]
async fn join_conversation_is_not_lost_behind_a_reading_that_waits() {
    let dm = Dm::new().await;
    joined(&dm).await;
    let instance = FakeInstance::of(&dm);
    *instance.conversations.lock().unwrap() = vec![dm.listed().await];
    let running = start(&dm, &instance);
    running.gateway.send(connected(9)).await.unwrap();
    until("the pass read", || async {
        !instance.sent(is_fetch).is_empty()
    })
    .await;
    tokio::time::sleep(Duration::from_secs(2)).await;
    instance.fetch_errors.lock().unwrap().extend([
        RequestError::NotSent,
        RequestError::NotSent,
        RequestError::NotSent,
    ]);
    // A plain reading stops short and waits for its next try...
    running
        .gateway
        .send(GatewayEvent::EventsMissed)
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(100)).await;
    // ...then `JoinConversation` asks for its own.
    running
        .gateway
        .send(GatewayEvent::JoinConversation {
            conversation_id: CONVERSATION,
        })
        .await
        .unwrap();
    until("joining", || async { group_infos(&instance) > 0 }).await;
    stop(running.engine).await;
}

/// Final review of 10b, minor 2: under gateway minor 9, a Welcome waits in
/// the inbox (no `joined_seq` to start from); the instance updated, it is
/// joined.
#[tokio::test(start_paused = true)]
async fn a_welcome_waits_for_an_instance_up_to_date() {
    let dm = Dm::new().await;
    let instance = FakeInstance::of(&dm);
    *instance.conversations.lock().unwrap() = vec![dm.listed_other(OTHER).await];
    let running = start(&dm, &instance);
    running.gateway.send(connected(8)).await.unwrap();
    running.gateway.send(welcome(&dm).await).await.unwrap();
    tokio::time::sleep(Duration::from_secs(30)).await;
    assert!(!welcome_kept(&dm).await, "not joined under minor 9");
    let waiting = dm
        .alice
        .store
        .transaction(|transaction| kept::waiting_welcomes(transaction))
        .await
        .unwrap();
    assert_eq!(waiting.len(), 1, "kept in the inbox");
    running.gateway.send(connected(9)).await.unwrap();
    until("joined", || async { welcome_kept(&dm).await }).await;
    stop(running.engine).await;
}

/// Review of 361a116..463d1e0, minor 1: a try of a commit while another
/// waits is never dropped. The wait hands over `Flush`, which does both;
/// the same input stays itself, and a reading keeps its own.
#[tokio::test(start_paused = true)]
async fn a_try_while_another_waits_hands_over_flush() {
    let dm = Dm::new().await;
    let instance = FakeInstance::of(&dm);
    let running = start(&dm, &instance);
    let shared = &running.engine.shared;
    let waiting = |kind| {
        lock(&shared.waits)
            .get(&(CONVERSATION, kind))
            .map(Input::name)
    };
    shared.retry(CONVERSATION, Retry::Commit, Input::Build);
    shared.retry(CONVERSATION, Retry::Commit, Input::Build);
    assert_eq!(waiting(Retry::Commit), Some("build"));
    shared.retry(CONVERSATION, Retry::Commit, Input::JoinByWelcome);
    assert_eq!(waiting(Retry::Commit), Some("flush"));
    shared.retry(CONVERSATION, Retry::ReadOld, Input::Read);
    shared.retry(CONVERSATION, Retry::ReadOld, Input::Flush);
    assert_eq!(waiting(Retry::ReadOld), Some("read"));
    // Each wait hands its input over once.
    tokio::time::sleep(Duration::from_secs(3)).await;
    assert_eq!(waiting(Retry::Commit), None);
    stop(running.engine).await;
}

/// Manual check of task 12: a DM becomes read only as soon as the
/// friendship ends, on the side that ends it as on the other, before
/// anything is sent there: the engine reads the list again on every change
/// of the friendship, not only on a new one.
#[tokio::test(start_paused = true)]
async fn a_friendship_ended_makes_the_dm_read_only_at_once() {
    for relation in [
        crate::gateway::Relation::None,
        crate::gateway::Relation::Blocked,
    ] {
        let dm = Dm::new().await;
        joined(&dm).await;
        let instance = FakeInstance::of(&dm);
        *instance.conversations.lock().unwrap() = vec![dm.listed().await];
        let running = start(&dm, &instance);
        running.gateway.send(connected(9)).await.unwrap();
        until("the pass", || async { heartbeats(&instance) >= 1 }).await;
        assert!(!kept_conversation(&dm).await.unwrap().read_only);

        // The instance lists the DM read only once the friendship ended.
        instance.conversations.lock().unwrap()[0].read_only = true;
        running
            .gateway
            .send(GatewayEvent::FriendshipChanged {
                user_id: dm.bob.user_id,
                relation,
            })
            .await
            .unwrap();
        until("read only", || async {
            kept_conversation(&dm).await.unwrap().read_only
        })
        .await;
        // The window is told, to read the conversation again.
        let mut running = running;
        let mut told = false;
        while let Ok(event) = running.events.try_recv() {
            told |= event == SyncEvent::Conversation(CONVERSATION);
        }
        assert!(told, "the conversation's event after {relation:?}");
        stop(running.engine).await;
    }
}
