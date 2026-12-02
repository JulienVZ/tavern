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

fn connected(minor: u32) -> GatewayEvent {
    GatewayEvent::Connected {
        new_devices: Vec::new(),
        security_notices: Vec::new(),
        instance_generation: 0,
        key_packages_remaining: 20,
        server_time_ms: NOW_MS,
        protocol_minor: minor,
        message_retention_days: 30,
    }
}

/// Alice's conversation, joined at the creation (number 1).
async fn joined(dm: &Dm) {
    let mut conversation = Conversation::new(CONVERSATION, State::Joined, NOW_MS);
    conversation.cursor = 1;
    conversation.acked_seq = 1;
    dm.alice
        .store
        .transaction(move |transaction| kept::put_conversation(transaction, &conversation, NOW_MS))
        .await
        .unwrap();
}

struct Running {
    engine: Engine<FakeInstance>,
    instance: Arc<FakeInstance>,
    gateway: mpsc::Sender<GatewayEvent>,
    events: mpsc::Receiver<EngineEvent>,
}

fn start(dm: &Dm, instance: &Arc<FakeInstance>) -> Running {
    let (gateway, gateway_events) = mpsc::channel(1024);
    let (engine, events) = Engine::start(
        dm.alice.store.clone(),
        Arc::clone(instance),
        dm.alice.device_id,
        gateway_events,
        now,
    );
    Running {
        engine,
        instance: Arc::clone(instance),
        gateway,
        events,
    }
}

async fn kept_conversation(dm: &Dm) -> Option<Conversation> {
    dm.alice
        .store
        .transaction(|transaction| kept::conversation(transaction, CONVERSATION))
        .await
        .unwrap()
}

/// Waits (in simulated time) until `done` holds.
async fn until<F, Fut>(what: &str, mut done: F)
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

async fn texts(dm: &Dm) -> Vec<(u64, Vec<u8>)> {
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
async fn stop(engine: Engine<FakeInstance>) {
    tokio::time::timeout(Duration::from_secs(60), engine.stop())
        .await
        .expect("the engine stops, its tasks ended");
}

fn is_fetch(payload: &ClientPayload) -> bool {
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
        *instance.conversations.lock().unwrap() = vec![dm.listed().await];
        let running = start(&dm, &instance);
        if with_welcome {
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
        }
        running.gateway.send(connected(9)).await.unwrap();
        until("past the barrier", || async {
            !instance
                .sent(|payload| matches!(payload, ClientPayload::Heartbeat(_)))
                .is_empty()
                && kept_conversation(&dm).await.is_some()
        })
        .await;
        let expected = if with_welcome {
            State::AwaitingWelcome
        } else {
            State::Resyncing
        };
        until("the barrier's outcome", || async {
            kept_conversation(&dm).await.unwrap().state == expected
        })
        .await;
        stop(running.engine).await;
    }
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
    for (i, start) in times.iter().enumerate() {
        let within = times[i..]
            .iter()
            .take_while(|at| **at < *start + pace::WINDOW)
            .count();
        assert!(within <= pace::REQUESTS, "{within} requests in a window");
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
        EngineEvent::Gateway(GatewayEvent::DeviceAdded(Uuid::from_u128(5)))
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
        EngineEvent::Gateway(GatewayEvent::SessionEnded(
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
