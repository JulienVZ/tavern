// SPDX-License-Identifier: AGPL-3.0-or-later

//! Restored backups (ADR 0019, task 10c, commit 4), against a fake
//! instance: a DM the restored instance no longer has, created again and
//! linked to its continuation; refused between users no longer friends,
//! then made once friends again; only logged without a restore.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "tests panic on failure"
)]

use std::sync::Arc;
use std::time::Duration;

use tavern_protocol::rest;

use super::engine_tests::{Running, connected, joined, start, stop, until};
use super::testing::{CONVERSATION, Dm, FakeInstance, NOW_MS};
use super::*;
use crate::local::sync as kept;

/// The DM of the same pair the restored instance creates again.
const NEXT: Uuid = Uuid::from_u128(0x0000_0000_0000_7000_8000_0000_0000_0e17);

/// Alice's DM with Bob, kept on her device; the restored instance lists
/// nothing (the DM was created after the backup), and gives `NEXT` when
/// asked for their DM. `restored`: a restore handled, its missing DMs to
/// create again.
async fn missing_dm(dm: &Dm, restored: bool, refused: bool) -> (Running, Arc<FakeInstance>) {
    joined(dm).await;
    let bob = dm.bob.user_id;
    dm.alice
        .store
        .transaction(move |transaction| {
            kept::put_dm_peer(transaction, CONVERSATION, bob)?;
            kept::queue_message(transaction, CONVERSATION, Uuid::new_v4(), b"later", NOW_MS)?;
            if restored {
                transaction
                    .execute(
                        "INSERT INTO client_state (name, value) VALUES (?1, 65536)",
                        [kept::MISSING_DMS_DUE],
                    )
                    .map_err(|error| crate::local::LocalStoreError::Database(error.to_string()))?;
            }
            Ok::<_, crate::local::LocalStoreError>(())
        })
        .await
        .unwrap();
    let instance = FakeInstance::of(dm);
    let mut next = dm.listed().await;
    next.conversation_id = NEXT;
    (next.generation, next.epoch, next.last_seq, next.joined) = (None, None, 0, false);
    *instance.created_dm.lock().unwrap() = Some(next);
    if refused {
        instance
            .create_dm_errors
            .lock()
            .unwrap()
            .push_back(ClientError::Api {
                code: rest::ErrorCode::NotFriends,
                retry_after_ms: None,
            });
    }
    let running = start(dm, &instance);
    *instance.gateway.lock().unwrap() = Some(running.gateway.clone());
    running.gateway.send(connected(9)).await.unwrap();
    (running, instance)
}

async fn continued_by(dm: &Dm) -> Option<Uuid> {
    dm.alice
        .store
        .transaction(|transaction| kept::continued_by(transaction, CONVERSATION))
        .await
        .unwrap()
}

/// L: after a restore, the missing DM is created again at this device's
/// turn, once; linked to its continuation, its message still to send moved
/// there (M4); and what is sent in it afterwards goes there too.
#[tokio::test(start_paused = true)]
async fn a_missing_dm_is_created_again_and_linked() {
    let dm = Dm::new().await;
    let (running, instance) = missing_dm(&dm, true, false).await;
    until("linked", || async { continued_by(&dm).await == Some(NEXT) }).await;
    assert_eq!(
        instance
            .dms_created
            .lock()
            .unwrap()
            .iter()
            .map(|(_, user)| *user)
            .collect::<Vec<_>>(),
        [dm.bob.user_id]
    );
    running
        .engine
        .send_text(CONVERSATION, b"after".to_vec())
        .await
        .unwrap();
    let (_, moved, _) = running.engine.conversation(NEXT).await.unwrap().unwrap();
    assert_eq!(
        moved
            .iter()
            .map(|entry| entry.body.clone())
            .collect::<Vec<_>>(),
        [b"later".to_vec(), b"after".to_vec()]
    );
    let (_, left, continued) = running
        .engine
        .conversation(CONVERSATION)
        .await
        .unwrap()
        .unwrap();
    assert!(left.is_empty());
    assert_eq!(continued, Some(NEXT));
    // Listed from now on: done, never asked for again.
    tokio::time::sleep(Duration::from_secs(120)).await;
    running
        .gateway
        .send(GatewayEvent::ConversationCreated {
            conversation_id: NEXT,
            members: vec![dm.alice.user_id, dm.bob.user_id],
        })
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_secs(5)).await;
    assert_eq!(instance.dms_created.lock().unwrap().len(), 1);
    stop(running.engine).await;
}

/// Minor 4: refused `NOT_FRIENDS`, never asked for again in a loop; friends
/// again, created and linked.
#[tokio::test(start_paused = true)]
async fn a_missing_dm_refused_waits_for_the_friendship() {
    let dm = Dm::new().await;
    let (running, instance) = missing_dm(&dm, true, true).await;
    tokio::time::sleep(Duration::from_secs(600)).await;
    // A connection again: its pass reads the list, the DM still missing.
    running.gateway.send(connected(9)).await.unwrap();
    tokio::time::sleep(Duration::from_secs(60)).await;
    assert!(instance.lists.lock().unwrap().len() >= 2, "read again");
    assert_eq!(instance.dms_created.lock().unwrap().len(), 1, "once");
    assert_eq!(continued_by(&dm).await, None);
    running
        .gateway
        .send(GatewayEvent::FriendshipChanged {
            user_id: dm.bob.user_id,
            relation: crate::gateway::Relation::Friends,
        })
        .await
        .unwrap();
    until("linked", || async { continued_by(&dm).await == Some(NEXT) }).await;
    stop(running.engine).await;
}

/// Without a restore, a DM missing from the list is only logged: never
/// created again.
#[tokio::test(start_paused = true)]
async fn a_missing_dm_without_a_restore_is_left_alone() {
    let dm = Dm::new().await;
    let (running, instance) = missing_dm(&dm, false, false).await;
    tokio::time::sleep(Duration::from_secs(120)).await;
    assert!(instance.dms_created.lock().unwrap().is_empty());
    assert_eq!(continued_by(&dm).await, None);
    stop(running.engine).await;
}

/// L on the pair's other devices: the list shows the DM created again,
/// unknown here, while the earlier one is missing: linked as its row is
/// made, with or without a restore handled here, and nothing created.
#[tokio::test(start_paused = true)]
async fn the_dm_of_the_pair_listed_is_linked() {
    let dm = Dm::new().await;
    joined(&dm).await;
    let bob = dm.bob.user_id;
    dm.alice
        .store
        .transaction(move |transaction| kept::put_dm_peer(transaction, CONVERSATION, bob))
        .await
        .unwrap();
    let instance = FakeInstance::of(&dm);
    let mut next = dm.listed().await;
    next.conversation_id = NEXT;
    (next.generation, next.epoch, next.last_seq, next.joined) = (None, None, 0, false);
    *instance.conversations.lock().unwrap() = vec![next];
    let running = start(&dm, &instance);
    *instance.gateway.lock().unwrap() = Some(running.gateway.clone());
    running.gateway.send(connected(9)).await.unwrap();
    until("linked", || async { continued_by(&dm).await == Some(NEXT) }).await;
    let (kept, _, _) = running.engine.conversation(NEXT).await.unwrap().unwrap();
    assert_eq!(kept.continuation_of, Some(CONVERSATION));
    assert!(instance.dms_created.lock().unwrap().is_empty());
    stop(running.engine).await;
}

/// Review of 361a116..c5b2ee7, I1 (the reviewer's probe): a device of the
/// pair back after the DM was created again. The list takes 5 s; the
/// continuation's Welcome comes right after `Connected`, and makes its row
/// first. Still linked, its message moved, and one `POST` in all, however
/// many times the list is read after.
#[tokio::test(start_paused = true)]
async fn a_continuation_whose_welcome_comes_first_is_linked() {
    let dm = Dm::new().await;
    joined(&dm).await;
    let bob = dm.bob.user_id;
    dm.alice
        .store
        .transaction(move |transaction| {
            kept::put_dm_peer(transaction, CONVERSATION, bob)?;
            kept::queue_message(transaction, CONVERSATION, Uuid::new_v4(), b"later", NOW_MS)?;
            transaction
                .execute(
                    "INSERT INTO client_state (name, value) VALUES (?1, 65536)",
                    [kept::MISSING_DMS_DUE],
                )
                .map_err(|error| crate::local::LocalStoreError::Database(error.to_string()))?;
            Ok::<_, crate::local::LocalStoreError>(())
        })
        .await
        .unwrap();
    let welcome = dm.welcome_from_bob_at(NEXT, 0, true).await;
    let instance = FakeInstance::of(&dm);
    let mut next = dm.listed_other(NEXT).await;
    next.joined = true;
    *instance.created_dm.lock().unwrap() = Some(next);
    *instance.list_delay.lock().unwrap() = Duration::from_secs(5);
    let running = start(&dm, &instance);
    *instance.gateway.lock().unwrap() = Some(running.gateway.clone());
    running.gateway.send(connected(9)).await.unwrap();
    running
        .gateway
        .send(GatewayEvent::Welcome(
            tavern_protocol::gateway::v1::WelcomeEvent {
                welcome_id: Uuid::new_v4().as_bytes().to_vec(),
                conversation_id: NEXT.as_bytes().to_vec(),
                mls_welcome: welcome,
                joined_seq: 1,
            },
        ))
        .await
        .unwrap();
    until("linked", || async { continued_by(&dm).await == Some(NEXT) }).await;
    let (_, moved, _) = running.engine.conversation(NEXT).await.unwrap().unwrap();
    assert_eq!(
        moved
            .iter()
            .map(|entry| entry.body.clone())
            .collect::<Vec<_>>(),
        [b"later".to_vec()]
    );
    // Lists read again (a connection, a DM created): never a POST again.
    running.gateway.send(connected(9)).await.unwrap();
    tokio::time::sleep(Duration::from_secs(120)).await;
    assert!(instance.lists.lock().unwrap().len() >= 2);
    assert_eq!(instance.dms_created.lock().unwrap().len(), 1, "one POST");
    stop(running.engine).await;
}

/// Review of 361a116..c5b2ee7, I1: the list shows a DM of the pair that
/// cannot continue the missing one (it continues another already): the
/// missing DM is never created again, a restore handled or not.
#[tokio::test]
async fn a_pair_listed_is_never_created_again() {
    let dm = Dm::new().await;
    let (older, listed) = (
        Uuid::from_u128(0x0000_0000_0000_7000_8000_0000_0000_0e01),
        Uuid::from_u128(0x0000_0000_0000_7000_8000_0000_0000_0e02),
    );
    let bob = dm.bob.user_id;
    let missing = dm
        .alice
        .store
        .transaction(move |transaction| {
            kept::put_conversation(
                transaction,
                &kept::Conversation::new(CONVERSATION, kept::State::Joined, NOW_MS),
                NOW_MS,
            )?;
            kept::put_dm_peer(transaction, CONVERSATION, bob)?;
            let mut continuing = kept::Conversation::new(listed, kept::State::Joined, NOW_MS);
            continuing.continuation_of = Some(older);
            kept::put_conversation(transaction, &continuing, NOW_MS)?;
            transaction
                .execute(
                    "INSERT INTO client_state (name, value) VALUES (?1, 65536)",
                    [kept::MISSING_DMS_DUE],
                )
                .map_err(|error| crate::local::LocalStoreError::Database(error.to_string()))?;
            link_dms(transaction, &[(listed, Some(bob))], NOW_MS)
        })
        .await
        .unwrap();
    assert_eq!(missing, Some(Vec::new()));
}
