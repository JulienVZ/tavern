// SPDX-License-Identifier: AGPL-3.0-or-later

//! A restored backup end to end (ADR 0019, task 10c): real clients against
//! the real server, the database replaced by a copy taken earlier and the
//! next instance generation recorded, as `restore.sh` does, then the
//! server's start-up. Each test has a database of its own
//! ([`tavern_e2e_tests::OwnDatabase`], dropped even on failure): a restore revokes every session
//! and raises the instance generation, which the other tests, sharing the
//! test database, would see.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "tests panic on failure"
)]

use std::time::Duration;

use tavern_client_core::{ConversationState, CrashPoint, GenerationCause, MessageContent};
use tavern_e2e_tests::messaging::{
    Person, Running, befriend, dm, person, settled, sign_in, start, until,
};
use tavern_e2e_tests::{OwnDatabase, Server, copy_database, restore_database};
use tavern_server::restore::Start;
use uuid::Uuid;

const LIMIT: Duration = Duration::from_secs(180);

/// `person` signs in again on the same computer (the restore revoked every
/// session): the same device, its store.
async fn again(person: Person) -> Person {
    person.client.forget_session().unwrap();
    let client = sign_in(&person.computer, &person.handle).await;
    Person { client, ..person }
}

/// The KeyPackages of `device` on the server: each one's bytes, and
/// whether it is the last resort.
async fn packages(server: &Server, device: Uuid) -> Vec<(Vec<u8>, bool)> {
    sqlx::query_as("SELECT key_package, last_resort FROM key_packages WHERE device_id = $1")
        .bind(device)
        .fetch_all(&server.state.db)
        .await
        .unwrap()
}

/// The DM that continues `conversation` on `running`'s device, if any.
async fn continued_by(running: &Running, conversation: Uuid) -> Option<Uuid> {
    running
        .sync
        .conversation(conversation)
        .await
        .unwrap()
        .and_then(|view| view.continued_by)
}

/// The generation lines of `conversation` on `running`'s device.
async fn lines(running: &Running, conversation: Uuid) -> Vec<MessageContent> {
    running
        .sync
        .messages(conversation, None, 10_000)
        .await
        .unwrap()
        .into_iter()
        .map(|row| row.content)
        .filter(|content| matches!(content, MessageContent::Generation { .. }))
        .collect()
}

/// Plan v2 of 10c, test 7: Alice and Carol's DM, created before the
/// backup; Alice and Bob's, created after it, with a message of Bob's kept
/// and never sent. The backup restored: every session revoked, each signs
/// in again. Alice and Carol's DM is recreated at the restore's generation
/// (`g << 16`), with a line on each side that carries the backup's date,
/// and no gap of 2^32 numbers. Alice and Bob's, which the restored instance
/// no longer has, is created again by Alice while Bob is away; Bob, back
/// later (his Welcome replayed at his connection, review of
/// 361a116..c5b2ee7, I1), links it as its continuation too, and his message
/// is moved there, encrypted again and sent; messages go on in both. None
/// of Alice's KeyPackages sent before the restore (before the backup or
/// after it) is sent again, and her last resort is replaced.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL"]
async fn a_restored_backup_end_to_end() {
    let own = OwnDatabase::new().await;
    let url = own.0.clone();
    let mut server = Server::spawn_on(&url).await;
    let (alice, bob, carol) = (
        person(&server, "al").await,
        person(&server, "bo").await,
        person(&server, "ca").await,
    );
    befriend(&alice, &bob).await;
    befriend(&alice, &carol).await;

    // Before the backup: Alice and Carol's DM; Bob's KeyPackages on the
    // instance (his last resort is what the restored instance keeps).
    let (alice_sync, carol_sync) = (start(&alice).await, start(&carol).await);
    start(&bob).await.stop().await;
    let kept = dm(&alice_sync, &carol).await;
    alice_sync.reaches(kept, ConversationState::Joined).await;
    carol_sync.reaches(kept, ConversationState::Joined).await;
    settled(&alice_sync, &carol_sync, kept).await;
    let mut sent_before = packages(&server, alice.device_id()).await;
    alice_sync.stop().await;
    carol_sync.stop().await;
    server.shut_down().await;
    let backup = OwnDatabase(copy_database(&url).await);
    assert!(matches!(server.restart_on(&url).await, Start::Unchanged));

    // After it: Alice and Bob's DM, and a message of Bob's kept, not sent.
    let (alice_sync, bob_sync) = (start(&alice).await, start(&bob).await);
    let lost = dm(&alice_sync, &bob).await;
    alice_sync.reaches(lost, ConversationState::Joined).await;
    bob_sync.reaches(lost, ConversationState::Joined).await;
    settled(&alice_sync, &bob_sync, lost).await;
    bob_sync.sync.crash_at(CrashPoint::MessageKept);
    bob_sync
        .sync
        .send_text(lost, "kept by Bob, never sent")
        .await
        .unwrap();
    tokio::time::timeout(LIMIT, bob_sync.sync.crashed())
        .await
        .unwrap();
    sent_before.extend(packages(&server, alice.device_id()).await);
    alice_sync.stop().await;
    bob_sync.stop().await;
    server.shut_down().await;

    // The backup restored.
    let taken_at_ms = u64::try_from(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_millis(),
    )
    .unwrap()
        - 3_600_000;
    restore_database(&url, &backup.0, taken_at_ms).await;
    drop(backup);
    let Start::Restored(handled) = server.restart_on(&url).await else {
        panic!("the restore was not handled");
    };
    let generation = u64::try_from(handled.generation).unwrap();
    let date = handled
        .backup_taken_at_ms
        .map(|at| u64::try_from(at).unwrap());
    assert!(date.is_some());
    // Alice and Carol first; Bob away.
    let (alice, carol) = (again(alice).await, again(carol).await);
    let (alice_sync, carol_sync) = (start(&alice).await, start(&carol).await);

    // Alice and Carol's DM, recreated at the restore's generation.
    for running in [&alice_sync, &carol_sync] {
        until("recreated, its line", LIMIT, || async {
            lines(running, kept)
                .await
                .contains(&MessageContent::Generation {
                    generation: generation << 16,
                    cause: Some(GenerationCause::Restore),
                    backup_taken_at_ms: date,
                })
        })
        .await;
        running.reaches(kept, ConversationState::Joined).await;
        assert!(
            running
                .gaps(kept)
                .await
                .iter()
                .all(|(first, last)| last - first < 1 << 32),
            "no gap of 2^32 numbers"
        );
    }
    alice_sync
        .sync
        .send_text(kept, "after the restore")
        .await
        .unwrap();
    carol_sync.reads(kept, "after the restore").await;

    // Alice and Bob's DM, created again by Alice while Bob is away.
    until("continued by Alice", LIMIT, || async {
        continued_by(&alice_sync, lost).await.is_some()
    })
    .await;
    let next = continued_by(&alice_sync, lost).await.unwrap();
    assert_ne!(next, lost);
    alice_sync.reaches(next, ConversationState::Joined).await;
    // Bob back: the same continuation, his message moved there and sent.
    let bob = again(bob).await;
    let bob_sync = start(&bob).await;
    until("continued by Bob", LIMIT, || async {
        continued_by(&bob_sync, lost).await == Some(next)
    })
    .await;
    bob_sync.reaches(next, ConversationState::Joined).await;
    alice_sync.reads(next, "kept by Bob, never sent").await;
    alice_sync
        .sync
        .send_text(next, "in the continuation")
        .await
        .unwrap();
    bob_sync.reads(next, "in the continuation").await;
    assert_eq!(
        alice_sync
            .sync
            .conversation(next)
            .await
            .unwrap()
            .unwrap()
            .continuation_of,
        Some(lost)
    );

    // KeyPackages (20 uploaded again once she started, some claimed since):
    // none sent before the restore sent again, the last resort replaced.
    let after = packages(&server, alice.device_id()).await;
    assert!(
        after
            .iter()
            .all(|(package, _)| sent_before.iter().all(|(old, _)| old != package)),
        "none of before sent again"
    );
    assert!(after.iter().any(|(_, last_resort)| *last_resort));

    alice_sync.stop().await;
    bob_sync.stop().await;
    carol_sync.stop().await;
    server.shut_down().await;
}
