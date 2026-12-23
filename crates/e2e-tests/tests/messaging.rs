// SPDX-License-Identifier: AGPL-3.0-or-later

//! Messaging end to end (ADR 0019, task 10b, commit 6b): two real clients,
//! each driven by its sync engine, against the real server on PostgreSQL.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "tests panic on failure"
)]

use std::io::Write as _;
use std::sync::Arc;
use std::time::Duration;

use tavern_client_core::{
    ConversationState, CrashPoint, FaultCommit, GatewayEvent, GenerationCause, MessageContent,
    SyncEvent,
};
use tavern_e2e_tests::Server;
use tavern_e2e_tests::messaging::{
    Person, Running, befriend, dm, joined_dm, person, person_at, settled, sign_in, start, until,
};
use tavern_e2e_tests::proxy::Proxy;
use tavern_protocol::gateway::v1::server_frame::Payload as ServerPayload;
use tavern_server::removals;
use uuid::Uuid;

/// Every value of the server's database, as text (bytes in hex).
async fn whole_database(server: &Server) -> String {
    let tables: Vec<String> = sqlx::query_scalar(
        "SELECT tablename::text FROM pg_tables WHERE schemaname = 'public' ORDER BY tablename",
    )
    .fetch_all(&server.state.db)
    .await
    .unwrap();
    let mut all = String::new();
    for table in tables {
        // The names come from the catalogue, quoted.
        let rows: Option<String> = sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
            "SELECT string_agg(t::text, '|') FROM \"{table}\" t"
        )))
        .fetch_one(&server.state.db)
        .await
        .unwrap();
        all.push_str(&rows.unwrap_or_default());
    }
    all
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// Test 1, the criterion of M2: Alice creates the DM, Bob joins by its
/// Welcome, they write to each other, each reads the other; the server's
/// database holds only ciphertext.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL"]
async fn two_friends_write_to_each_other_and_the_server_keeps_only_ciphertext() {
    let server = Server::spawn().await;
    let (alice, bob) = (person(&server, "al").await, person(&server, "bo").await);
    befriend(&alice, &bob).await;
    let (alice_sync, bob_sync) = (start(&alice).await, start(&bob).await);

    let conversation = dm(&alice_sync, &bob).await;
    alice_sync
        .reaches(conversation, ConversationState::Joined)
        .await;
    bob_sync
        .reaches(conversation, ConversationState::Joined)
        .await;

    let secret = format!("secret-{}", Uuid::new_v4());
    let answer = format!("answer-{}", Uuid::new_v4());
    alice_sync
        .sync
        .send_text(conversation, &secret)
        .await
        .unwrap();
    bob_sync.reads(conversation, &secret).await;
    bob_sync
        .sync
        .send_text(conversation, &answer)
        .await
        .unwrap();
    alice_sync.reads(conversation, &answer).await;
    assert_eq!(
        alice_sync.texts(conversation).await,
        [secret.clone(), answer.clone()]
    );
    assert_eq!(
        bob_sync.texts(conversation).await,
        [secret.clone(), answer.clone()]
    );
    // A window that stops before the end tells that there is more.
    let all = alice_sync
        .sync
        .messages(conversation, None, 100)
        .await
        .unwrap();
    let (_, rows, last_seq) = alice_sync
        .sync
        .conversation_window(conversation, None, Some(0), 1)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(rows, all[..1]);
    assert_eq!(last_seq, all.last().map(|row| row.seq));
    assert!(last_seq > rows.last().map(|row| row.seq));

    let database = whole_database(&server).await;
    assert!(
        database.contains(&conversation.to_string()),
        "the search reads the database"
    );
    for text in [&secret, &answer] {
        assert!(!database.contains(text.as_str()), "{text} in clear");
        assert!(!database.contains(&hex(text.as_bytes())), "{text} in hex");
    }
    tokio::time::timeout(Duration::from_secs(60), async {
        alice_sync.stop().await;
        bob_sync.stop().await;
    })
    .await
    .unwrap();
}

/// What the commits of `running` came to, by kind.
fn outcomes(running: &Running, kind: FaultCommit) -> Vec<String> {
    running
        .sync
        .commits_sent()
        .into_iter()
        .filter(|sent| sent.kind == kind)
        .map(|sent| sent.outcome)
        .collect()
}

/// The commits the server accepted in `conversation` (its group's epoch).
async fn commits_on_server(server: &Server, conversation: Uuid) -> i64 {
    // The epoch of the conversation's latest group: one more for each
    // commit the server accepted. Never the stored commits: the purge, run
    // on the shared database by other tests at any time, deletes those every
    // device acknowledged, and a count of them can stay still while a
    // commit comes (the CI failure of `out_of_sync_twice`, 2026-12-08).
    sqlx::query_scalar(
        "SELECT epoch FROM mls_groups WHERE conversation_id = $1 \
         ORDER BY generation DESC LIMIT 1",
    )
    .bind(conversation)
    .fetch_one(&server.state.db)
    .await
    .unwrap()
}

/// Test 2: both create the DM at once. One creation wins; the other device
/// learns it (`STALE_EPOCH`) and joins by the winner's Welcome.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL"]
async fn concurrent_creations_end_in_one_group() {
    let server = Server::spawn().await;
    let (alice, bob) = (person(&server, "al").await, person(&server, "bo").await);
    befriend(&alice, &bob).await;
    let (alice_sync, bob_sync) = (start(&alice).await, start(&bob).await);
    let (from_alice, from_bob) = tokio::join!(
        alice_sync.sync.create_dm(bob.user_id()),
        bob_sync.sync.create_dm(alice.user_id())
    );
    let conversation = from_alice.unwrap().conversation_id;
    assert_eq!(from_bob.unwrap().conversation_id, conversation);
    alice_sync
        .reaches(conversation, ConversationState::Joined)
        .await;
    bob_sync
        .reaches(conversation, ConversationState::Joined)
        .await;
    settled(&alice_sync, &bob_sync, conversation).await;
    let mut creations = outcomes(&alice_sync, FaultCommit::Creation);
    creations.extend(outcomes(&bob_sync, FaultCommit::Creation));
    assert_eq!(
        creations
            .iter()
            .filter(|outcome| *outcome == "accepted")
            .count(),
        1,
        "{creations:?}"
    );
    assert!(
        creations
            .iter()
            .all(|outcome| outcome == "accepted" || outcome == "StaleEpoch"),
        "{creations:?}"
    );
    let groups: i64 =
        sqlx::query_scalar("SELECT count(*) FROM mls_groups WHERE conversation_id = $1")
            .bind(conversation)
            .fetch_one(&server.state.db)
            .await
            .unwrap();
    assert_eq!(groups, 1);
    alice_sync.stop().await;
    bob_sync.stop().await;
}

/// Test 3: two updates at the same epoch. Alice's waits (held at its
/// keeping) while Bob's is accepted; sent, hers is refused `STALE_EPOCH`,
/// built again at the new epoch and accepted.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL"]
async fn concurrent_updates_are_built_again() {
    let server = Server::spawn().await;
    let (alice, bob) = (person(&server, "al").await, person(&server, "bo").await);
    befriend(&alice, &bob).await;
    let alice_sync = start(&alice).await;
    let bob_sync = start(&bob).await;
    alice_sync
        .sync
        .pause_at(CrashPoint::CommitKept(FaultCommit::Member));
    let conversation = dm(&alice_sync, &bob).await;
    // Alice's update, kept at epoch 1, waits; Bob joins and updates.
    alice_sync.sync.crashed().await;
    bob_sync
        .reaches(conversation, ConversationState::Joined)
        .await;
    until("Bob's update", Duration::from_secs(60), || async {
        outcomes(&bob_sync, FaultCommit::Member).contains(&"accepted".to_owned())
    })
    .await;
    alice_sync.sync.resume();
    settled(&alice_sync, &bob_sync, conversation).await;
    let alice_updates = outcomes(&alice_sync, FaultCommit::Member);
    assert_eq!(
        alice_updates,
        ["StaleEpoch", "accepted"],
        "{alice_updates:?}"
    );
    assert_eq!(commits_on_server(&server, conversation).await, 3);
    alice_sync.stop().await;
    bob_sync.stop().await;
}

/// Test 4: an inactive device is removed by the server and the removal
/// committed by the other; back, it reads up to its removal, joins again by
/// external commit, and sees what it missed as a gap.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL"]
async fn an_inactive_device_removed_comes_back_with_a_gap() {
    let server = Server::spawn().await;
    let (alice, _bob, alice_sync, bob_sync, conversation) = joined_dm(&server).await;
    alice_sync.stop().await;
    // Away for 40 days: her device and its session last used then.
    sqlx::query("UPDATE devices SET last_seen_at = now() - interval '40 days' WHERE id = $1")
        .bind(alice.device_id())
        .execute(&server.state.db)
        .await
        .unwrap();
    sqlx::query(
        "UPDATE sessions SET last_used_at = now() - interval '40 days' WHERE device_id = $1",
    )
    .bind(alice.device_id())
    .execute(&server.state.db)
    .await
    .unwrap();
    // Counted before the removal: it may be committed at once.
    let before = commits_on_server(&server, conversation).await;
    removals::check(&server.state, conversation).await.unwrap();
    until(
        "Bob commits the removal",
        Duration::from_secs(60),
        || async { commits_on_server(&server, conversation).await > before },
    )
    .await;
    let away = format!("away-{}", Uuid::new_v4());
    bob_sync.sync.send_text(conversation, &away).await.unwrap();
    until("sent", Duration::from_secs(60), || async {
        bob_sync
            .sync
            .conversation(conversation)
            .await
            .unwrap()
            .unwrap()
            .outgoing
            .is_empty()
    })
    .await;

    let alice_sync = start(&alice).await;
    until("back", Duration::from_secs(120), || async {
        alice_sync.state(conversation).await == Some(ConversationState::Joined)
            && !alice_sync.gaps(conversation).await.is_empty()
    })
    .await;
    assert!(!alice_sync.texts(conversation).await.contains(&away));
    settled(&alice_sync, &bob_sync, conversation).await;
    assert_eq!(outcomes(&alice_sync, FaultCommit::Join), ["accepted"]);
    alice_sync.stop().await;
    bob_sync.stop().await;
}

/// The store file of `person`'s device and its journal, deleted: the store
/// starts again empty, the device the same.
fn erase_store(path: &std::path::Path) {
    for suffix in ["", "-wal", "-shm"] {
        let file = std::path::PathBuf::from(format!("{}{suffix}", path.display()));
        if file.exists() {
            std::fs::remove_file(file).unwrap();
        }
    }
}

/// Test 5: a device's store is lost (reset); signed in again, the same
/// device holds no state of its group: it resyncs by external commit.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL"]
async fn a_reset_store_resyncs() {
    let server = Server::spawn().await;
    let (alice, _bob, alice_sync, bob_sync, conversation) = joined_dm(&server).await;
    alice_sync.stop().await;
    let path = alice.client.local_store().path().to_owned();
    let device = alice.device_id();
    alice.client.forget_session().unwrap();
    erase_store(&path);
    let client = sign_in(&alice.computer, &alice.handle).await;
    assert_eq!(client.device_id(), device, "the same device");
    let alice = Person { client, ..alice };
    let alice_sync = start(&alice).await;
    alice_sync
        .reaches(conversation, ConversationState::Joined)
        .await;
    settled(&alice_sync, &bob_sync, conversation).await;
    assert_eq!(outcomes(&alice_sync, FaultCommit::Resync), ["accepted"]);
    alice_sync.stop().await;
    bob_sync.stop().await;
}

/// Alice's MLS state, saved apart in her store (the engine stopped).
async fn save_state(person: &Person) {
    person
        .client
        .local_store()
        .execute_for_tests(
            "DROP TABLE IF EXISTS saved_state; \
             CREATE TABLE saved_state AS SELECT * FROM mls_state;",
        )
        .await
        .unwrap();
}

/// Alice's MLS state put back as saved, her cursor kept: her group is at an
/// earlier epoch than what she read.
async fn roll_state_back(person: &Person) {
    person
        .client
        .local_store()
        .execute_for_tests(
            "DELETE FROM mls_state; INSERT INTO mls_state SELECT * FROM saved_state;",
        )
        .await
        .unwrap();
}

/// A second device of Bob's, which joins the DM by external commit: a
/// commit of the group's.
async fn second_device(server: &Server, bob: &Person, conversation: Uuid) -> Running {
    let store = Arc::new(tavern_client_core::MemoryStore::default());
    let computer = server.computer(&store, None);
    let client = sign_in(&computer, &bob.handle).await;
    let laptop = Person {
        client,
        handle: bob.handle.clone(),
        store,
        computer,
    };
    let running = start(&laptop).await;
    running
        .reaches(conversation, ConversationState::Joined)
        .await;
    running
}

/// Test 6: Alice's state found out of sync (her group rolled back to an
/// earlier epoch) resyncs; a second time within 24 hours breaks the
/// conversation (`Broken(ResyncBounds)`).
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL"]
async fn out_of_sync_twice_breaks_the_conversation() {
    let server = Server::spawn().await;
    let (alice, bob, alice_sync, bob_sync, conversation) = joined_dm(&server).await;

    alice_sync.stop().await;
    save_state(&alice).await;
    let alice_sync = start(&alice).await;
    let laptop = second_device(&server, &bob, conversation).await;
    settled(&alice_sync, &bob_sync, conversation).await;
    alice_sync.stop().await;
    roll_state_back(&alice).await;
    let alice_sync = start(&alice).await;
    bob_sync
        .sync
        .send_text(conversation, "past her epoch")
        .await
        .unwrap();
    until("resynced once", Duration::from_secs(120), || async {
        outcomes(&alice_sync, FaultCommit::Resync).contains(&"accepted".to_owned())
            && alice_sync.state(conversation).await == Some(ConversationState::Joined)
    })
    .await;
    settled(&alice_sync, &bob_sync, conversation).await;

    // Again: her state saved, a commit of Bob's laptop leaving, then rolled
    // back.
    alice_sync.stop().await;
    save_state(&alice).await;
    let alice_sync = start(&alice).await;
    laptop.stop().await;
    sqlx::query("UPDATE devices SET last_seen_at = now() - interval '40 days' WHERE id = $1")
        .bind(laptop_device(&server, &bob).await)
        .execute(&server.state.db)
        .await
        .unwrap();
    // Counted before the removal: it may be committed at once.
    let before = commits_on_server(&server, conversation).await;
    removals::check(&server.state, conversation).await.unwrap();
    until(
        "the laptop's removal committed",
        Duration::from_secs(60),
        || async { commits_on_server(&server, conversation).await > before },
    )
    .await;
    settled(&alice_sync, &bob_sync, conversation).await;
    alice_sync.stop().await;
    roll_state_back(&alice).await;
    let alice_sync = start(&alice).await;
    bob_sync
        .sync
        .send_text(conversation, "past her epoch again")
        .await
        .unwrap();
    alice_sync
        .reaches(conversation, ConversationState::BrokenByResyncs)
        .await;
    alice_sync.stop().await;
    bob_sync.stop().await;
}

/// Bob's device other than his first.
async fn laptop_device(server: &Server, bob: &Person) -> Uuid {
    sqlx::query_scalar("SELECT id FROM devices WHERE user_id = $1 AND id <> $2")
        .bind(bob.user_id())
        .bind(bob.device_id())
        .fetch_one(&server.state.db)
        .await
        .unwrap()
}

/// Test 8: a message whose acknowledgement is lost, the epoch then changing
/// on the server: sent again before the device read anything, with its
/// original ciphertext (it cannot know of the new epoch without reading),
/// the instance's idempotency answering before its check of the epoch with
/// the original acknowledgement; Bob reads it once. The message encrypted
/// again with the same id is proven by
/// `a_message_encrypted_again_after_a_commit_keeps_its_id` and
/// `a_lost_acknowledgement_inside_a_resync_gap_is_placed_in_it`.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL"]
async fn a_message_sent_again_after_an_epoch_change_is_delivered_once() {
    let server = Server::spawn().await;
    let proxy = Proxy::spawn(server.addr).await;
    let (alice, bob) = (
        person_at(&server, proxy.addr, "al").await,
        person(&server, "bo").await,
    );
    befriend(&alice, &bob).await;
    let (alice_sync, bob_sync) = (start(&alice).await, start(&bob).await);
    let conversation = dm(&alice_sync, &bob).await;
    bob_sync
        .reaches(conversation, ConversationState::Joined)
        .await;
    settled(&alice_sync, &bob_sync, conversation).await;

    // The answer to Alice's message is lost, and so is the notification of
    // the commit that follows: she sends again before she reads anything.
    let (mut acks, mut commits) = (0, 0);
    proxy.hold_back(move |payload| match payload {
        ServerPayload::SendMessageAck(_) => {
            acks += 1;
            acks == 1
        }
        ServerPayload::CommitEvent(_) => {
            commits += 1;
            commits == 1
        }
        _ => false,
    });
    let once = format!("once-{}", Uuid::new_v4());
    alice_sync
        .sync
        .send_text(conversation, &once)
        .await
        .unwrap();
    bob_sync.reads(conversation, &once).await;
    let sent_at: i64 = sqlx::query_scalar("SELECT last_seq FROM conversations WHERE id = $1")
        .bind(conversation)
        .fetch_one(&server.state.db)
        .await
        .unwrap();
    // The epoch changes on the server while Alice waits: Bob's laptop joins.
    let laptop = second_device(&server, &bob, conversation).await;
    until("Alice's outbox empty", Duration::from_secs(120), || async {
        alice_sync
            .sync
            .conversation(conversation)
            .await
            .unwrap()
            .unwrap()
            .outgoing
            .is_empty()
    })
    .await;
    // Delivered by the original acknowledgement, before she read past it.
    let cursor = alice
        .client
        .local_store()
        .integers_for_tests("SELECT cursor FROM conversations")
        .await
        .unwrap();
    assert!(cursor[0] < sent_at, "{cursor:?}, sent at {sent_at}");
    assert_eq!(proxy.dropped().len(), 2);
    settled(&alice_sync, &bob_sync, conversation).await;
    for running in [&bob_sync, &laptop] {
        let texts = running.texts(conversation).await;
        assert!(
            texts.iter().filter(|text| **text == once).count() <= 1,
            "{texts:?}"
        );
    }
    assert_eq!(
        bob_sync
            .texts(conversation)
            .await
            .iter()
            .filter(|text| **text == once)
            .count(),
        1
    );
    assert_eq!(
        alice_sync
            .texts(conversation)
            .await
            .iter()
            .filter(|text| **text == once)
            .count(),
        1
    );
    laptop.stop().await;
    alice_sync.stop().await;
    bob_sync.stop().await;
}

/// Test 9: a member's commit kept, never sent (the device stopped), then
/// past the retention since its first send: never sent blindly; the
/// sequence read, it is abandoned and a new one built and accepted.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL"]
async fn a_pending_commit_past_the_retention_is_never_sent_blindly() {
    let server = Server::spawn().await;
    let (alice, bob) = (person(&server, "al").await, person(&server, "bo").await);
    befriend(&alice, &bob).await;
    let (alice_sync, bob_sync) = (start(&alice).await, start(&bob).await);
    alice_sync
        .sync
        .crash_at(CrashPoint::CommitKept(FaultCommit::Member));
    let conversation = dm(&alice_sync, &bob).await;
    alice_sync.sync.crashed().await;
    alice_sync.stop().await;
    let store = alice.client.local_store();
    let kept = store
        .blobs_for_tests("SELECT commit_hash FROM pending_commits")
        .await
        .unwrap();
    assert_eq!(kept.len(), 1);
    store
        .execute_for_tests(
            "UPDATE pending_commits SET first_sent_at_ms = first_sent_at_ms - 31 * 86400000",
        )
        .await
        .unwrap();

    let alice_sync = start(&alice).await;
    until("updated", Duration::from_secs(120), || async {
        outcomes(&alice_sync, FaultCommit::Member).contains(&"accepted".to_owned())
    })
    .await;
    let sent = alice_sync.sync.commits_sent();
    assert!(
        sent.iter().all(|commit| commit.hash.as_slice() != kept[0]),
        "the old commit was never sent"
    );
    settled(&alice_sync, &bob_sync, conversation).await;
    alice_sync.stop().await;
    bob_sync.stop().await;
}

/// Test 10: a group whose every leaf is being removed is dead: the
/// participants' devices are asked to recreate it; one of them does, at
/// its turn (task 10c, rule D), the other joins by its Welcome. One
/// recreation on the server; on each device, the generation's line; the
/// messages go on.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL"]
async fn a_dead_group_is_recreated() {
    let server = Server::spawn().await;
    let (_alice, _bob, alice_sync, bob_sync, conversation) = joined_dm(&server).await;
    // Both leaves near the end of their KeyPackage's lifetime, never
    // updated as the server sees it: both removed, none left to commit.
    sqlx::query(
        "UPDATE conversation_devices SET leaf_expires_at = now() WHERE conversation_id = $1",
    )
    .bind(conversation)
    .execute(&server.state.db)
    .await
    .unwrap();
    removals::check(&server.state, conversation).await.unwrap();
    let dead: bool = sqlx::query_scalar("SELECT group_dead FROM conversations WHERE id = $1")
        .bind(conversation)
        .fetch_one(&server.state.db)
        .await
        .unwrap();
    assert!(dead);
    until("recreated", Duration::from_secs(120), || async {
        sqlx::query_scalar::<_, i64>(
            "SELECT count(*) FROM mls_groups WHERE conversation_id = $1 AND generation = 1",
        )
        .bind(conversation)
        .fetch_one(&server.state.db)
        .await
        .unwrap()
            == 1
    })
    .await;
    for running in [&alice_sync, &bob_sync] {
        until("in the new group", Duration::from_secs(120), || async {
            running
                .sync
                .messages(conversation, None, 100)
                .await
                .unwrap()
                .iter()
                .any(|row| {
                    matches!(
                        row.content,
                        MessageContent::Generation {
                            generation: 1,
                            cause: Some(GenerationCause::DeadGroup) | None,
                            ..
                        }
                    )
                })
        })
        .await;
    }
    settled(&alice_sync, &bob_sync, conversation).await;
    let generations: Vec<i64> =
        sqlx::query_scalar("SELECT generation FROM mls_groups WHERE conversation_id = $1")
            .bind(conversation)
            .fetch_all(&server.state.db)
            .await
            .unwrap();
    assert_eq!(generations, [1], "one recreation, the dead group gone");
    alice_sync.stop().await;
    bob_sync.stop().await;
}

/// Test 11: an external commit the instance refuses as invalid: the
/// conversation is unjoinable, reported once (`ReportUnjoinable`); the
/// instance removes the device's own leaf, the removal is committed, and
/// the device joins again when told (`JoinConversation`).
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL"]
async fn an_unjoinable_conversation_is_reported() {
    let server = Server::spawn().await;
    let (alice, _bob, alice_sync, bob_sync, conversation) = joined_dm(&server).await;
    alice_sync.stop().await;
    let path = alice.client.local_store().path().to_owned();
    alice.client.forget_session().unwrap();
    erase_store(&path);
    let client = sign_in(&alice.computer, &alice.handle).await;
    let alice = Person { client, ..alice };
    let (sync, mut events) = alice.client.start_sync().await.unwrap();
    sync.corrupt_next_external_commit();
    tokio::spawn(async move { while events.recv().await.is_some() {} });
    until("unjoinable", Duration::from_secs(120), || async {
        sync.conversation(conversation)
            .await
            .unwrap()
            .is_some_and(|view| view.state == ConversationState::Unjoinable)
    })
    .await;
    assert_eq!(sync.commits_sent()[0].outcome, "InvalidCommit");
    until("joined again", Duration::from_secs(120), || async {
        sync.conversation(conversation)
            .await
            .unwrap()
            .is_some_and(|view| view.state == ConversationState::Joined)
    })
    .await;
    let reports: i64 =
        sqlx::query_scalar("SELECT count(*) FROM messages WHERE conversation_id = $1 AND kind = 3")
            .bind(conversation)
            .fetch_one(&server.state.db)
            .await
            .unwrap();
    assert!(reports >= 1, "the instance removed the reporter's leaf");
    sync.stop().await;
    bob_sync.stop().await;
}

/// Test 12 (bounded, authorised): 500 Welcomes waiting for one device are
/// replayed at its connection: all written and acknowledged at the
/// engine's pace, the connection never closed by the instance's limit
/// (4007), a single connection.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL"]
async fn five_hundred_welcomes_are_acknowledged_without_4007() {
    let server = Server::spawn().await;
    let alice = person(&server, "al").await;
    let started = std::time::Instant::now();
    sqlx::query(
        "WITH made AS ( \
             INSERT INTO conversations (kind) SELECT 'dm' FROM generate_series(1, 500) \
             RETURNING id) \
         INSERT INTO welcomes (conversation_id, recipient_device_id, payload, expires_at, joined_seq) \
         SELECT id, $1, '\\x42424242'::bytea, now() + interval '30 days', 1 FROM made",
    )
    .bind(alice.device_id())
    .execute(&server.state.db)
    .await
    .unwrap();
    let alice_sync = start(&alice).await;
    let waiting = || async {
        sqlx::query_scalar::<_, i64>(
            "SELECT count(*) FROM welcomes WHERE recipient_device_id = $1 AND acked_at IS NULL",
        )
        .bind(alice.device_id())
        .fetch_one(&server.state.db)
        .await
        .unwrap()
    };
    let mut progress = std::time::Instant::now();
    loop {
        let left = waiting().await;
        if left == 0 {
            break;
        }
        assert!(
            started.elapsed() < Duration::from_secs(600),
            "never: all acknowledged"
        );
        if progress.elapsed() >= Duration::from_secs(20) {
            progress = std::time::Instant::now();
            writeln!(
                std::io::stdout(),
                "PROGRESS {}s waiting={left} connections={}",
                started.elapsed().as_secs(),
                alice_sync.connections()
            )
            .unwrap();
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    let elapsed = started.elapsed();
    assert_eq!(alice_sync.connections(), 1, "never reconnected");
    writeln!(
        std::io::stdout(),
        "MEASURE welcomes=500 acknowledged_in_s={:.1} connections={}",
        elapsed.as_secs_f64(),
        alice_sync.connections()
    )
    .unwrap();
    alice_sync.stop().await;
}

/// Test 13 (bounded, authorised): the latency of a message on this
/// machine (the loopback, a debug build): from `send_text` to the text in
/// the peer's store. Target: under 100 ms.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL"]
async fn a_message_arrives_within_100_ms() {
    let server = Server::spawn().await;
    let (_alice, _bob, alice_sync, bob_sync, conversation) = joined_dm(&server).await;
    let mut latencies = Vec::new();
    for n in 0..30 {
        let text = format!("latency-{n}-{}", Uuid::new_v4());
        let sent = std::time::Instant::now();
        alice_sync
            .sync
            .send_text(conversation, &text)
            .await
            .unwrap();
        loop {
            if bob_sync
                .sync
                .messages(conversation, None, 1)
                .await
                .unwrap()
                .iter()
                .any(|row| row.content == MessageContent::Text(text.clone()))
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(1)).await;
            assert!(sent.elapsed() < Duration::from_secs(10));
        }
        latencies.push(sent.elapsed());
        tokio::time::sleep(Duration::from_millis(400)).await;
    }
    latencies.sort();
    let (median, p95, max) = (latencies[15], latencies[28], latencies[29]);
    writeln!(
        std::io::stdout(),
        "MEASURE latency_ms median={:.1} p95={:.1} max={:.1}",
        median.as_secs_f64() * 1000.0,
        p95.as_secs_f64() * 1000.0,
        max.as_secs_f64() * 1000.0
    )
    .unwrap();
    assert!(median < Duration::from_millis(100), "{latencies:?}");
    alice_sync.stop().await;
    bob_sync.stop().await;
}

/// A member's commit accepted, its acknowledgement lost on the way (the
/// proxy holds it back, the connection stays up), nothing else making the
/// device read meanwhile. Its outcome unknown, it is sent again only after
/// a reading of the sequence that got to its end (decided 2026-12-16): the
/// reading finds it by its hash, merges it, and it is never sent again,
/// never taken for out of sync.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL"]
async fn a_commit_s_lost_acknowledgement_is_found_in_the_sequence() {
    let server = Server::spawn().await;
    let proxy = Proxy::spawn(server.addr).await;
    let (alice, bob) = (
        person_at(&server, proxy.addr, "al").await,
        person(&server, "bo").await,
    );
    befriend(&alice, &bob).await;
    let (alice_sync, bob_sync) = (start(&alice).await, start(&bob).await);
    let conversation = dm(&alice_sync, &bob).await;
    bob_sync
        .reaches(conversation, ConversationState::Joined)
        .await;
    let laptop = second_device(&server, &bob, conversation).await;
    settled(&alice_sync, &bob_sync, conversation).await;
    // Bob and his laptop away; the laptop inactive: Alice alone commits its
    // removal, and nothing else makes her read.
    laptop.stop().await;
    bob_sync.stop().await;
    let laptop_id = laptop_device(&server, &bob).await;
    sqlx::query("UPDATE devices SET last_seen_at = now() - interval '40 days' WHERE id = $1")
        .bind(laptop_id)
        .execute(&server.state.db)
        .await
        .unwrap();
    let mut acks = 0;
    proxy.hold_back(move |payload| {
        if matches!(payload, ServerPayload::CommitAck(_)) {
            acks += 1;
            acks == 1
        } else {
            false
        }
    });
    let before = alice_sync.sync.commits_sent().len();
    removals::check(&server.state, conversation).await.unwrap();
    until(
        "the removal sent, its answer lost",
        Duration::from_secs(120),
        || async { alice_sync.sync.commits_sent().len() > before },
    )
    .await;
    let bob_sync = start(&bob).await;
    settled(&alice_sync, &bob_sync, conversation).await;
    let removal: Vec<_> = alice_sync.sync.commits_sent()[before..].to_vec();
    assert_eq!(proxy.dropped().len(), 1);
    assert_eq!(
        removal
            .iter()
            .map(|sent| sent.outcome.as_str())
            .collect::<Vec<_>>(),
        ["unknown"],
        "found in the sequence, never sent again"
    );
    assert!(
        outcomes(&alice_sync, FaultCommit::Resync).is_empty(),
        "never out of sync"
    );
    let stored: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM messages WHERE conversation_id = $1 AND sha256(payload) = $2",
    )
    .bind(conversation)
    .bind(removal[0].hash.as_slice())
    .fetch_one(&server.state.db)
    .await
    .unwrap();
    assert_eq!(stored, 1, "the removal stored once");
    alice_sync.stop().await;
    bob_sync.stop().await;
}

/// Review of a8b802d..da59e63, 2, end to end: the gateway stays connected
/// but its writes stall (a slow link): requests are never sent
/// (`NotSent`), the outbox tries again later and later without waiting
/// for a pass, and the message goes once the link moves, on the same
/// connection.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL"]
async fn a_stalled_connection_sends_once_it_moves() {
    let server = Server::spawn().await;
    let (_alice, _bob, alice_sync, bob_sync, conversation) = joined_dm(&server).await;
    let connections = alice_sync.connections();
    alice_sync
        .sync
        .gateway()
        .stall_writes(Duration::from_secs(45));
    let started = std::time::Instant::now();
    alice_sync
        .sync
        .send_text(conversation, "through a slow link")
        .await
        .unwrap();
    bob_sync.reads(conversation, "through a slow link").await;
    assert!(started.elapsed() >= Duration::from_secs(44));
    assert!(alice_sync.sync.gateway().is_connected());
    assert_eq!(alice_sync.connections(), connections, "the same connection");
    alice_sync.stop().await;
    bob_sync.stop().await;
}

fn hex_of(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// Pins in `person`'s store an identity key for `user` that is not theirs:
/// as if the instance had served another key before.
async fn pin_a_wrong_key(person: &Person, user: Uuid) -> Vec<u8> {
    let wrong = tavern_crypto::identity::AccountRootSecret::generate()
        .identity_key()
        .unwrap()
        .public()
        .to_bytes()
        .to_vec();
    person
        .client
        .local_store()
        .execute_for_tests(&format!(
            "INSERT INTO identity_keys (user_id, identity_key, pinned_at_ms) \
             VALUES (x'{}', x'{}', 0) \
             ON CONFLICT (user_id) DO UPDATE SET identity_key = excluded.identity_key",
            hex_of(user.as_bytes()),
            hex_of(&wrong)
        ))
        .await
        .unwrap();
    wrong
}

/// The alarms of `person`'s store: the users they are about.
async fn alarm_users(person: &Person) -> Vec<Vec<u8>> {
    person
        .client
        .local_store()
        .blobs_for_tests("SELECT user_id FROM alarms WHERE user_id IS NOT NULL")
        .await
        .unwrap()
}

/// The identity key `person` has pinned for `user`.
async fn pinned(person: &Person, user: Uuid) -> Vec<u8> {
    person
        .client
        .local_store()
        .blobs_for_tests(&format!(
            "SELECT identity_key FROM identity_keys WHERE user_id = x'{}'",
            hex_of(user.as_bytes())
        ))
        .await
        .unwrap()
        .remove(0)
}

/// Review of 10b, important 1: Bob's identity key pinned by Alice is not
/// the one the instance serves. Alice creates their DM: an alarm about Bob,
/// nothing created, the pinned key never replaced.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL"]
async fn a_changed_key_at_a_creation_raises_an_alarm_about_its_user() {
    let server = Server::spawn().await;
    let (alice, bob) = (person(&server, "al").await, person(&server, "bo").await);
    befriend(&alice, &bob).await;
    let (alice_sync, bob_sync) = (start(&alice).await, start(&bob).await);
    let wrong = pin_a_wrong_key(&alice, bob.user_id()).await;
    let conversation = dm(&alice_sync, &bob).await;
    alice_sync
        .reaches(conversation, ConversationState::BrokenByAlarm)
        .await;
    assert!(
        alarm_users(&alice)
            .await
            .contains(&bob.user_id().as_bytes().to_vec())
    );
    assert_eq!(pinned(&alice, bob.user_id()).await, wrong, "never replaced");
    assert!(
        alice_sync
            .sync
            .commits_sent()
            .iter()
            .all(|sent| sent.kind != FaultCommit::Creation),
        "nothing created"
    );
    alice_sync.stop().await;
    bob_sync.stop().await;
}

/// Review of 10b, important 1: the same, Bob creating the DM: Alice's join
/// by his Welcome raises an alarm about Bob, the pinned key never replaced.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL"]
async fn a_changed_key_at_a_welcome_raises_an_alarm_about_its_user() {
    let server = Server::spawn().await;
    let (alice, bob) = (person(&server, "al").await, person(&server, "bo").await);
    befriend(&alice, &bob).await;
    let (alice_sync, bob_sync) = (start(&alice).await, start(&bob).await);
    let wrong = pin_a_wrong_key(&alice, bob.user_id()).await;
    let conversation = dm(&bob_sync, &alice).await;
    alice_sync
        .reaches(conversation, ConversationState::BrokenByAlarm)
        .await;
    assert!(
        alarm_users(&alice)
            .await
            .contains(&bob.user_id().as_bytes().to_vec())
    );
    assert_eq!(pinned(&alice, bob.user_id()).await, wrong, "never replaced");
    alice_sync.stop().await;
    bob_sync.stop().await;
}

/// Review of 10b, important 2: a message encrypted and kept at epoch e,
/// held there while Bob's update is accepted (e to e + 1); sent, it is
/// refused `STALE_EPOCH`, the sequence read, encrypted again for the new
/// epoch with the same id, accepted, and read once by Bob.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL"]
async fn a_message_encrypted_again_after_a_commit_keeps_its_id() {
    let server = Server::spawn().await;
    let (alice, bob) = (person(&server, "al").await, person(&server, "bo").await);
    befriend(&alice, &bob).await;
    // Bob's KeyPackages on the instance; Bob away while Alice creates.
    start(&bob).await.stop().await;
    let alice_sync = start(&alice).await;
    let conversation = dm(&alice_sync, &bob).await;
    alice_sync
        .sync
        .send_text(conversation, "first")
        .await
        .unwrap();
    until("first sent", Duration::from_secs(120), || async {
        alice_sync
            .sync
            .messages_sent()
            .iter()
            .any(|sent| sent.outcome.starts_with("accepted"))
    })
    .await;
    alice_sync.sync.pause_at(CrashPoint::MessageKept);
    alice_sync
        .sync
        .send_text(conversation, "again")
        .await
        .unwrap();
    tokio::time::timeout(Duration::from_secs(60), alice_sync.sync.crashed())
        .await
        .unwrap();
    let bob_sync = start(&bob).await;
    until("Bob's update", Duration::from_secs(120), || async {
        outcomes(&bob_sync, FaultCommit::Member).contains(&"accepted".to_owned())
    })
    .await;
    // Another message typed meanwhile: its send waits in the queue, ahead
    // of anything the refusal asks for; the old ciphertext is never sent
    // again before the reading.
    alice_sync
        .sync
        .send_text(conversation, "typed meanwhile")
        .await
        .unwrap();
    alice_sync.sync.resume();
    bob_sync.reads(conversation, "again").await;
    settled(&alice_sync, &bob_sync, conversation).await;
    let sent = alice_sync.sync.messages_sent();
    let refused = sent
        .iter()
        .find(|sent| sent.outcome == "StaleEpoch")
        .unwrap()
        .client_message_id;
    let again: Vec<_> = sent
        .into_iter()
        .filter(|sent| sent.client_message_id == refused)
        .collect();
    assert_eq!(
        again.len(),
        2,
        "one refusal, one send encrypted again: {again:?}"
    );
    assert!(again[1].outcome.starts_with("accepted"), "{again:?}");
    assert_eq!(
        again[0].client_message_id, again[1].client_message_id,
        "the same id"
    );
    assert_ne!(
        again[0].ciphertext_hash, again[1].ciphertext_hash,
        "encrypted again"
    );
    assert_eq!(
        bob_sync
            .texts(conversation)
            .await
            .iter()
            .filter(|text| *text == "again")
            .count(),
        1
    );
    alice_sync.stop().await;
    bob_sync.stop().await;
}

/// Review of 10b, important 1: a claim with one invalid KeyPackage (Bob's
/// laptop's, damaged on the instance) leaves that package out and keeps the
/// others: the DM is created with Bob's other device, no alarm; the laptop
/// joins later by external commit.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL"]
async fn an_invalid_key_package_is_left_out_of_a_creation() {
    let server = Server::spawn().await;
    let (alice, bob) = (person(&server, "al").await, person(&server, "bo").await);
    befriend(&alice, &bob).await;
    let laptop_store = Arc::new(tavern_client_core::MemoryStore::default());
    let laptop_computer = server.computer(&laptop_store, None);
    let laptop = Person {
        client: sign_in(&laptop_computer, &bob.handle).await,
        handle: bob.handle.clone(),
        store: laptop_store,
        computer: laptop_computer,
    };
    start(&laptop).await.stop().await;
    sqlx::query(
        "UPDATE key_packages \
         SET key_package = set_byte(key_package, octet_length(key_package) - 1, \
                                    get_byte(key_package, octet_length(key_package) - 1) # 1) \
         WHERE device_id = $1",
    )
    .bind(laptop.device_id())
    .execute(&server.state.db)
    .await
    .unwrap();
    let (alice_sync, bob_sync) = (start(&alice).await, start(&bob).await);
    let conversation = dm(&alice_sync, &bob).await;
    bob_sync
        .reaches(conversation, ConversationState::Joined)
        .await;
    settled(&alice_sync, &bob_sync, conversation).await;
    assert!(alarm_users(&alice).await.is_empty(), "no alarm");
    let laptop_sync = start(&laptop).await;
    laptop_sync
        .reaches(conversation, ConversationState::Joined)
        .await;
    assert_eq!(
        outcomes(&laptop_sync, FaultCommit::Join),
        ["accepted"],
        "by external commit"
    );
    for running in [laptop_sync, alice_sync, bob_sync] {
        running.stop().await;
    }
}

/// Final verification of 10b: in a DM already set up, Bob's identity key
/// changes on the instance while Alice is away. At her return the key it
/// serves is not the one she pinned: the conversation is broken by an alarm
/// that names Bob, and the pinned key is never replaced.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL"]
async fn a_key_changed_while_away_breaks_the_dm() {
    let server = Server::spawn().await;
    let (alice, bob, alice_sync, bob_sync, conversation) = joined_dm(&server).await;
    let trusted = pinned(&alice, bob.user_id()).await;
    alice_sync.stop().await;
    let other = tavern_crypto::identity::AccountRootSecret::generate()
        .identity_key()
        .unwrap()
        .public()
        .to_bytes()
        .to_vec();
    sqlx::query("UPDATE users SET identity_key = $2 WHERE id = $1")
        .bind(bob.user_id())
        .bind(&other)
        .execute(&server.state.db)
        .await
        .unwrap();
    let alice_sync = start(&alice).await;
    alice_sync
        .reaches(conversation, ConversationState::BrokenByAlarm)
        .await;
    assert!(
        alarm_users(&alice)
            .await
            .contains(&bob.user_id().as_bytes().to_vec())
    );
    assert_eq!(
        pinned(&alice, bob.user_id()).await,
        trusted,
        "never replaced"
    );
    alice_sync.stop().await;
    bob_sync.stop().await;
}

/// Task 10c, C and M2: the instance announces a generation lower than the
/// one this device saw last. Checked before `Connected` is handed on: the
/// sync says so and stops, never connected; nothing of Bob's is read,
/// nothing of Alice's is sent.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL"]
async fn an_instance_gone_back_stops_the_sync() {
    let server = Server::spawn().await;
    let (alice, _bob, alice_sync, bob_sync, conversation) = joined_dm(&server).await;
    alice_sync.stop().await;
    // Above any generation of the test database.
    alice.client.saw_instance_generation(1 << 40).await.unwrap();
    let (sync, mut events) = alice.client.start_sync().await.unwrap();
    let told = loop {
        let event = tokio::time::timeout(Duration::from_secs(30), events.recv())
            .await
            .expect("told within 30 s")
            .expect("told before the end");
        if let SyncEvent::Gateway(event) = event {
            assert!(
                !matches!(event, GatewayEvent::Connected { .. }),
                "never connected"
            );
            if let GatewayEvent::InstanceWentBack { .. } = event {
                break event;
            }
        }
    };
    assert!(matches!(
        told,
        GatewayEvent::InstanceWentBack { seen, .. } if seen == 1 << 40
    ));
    bob_sync
        .sync
        .send_text(conversation, "after")
        .await
        .unwrap();
    sync.send_text(conversation, "never sent").await.unwrap();
    tokio::time::sleep(Duration::from_secs(5)).await;
    let alice_texts: Vec<String> = sync
        .messages(conversation, None, 100)
        .await
        .unwrap()
        .into_iter()
        .filter_map(|row| match row.content {
            MessageContent::Text(text) => Some(text),
            _ => None,
        })
        .collect();
    assert!(!alice_texts.contains(&"after".to_owned()), "nothing read");
    assert!(
        !bob_sync
            .texts(conversation)
            .await
            .contains(&"never sent".to_owned()),
        "nothing sent"
    );
    sync.stop().await;
    bob_sync.stop().await;
}

/// Makes the group of `conversation` dead on the server: every leaf near
/// the end of its KeyPackage's lifetime, never updated as the server sees
/// it, all removed, none left to commit.
async fn kill_group(server: &Server, conversation: Uuid) {
    sqlx::query(
        "UPDATE conversation_devices SET leaf_expires_at = now() WHERE conversation_id = $1",
    )
    .bind(conversation)
    .execute(&server.state.db)
    .await
    .unwrap();
    removals::check(&server.state, conversation).await.unwrap();
}

/// How many groups of `generation` the server holds for `conversation`.
async fn groups_at(server: &Server, conversation: Uuid, generation: i64) -> i64 {
    sqlx::query_scalar(
        "SELECT count(*) FROM mls_groups WHERE conversation_id = $1 AND generation = $2",
    )
    .bind(conversation)
    .bind(generation)
    .fetch_one(&server.state.db)
    .await
    .unwrap()
}

/// Whether `running` holds the line of `generation` in `conversation`.
async fn has_line(running: &Running, conversation: Uuid, generation: u64) -> bool {
    running
        .sync
        .messages(conversation, None, 10_000)
        .await
        .unwrap()
        .iter()
        .any(|row| {
            matches!(
                row.content,
                MessageContent::Generation { generation: at, .. } if at == generation
            )
        })
}

/// Plan v2 of 10c, test 2: three devices, Alice's two and Bob's, the group
/// dead. One recreation on the server; every device in the new group with
/// its line; messages go on between all three.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL"]
async fn a_dead_group_of_three_devices_is_recreated_once() {
    let server = Server::spawn().await;
    let (alice, _bob, alice_sync, bob_sync, conversation) = joined_dm(&server).await;
    let store = Arc::new(tavern_client_core::MemoryStore::default());
    let computer = server.computer(&store, None);
    let client = sign_in(&computer, &alice.handle).await;
    let laptop = Person {
        client,
        handle: alice.handle.clone(),
        store,
        computer,
    };
    let laptop_sync = start(&laptop).await;
    laptop_sync
        .reaches(conversation, ConversationState::Joined)
        .await;
    settled(&alice_sync, &bob_sync, conversation).await;
    kill_group(&server, conversation).await;
    until("recreated", Duration::from_secs(180), || async {
        groups_at(&server, conversation, 1).await == 1
    })
    .await;
    for running in [&alice_sync, &laptop_sync, &bob_sync] {
        until("in the new group", Duration::from_secs(180), || async {
            has_line(running, conversation, 1).await
                && running.state(conversation).await == Some(ConversationState::Joined)
        })
        .await;
    }
    alice_sync
        .sync
        .send_text(conversation, "to both of you")
        .await
        .unwrap();
    bob_sync.reads(conversation, "to both of you").await;
    laptop_sync.reads(conversation, "to both of you").await;
    assert_eq!(
        groups_at(&server, conversation, 1).await,
        1,
        "one recreation"
    );
    assert_eq!(groups_at(&server, conversation, 2).await, 0);
    alice_sync.stop().await;
    laptop_sync.stop().await;
    bob_sync.stop().await;
}

/// Plan v2 of 10c, test 6: the DM of users no longer friends dies. Its
/// recreation's claim is refused: read only, never claimed again in a loop
/// (no recreation for a minute); friends again, it is recreated.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL"]
async fn a_dead_dm_between_former_friends_waits_for_the_friendship() {
    let server = Server::spawn().await;
    let (alice, bob, alice_sync, bob_sync, conversation) = joined_dm(&server).await;
    alice.client.remove_friend(bob.user_id()).await.unwrap();
    kill_group(&server, conversation).await;
    // Each claim refused: read only, waiting for the friendship.
    for running in [&alice_sync, &bob_sync] {
        until("refused, read only", Duration::from_secs(120), || async {
            running
                .sync
                .conversation(conversation)
                .await
                .unwrap()
                .is_some_and(|view| {
                    view.state == ConversationState::NeedsRecreation && view.read_only
                })
        })
        .await;
    }
    tokio::time::sleep(Duration::from_secs(60)).await;
    assert_eq!(
        groups_at(&server, conversation, 1).await,
        0,
        "no recreation"
    );
    befriend(&alice, &bob).await;
    until("recreated", Duration::from_secs(180), || async {
        groups_at(&server, conversation, 1).await == 1
    })
    .await;
    for running in [&alice_sync, &bob_sync] {
        running
            .reaches(conversation, ConversationState::Joined)
            .await;
    }
    settled(&alice_sync, &bob_sync, conversation).await;
    alice_sync.stop().await;
    bob_sync.stop().await;
}

/// Until `running` shows `conversation` as read only, or no longer.
async fn read_only(running: &Running, conversation: Uuid, expected: bool) {
    until("the read-only flag", Duration::from_secs(10), || async {
        running
            .sync
            .conversation(conversation)
            .await
            .unwrap()
            .is_some_and(|view| view.read_only == expected)
    })
    .await;
}

/// Manual check of task 12: a friendship ended makes the DM read only at
/// once on both sides, before anything is written there, and a device away
/// at that moment sees it at its next connection; friends again, it is
/// open again.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL"]
async fn a_friendship_ended_makes_the_dm_read_only_on_both_sides() {
    let server = Server::spawn().await;
    let (alice, bob, alice_sync, bob_sync, conversation) = joined_dm(&server).await;
    alice.client.remove_friend(bob.user_id()).await.unwrap();
    read_only(&alice_sync, conversation, true).await;
    read_only(&bob_sync, conversation, true).await;

    befriend(&alice, &bob).await;
    read_only(&alice_sync, conversation, false).await;
    read_only(&bob_sync, conversation, false).await;

    // Bob away when the friendship ends: read only at his next connection.
    bob_sync.stop().await;
    alice.client.remove_friend(bob.user_id()).await.unwrap();
    read_only(&alice_sync, conversation, true).await;
    let bob_sync = start(&bob).await;
    read_only(&bob_sync, conversation, true).await;
    alice_sync.stop().await;
    bob_sync.stop().await;
}

/// The same when a friend is blocked (final review of task 12): read only
/// at once on both sides, and at the next connection of a device away; the
/// one blocked sees a friendship ended, never the block; the block lifted,
/// it stays read only until they are friends again.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL"]
async fn a_friend_blocked_makes_the_dm_read_only_on_both_sides() {
    let server = Server::spawn().await;
    let (alice, bob, alice_sync, bob_sync, conversation) = joined_dm(&server).await;
    alice.client.block(bob.user_id()).await.unwrap();
    read_only(&alice_sync, conversation, true).await;
    read_only(&bob_sync, conversation, true).await;
    let seen = bob.client.friends().await.unwrap();
    assert!(seen.friends.is_empty() && seen.blocked.is_empty());

    alice.client.unblock(bob.user_id()).await.unwrap();
    let after = alice.client.friends().await.unwrap();
    assert!(after.blocked.is_empty() && after.friends.is_empty());
    for running in [&alice_sync, &bob_sync] {
        let view = running.sync.conversation(conversation).await.unwrap();
        assert!(view.unwrap().read_only, "not friends again");
    }
    befriend(&alice, &bob).await;
    read_only(&alice_sync, conversation, false).await;
    read_only(&bob_sync, conversation, false).await;

    // Bob away when he is blocked: read only at his next connection.
    bob_sync.stop().await;
    alice.client.block(bob.user_id()).await.unwrap();
    read_only(&alice_sync, conversation, true).await;
    let bob_sync = start(&bob).await;
    read_only(&bob_sync, conversation, true).await;
    alice_sync.stop().await;
    bob_sync.stop().await;
}

/// Manual check of task 12 (ADR 0006): a device added after the start of a
/// DM holds it from its join, which its view says; the devices there from
/// the creation hold all of it.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL"]
async fn a_device_added_later_says_where_its_history_starts() {
    async fn history_from(running: &Running, conversation: Uuid) -> u64 {
        running
            .sync
            .conversation(conversation)
            .await
            .unwrap()
            .unwrap()
            .history_from_seq
    }
    let server = Server::spawn().await;
    let (_alice, bob, alice_sync, bob_sync, conversation) = joined_dm(&server).await;
    let before = format!("before-{}", Uuid::new_v4());
    alice_sync
        .sync
        .send_text(conversation, &before)
        .await
        .unwrap();
    bob_sync.reads(conversation, &before).await;

    let laptop = second_device(&server, &bob, conversation).await;
    let after = format!("after-{}", Uuid::new_v4());
    alice_sync
        .sync
        .send_text(conversation, &after)
        .await
        .unwrap();
    laptop.reads(conversation, &after).await;
    assert_eq!(laptop.texts(conversation).await, [after]);
    let from = history_from(&laptop, conversation).await;
    assert!(from > 1, "the laptop holds the DM from its join: {from}");
    let first = laptop
        .sync
        .messages(conversation, None, 100)
        .await
        .unwrap()
        .first()
        .map(|row| row.seq)
        .unwrap();
    assert!(first > from, "its rows follow its join");
    assert_eq!(history_from(&alice_sync, conversation).await, 0);
    assert_eq!(history_from(&bob_sync, conversation).await, 0);
    alice_sync.stop().await;
    bob_sync.stop().await;
    laptop.stop().await;
}
