// SPDX-License-Identifier: AGPL-3.0-or-later

//! The tests that run the server's purge (ADR 0019, task 10b), in a binary
//! of their own and one at a time. The purge deletes, in the whole shared
//! test database, every stored message each device acknowledged: run beside
//! other tests, it took the rows they counted (the CI failure of
//! `out_of_sync_twice_breaks_the_conversation`, 2026-12-08). Cargo runs the
//! test binaries one after the other.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "tests panic on failure"
)]

use std::time::Duration;

use tavern_client_core::{ConversationState, MessageContent};
use tavern_e2e_tests::Server;
use tavern_e2e_tests::messaging::{
    befriend, dm, joined_dm, person, person_at, settled, start, until,
};
use tavern_e2e_tests::proxy::Proxy;
use tavern_protocol::gateway::v1::server_frame::Payload as ServerPayload;

/// One test of this binary at a time: each counts what its own purge
/// deleted.
static ALONE: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

/// Test 7: messages purged before Alice read them: back, she finds the gap,
/// resyncs, shows it, and reads what follows.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL"]
async fn messages_purged_leave_a_gap() {
    let _alone = ALONE.lock().await;
    let server = Server::spawn().await;
    let (alice, bob, alice_sync, bob_sync, conversation) = joined_dm(&server).await;
    alice_sync.stop().await;
    let cursor: i64 = sqlx::query_scalar("SELECT last_seq FROM conversations WHERE id = $1")
        .bind(conversation)
        .fetch_one(&server.state.db)
        .await
        .unwrap();
    for text in ["purged one", "purged two"] {
        bob_sync.sync.send_text(conversation, text).await.unwrap();
    }
    until("sequenced", Duration::from_secs(60), || async {
        let last: i64 = sqlx::query_scalar("SELECT last_seq FROM conversations WHERE id = $1")
            .bind(conversation)
            .fetch_one(&server.state.db)
            .await
            .unwrap();
        last >= cursor + 2
    })
    .await;
    // Bob reads his own messages (his engine started again reads from its
    // cursor) and acknowledges them: only Alice misses what is purged.
    bob_sync.stop().await;
    let bob_sync = start(&bob).await;
    until("acknowledged by Bob", Duration::from_secs(60), || async {
        let acked: i64 = sqlx::query_scalar(
            "SELECT acked_seq FROM conversation_devices \
             WHERE conversation_id = $1 AND device_id = $2",
        )
        .bind(conversation)
        .bind(bob.device_id())
        .fetch_one(&server.state.db)
        .await
        .unwrap();
        acked >= cursor + 2
    })
    .await;
    sqlx::query(
        "UPDATE messages SET expires_at = now() - interval '1 second' \
         WHERE conversation_id = $1 AND seq > $2",
    )
    .bind(conversation)
    .bind(cursor)
    .execute(&server.state.db)
    .await
    .unwrap();
    assert!(
        tavern_server::purge::purge(&server.state.db)
            .await
            .unwrap()
            .messages
            >= 2
    );
    bob_sync
        .sync
        .send_text(conversation, "after the purge")
        .await
        .unwrap();
    let alice_sync = start(&alice).await;
    until("resynced", Duration::from_secs(120), || async {
        alice_sync.state(conversation).await == Some(ConversationState::Joined)
            && !alice_sync.gaps(conversation).await.is_empty()
    })
    .await;
    let texts = alice_sync.texts(conversation).await;
    assert!(
        !texts.iter().any(|text| text.starts_with("purged")),
        "{texts:?}"
    );
    settled(&alice_sync, &bob_sync, conversation).await;
    alice_sync.stop().await;
    bob_sync.stop().await;
}

/// Review of 10b, important 2: a message accepted at n, its acknowledgement
/// lost; before it is sent again, the device resyncs (n purged: a gap that
/// covers it). Encrypted again for the new group with the same id, it gets
/// the original acknowledgement at n, inside the gap: the gap is cut around
/// it, the text shown at n, the outbox never held.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL"]
async fn a_lost_acknowledgement_inside_a_resync_gap_is_placed_in_it() {
    let _alone = ALONE.lock().await;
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
    let mut acks = 0;
    proxy.hold_back(move |payload| {
        if matches!(payload, ServerPayload::SendMessageAck(_)) {
            acks += 1;
            acks == 1
        } else {
            false
        }
    });
    alice_sync
        .sync
        .send_text(conversation, "covered")
        .await
        .unwrap();
    bob_sync.reads(conversation, "covered").await;
    let n: i64 = sqlx::query_scalar("SELECT last_seq FROM conversations WHERE id = $1")
        .bind(conversation)
        .fetch_one(&server.state.db)
        .await
        .unwrap();
    // Bob acknowledges it; then it is purged, and Bob writes again: Alice
    // finds a gap at n and resyncs.
    until("acknowledged by Bob", Duration::from_secs(60), || async {
        let acked: i64 = sqlx::query_scalar(
            "SELECT acked_seq FROM conversation_devices \
             WHERE conversation_id = $1 AND device_id = $2",
        )
        .bind(conversation)
        .bind(bob.device_id())
        .fetch_one(&server.state.db)
        .await
        .unwrap();
        acked >= n
    })
    .await;
    sqlx::query(
        "UPDATE messages SET expires_at = now() - interval '1 second' \
         WHERE conversation_id = $1 AND seq = $2",
    )
    .bind(conversation)
    .bind(n)
    .execute(&server.state.db)
    .await
    .unwrap();
    tavern_server::purge::purge(&server.state.db).await.unwrap();
    bob_sync
        .sync
        .send_text(conversation, "after it")
        .await
        .unwrap();
    until(
        "sent again and placed",
        Duration::from_secs(120),
        || async {
            alice_sync
                .sync
                .conversation(conversation)
                .await
                .unwrap()
                .is_some_and(|view| {
                    view.outgoing.is_empty() && view.state == ConversationState::Joined
                })
                && !alice_sync.gaps(conversation).await.is_empty()
        },
    )
    .await;
    let rows = alice_sync
        .sync
        .messages(conversation, None, 100)
        .await
        .unwrap();
    let n = u64::try_from(n).unwrap();
    let at_n = rows.iter().find(|row| row.seq == n).unwrap();
    assert_eq!(at_n.content, MessageContent::Text("covered".to_owned()));
    assert!(
        rows.iter().all(|row| match row.content {
            MessageContent::Gap { until } => !(row.seq..=until).contains(&n),
            _ => true,
        }),
        "no gap over it: {rows:?}"
    );
    let sends: Vec<_> = alice_sync
        .sync
        .messages_sent()
        .into_iter()
        .rev()
        .take(2)
        .collect();
    assert_eq!(sends[0].outcome, format!("accepted {n}"), "{sends:?}");
    assert_eq!(sends[1].outcome, "unknown", "{sends:?}");
    assert_eq!(sends[0].client_message_id, sends[1].client_message_id);
    assert_ne!(
        sends[0].ciphertext_hash, sends[1].ciphertext_hash,
        "encrypted again"
    );
    assert_eq!(
        bob_sync
            .texts(conversation)
            .await
            .iter()
            .filter(|text| *text == "covered")
            .count(),
        1
    );
    alice_sync.stop().await;
    bob_sync.stop().await;
}
