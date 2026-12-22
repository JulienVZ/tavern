// SPDX-License-Identifier: AGPL-3.0-or-later

//! Tests of what the messaging screens read from the store (task 12):
//! schema 11, the unread messages and their cursor, the pages of rows, the
//! names of users, the outbox's failures and the trust history.

use rusqlite::OptionalExtension;
use uuid::Uuid;

use super::sync::*;
use super::{Binding, DATABASE_FILE, LocalStore, LocalStoreError, StoredText, store_text};

const NOW_MS: u64 = 1_794_000_000_000;

fn binding() -> Binding {
    Binding {
        user_id: ME,
        device_id: MY_DEVICE,
    }
}

const ME: Uuid = Uuid::from_u128(0x0000_0000_0000_7000_8000_0000_0000_0001);
const MY_DEVICE: Uuid = Uuid::from_u128(0x0000_0000_0000_7000_8000_0000_0000_00d1);
const BOB: Uuid = Uuid::from_u128(0x0000_0000_0000_7000_8000_0000_0000_0b0b);
const BOB_DEVICE: Uuid = Uuid::from_u128(0x0000_0000_0000_7000_8000_0000_0000_0bd1);
const MY_OTHER_DEVICE: Uuid = Uuid::from_u128(0x0000_0000_0000_7000_8000_0000_0000_00d2);
const CONVERSATION: Uuid = Uuid::from_u128(0x0000_0000_0000_7000_8000_0000_0000_c001);

fn store() -> (tempfile::TempDir, LocalStore) {
    let dir = tempfile::tempdir().unwrap();
    let store =
        LocalStore::open_unencrypted(&dir.path().join(DATABASE_FILE), binding(), NOW_MS).unwrap();
    (dir, store)
}

async fn with<T: Send + 'static>(
    store: &LocalStore,
    work: impl FnOnce(&rusqlite::Transaction<'_>) -> Result<T, LocalStoreError> + Send + 'static,
) -> Result<T, LocalStoreError> {
    store.transaction(work).await
}

fn text(
    transaction: &rusqlite::Transaction<'_>,
    seq: u64,
    device: Uuid,
    user: Option<Uuid>,
) -> Result<(), LocalStoreError> {
    store_text(
        transaction,
        &StoredText {
            conversation: CONVERSATION,
            seq,
            sender_device: Some(device),
            sender_user: user,
            sent_at_ms: NOW_MS + seq,
            body: b"text",
        },
    )
}

fn count(transaction: &rusqlite::Transaction<'_>, sql: &str) -> Result<i64, LocalStoreError> {
    transaction
        .query_row(sql, [], |row| row.get(0))
        .map_err(|error| super::database(&error))
}

/// Schema 11: a store of version 10 keeps every row; the read cursor starts
/// at the last row (nothing unread after the upgrade); each sender is the
/// account for its own rows (this device's, an outbox entry's, another
/// device of the account), the user of a pinned device otherwise.
#[tokio::test]
async fn a_store_of_version_10_takes_the_screens() {
    use super::migrations::{LATEST_VERSION, MIGRATIONS, upgrade};
    let (_dir, store) = store();
    let before = store
        .run(move |connection| {
            let tables: Vec<String> = connection
                .prepare(
                    "SELECT name FROM sqlite_master WHERE type = 'table' \
                     AND name NOT LIKE 'sqlite_%'",
                )
                .and_then(|mut statement| {
                    statement
                        .query_map([], |row| row.get(0))?
                        .collect::<Result<_, _>>()
                })
                .map_err(|error| super::database(&error))?;
            connection
                .execute_batch("PRAGMA foreign_keys = OFF")
                .map_err(|error| super::database(&error))?;
            for table in tables {
                connection
                    .execute_batch(&format!("DROP TABLE \"{table}\""))
                    .map_err(|error| super::database(&error))?;
            }
            connection
                .execute_batch("PRAGMA foreign_keys = ON")
                .map_err(|error| super::database(&error))?;
            connection
                .execute_batch(MIGRATIONS[0])
                .map_err(|error| super::database(&error))?;
            connection
                .pragma_update(None, "user_version", 1)
                .map_err(|error| super::database(&error))?;
            upgrade(connection, 1, 10)?;
            connection
                .execute(
                    "INSERT INTO store_info (id, user_id, device_id, created_at_ms) \
                     VALUES (1, ?1, ?2, 1)",
                    [ME.as_bytes().as_slice(), MY_DEVICE.as_bytes().as_slice()],
                )
                .map_err(|error| super::database(&error))?;
            connection
                .execute(
                    "INSERT INTO conversations (conversation_id, state, generation, cursor, \
                     acked_seq, read_only, tries, creations_refused, report, report_sends, \
                     created_at_ms, updated_at_ms, recreation_requested) \
                     VALUES (?1, 1, 0, 12, 12, 0, 0, 0, 0, 0, 5, 5, 0)",
                    [CONVERSATION.as_bytes().as_slice()],
                )
                .map_err(|error| super::database(&error))?;
            connection
                .execute(
                    "INSERT INTO device_keys (user_id, device_id, signature_key, pinned_at_ms) \
                     VALUES (?1, ?2, zeroblob(32), 1), (?3, ?4, zeroblob(32), 1)",
                    [
                        BOB.as_bytes().as_slice(),
                        BOB_DEVICE.as_bytes().as_slice(),
                        ME.as_bytes().as_slice(),
                        MY_OTHER_DEVICE.as_bytes().as_slice(),
                    ],
                )
                .map_err(|error| super::database(&error))?;
            let unknown = Uuid::from_u128(0xdead);
            for (seq, device, outbox, kind) in [
                (1_i64, MY_DEVICE, None, 1_i64),
                (2, BOB_DEVICE, Some(7_i64), 1),
                (3, BOB_DEVICE, None, 1),
                (4, MY_OTHER_DEVICE, None, 1),
                (5, unknown, None, 1),
                (6, BOB_DEVICE, None, 2),
            ] {
                connection
                    .execute(
                        "INSERT INTO messages (conversation_id, seq, sender_device_id, \
                         sent_at_ms, body, kind, outbox_id) VALUES (?1, ?2, ?3, 1, x'00', ?4, ?5)",
                        rusqlite::params![
                            CONVERSATION.as_bytes().as_slice(),
                            seq,
                            device.as_bytes().as_slice(),
                            kind,
                            outbox,
                        ],
                    )
                    .map_err(|error| super::database(&error))?;
            }
            connection
                .execute(
                    "INSERT INTO messages (conversation_id, seq, sent_at_ms, body, kind, \
                     gap_until) VALUES (?1, 10, 1, x'', 3, 12)",
                    [CONVERSATION.as_bytes().as_slice()],
                )
                .map_err(|error| super::database(&error))?;
            let before: i64 = connection
                .query_row("SELECT count(*) FROM messages", [], |row| row.get(0))
                .map_err(|error| super::database(&error))?;
            upgrade(connection, 10, LATEST_VERSION)?;
            Ok(before)
        })
        .await
        .unwrap();
    let (after, cursor, senders, unread, failure_column) = with(&store, |tx| {
        let after = count(tx, "SELECT count(*) FROM messages")?;
        let cursor = count(tx, "SELECT read_up_to_seq FROM conversations")?;
        let senders: Vec<(i64, Option<Vec<u8>>)> = tx
            .prepare("SELECT seq, sender_user FROM messages ORDER BY seq")
            .and_then(|mut statement| {
                statement
                    .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))?
                    .collect::<Result<_, _>>()
            })
            .map_err(|error| super::database(&error))?;
        let unread = unread(tx, CONVERSATION, ME)?;
        let failure_column = count(
            tx,
            "SELECT count(*) FROM pragma_table_info('outbox') WHERE name = 'failure'",
        )?;
        Ok((after, cursor, senders, unread, failure_column))
    })
    .await
    .unwrap();
    assert_eq!(before, 7);
    assert_eq!(after, before, "no row lost");
    assert_eq!(
        cursor, 12,
        "the read cursor starts at the end of the last gap"
    );
    assert_eq!(unread, 0, "nothing unread after the upgrade");
    assert_eq!(failure_column, 1);
    let me = Some(ME.as_bytes().to_vec());
    let bob = Some(BOB.as_bytes().to_vec());
    assert_eq!(
        senders,
        [
            (1, me.clone()),
            (2, me.clone()),
            (3, bob.clone()),
            (4, me),
            (5, None),
            (6, bob),
            (10, None),
        ]
    );
}

/// A message this account sent, acknowledged on this device or found in
/// the sequence (on another device of the account), is never unread; a
/// gap, a generation's line, an unreadable row of its own are never
/// counted; the cursor never moves back nor past the last row.
#[tokio::test]
async fn own_messages_are_never_unread() {
    let (_dir, store) = store();
    let (unread_counts, moved) = with(&store, |tx| {
        put_conversation(
            tx,
            &Conversation::new(CONVERSATION, State::Joined, NOW_MS),
            NOW_MS,
        )?;
        let mut counts = Vec::new();
        // Sent here, acknowledged.
        let local = queue_message(tx, CONVERSATION, Uuid::new_v4(), b"mine", NOW_MS)?;
        deliver_outbox(tx, local, 1, MY_DEVICE, ME, NOW_MS)?;
        counts.push(unread(tx, CONVERSATION, ME)?);
        // Sent from another device of the account, found in the sequence.
        text(tx, 2, MY_OTHER_DEVICE, Some(ME))?;
        counts.push(unread(tx, CONVERSATION, ME)?);
        // Unreadable, from this device.
        store_unreadable(tx, CONVERSATION, 3, Some(MY_DEVICE), NOW_MS)?;
        counts.push(unread(tx, CONVERSATION, ME)?);
        // A gap and a generation's line.
        store_gap(tx, CONVERSATION, 4, 6, NOW_MS)?;
        put_generation_line(tx, CONVERSATION, 1, 7, None, NOW_MS)?;
        counts.push(unread(tx, CONVERSATION, ME)?);
        // Bob's text, and an unreadable row of unknown sender.
        text(tx, 8, BOB_DEVICE, Some(BOB))?;
        store_unreadable(tx, CONVERSATION, 9, Some(BOB_DEVICE), NOW_MS)?;
        counts.push(unread(tx, CONVERSATION, ME)?);
        // Read up to 8: one left.
        let moved_to_8 = mark_read(tx, CONVERSATION, 8)?;
        counts.push(unread(tx, CONVERSATION, ME)?);
        // Never back.
        let moved_back = mark_read(tx, CONVERSATION, 2)?;
        counts.push(unread(tx, CONVERSATION, ME)?);
        // Never past the last row: a later row is unread.
        let moved_past = mark_read(tx, CONVERSATION, 1_000)?;
        text(tx, 10, BOB_DEVICE, Some(BOB))?;
        counts.push(unread(tx, CONVERSATION, ME)?);
        let read: i64 = tx
            .query_row(
                "SELECT read_up_to_seq FROM conversations WHERE conversation_id = ?1",
                [CONVERSATION.as_bytes().as_slice()],
                |row| row.get(0),
            )
            .map_err(|error| super::database(&error))?;
        Ok((counts, (moved_to_8, moved_back, moved_past, read)))
    })
    .await
    .unwrap();
    assert_eq!(unread_counts, [0, 0, 0, 0, 2, 1, 1, 1]);
    assert_eq!(moved, (true, false, true, 9));
}

/// Rows after a number come in order, the first `limit`; before a number,
/// the latest `limit`, in order too. Generation lines are rows.
#[tokio::test]
async fn pages_of_rows_before_and_after() {
    let (_dir, store) = store();
    let (after, before, last) = with(&store, |tx| {
        put_conversation(
            tx,
            &Conversation::new(CONVERSATION, State::Joined, NOW_MS),
            NOW_MS,
        )?;
        for seq in 1..=5 {
            text(tx, seq, BOB_DEVICE, Some(BOB))?;
        }
        put_generation_line(tx, CONVERSATION, 1, 6, None, NOW_MS)?;
        text(tx, 7, BOB_DEVICE, Some(BOB))?;
        let after: Vec<u64> = messages(tx, CONVERSATION, Page::After(2), 3)?
            .into_iter()
            .map(|row| row.seq)
            .collect();
        let before: Vec<u64> = messages(tx, CONVERSATION, Page::Before(Some(7)), 3)?
            .into_iter()
            .map(|row| row.seq)
            .collect();
        let last = last_activity(tx, CONVERSATION)?.map(|row| (row.seq, row.sender_user));
        Ok((after, before, last))
    })
    .await
    .unwrap();
    assert_eq!(after, [3, 4, 5]);
    assert_eq!(before, [4, 5, 6]);
    assert_eq!(last, Some((7, Some(BOB))));
}

/// The names the friend list showed are kept, the last ones seen.
#[tokio::test]
async fn names_are_kept_as_last_seen() {
    let (_dir, store) = store();
    let name = |handle: &str| UserName {
        user_id: BOB,
        handle: handle.to_owned(),
        display_name: format!("{handle} name"),
    };
    let (first, second) = with(&store, move |tx| {
        see_user_names(tx, &[name("bob")], NOW_MS)?;
        let first = user_name(tx, BOB)?;
        see_user_names(tx, &[name("bobby")], NOW_MS + 1)?;
        Ok((first, user_name(tx, BOB)?))
    })
    .await
    .unwrap();
    assert_eq!(first.map(|name| name.handle), Some("bob".to_owned()));
    assert_eq!(second.map(|name| name.handle), Some("bobby".to_owned()));
}

/// An outbox entry keeps why it failed; the store reset is acknowledged
/// once, never moved back.
#[tokio::test]
async fn outbox_failures_and_the_store_reset_are_kept() {
    let (_dir, store) = store();
    let (failure, unseen_before, unseen_after) = with(&store, |tx| {
        put_conversation(
            tx,
            &Conversation::new(CONVERSATION, State::Joined, NOW_MS),
            NOW_MS,
        )?;
        let local = queue_message(tx, CONVERSATION, Uuid::new_v4(), b"refused", NOW_MS)?;
        let mut entry = outbox_entry(tx, local)?.unwrap();
        entry.status = OutboxStatus::Failed;
        entry.failure = Some(OutboxFailure::RefusedPermanently);
        update_outbox(tx, &entry)?;
        let failure = outbox_entry(tx, local)?.and_then(|entry| entry.failure);
        tx.execute(
            "INSERT INTO client_state (name, value) VALUES ('store_reset_at_ms', ?1)",
            [i64::try_from(NOW_MS).unwrap()],
        )
        .map_err(|error| super::database(&error))?;
        let unseen_before = store_reset_unseen(tx)?;
        acknowledge_store_reset(tx)?;
        let unseen_after = store_reset_unseen(tx)?;
        let seen: Option<i64> = tx
            .query_row(
                "SELECT value FROM client_state WHERE name = 'store_reset_seen_at_ms'",
                [],
                |row| row.get(0),
            )
            .optional()
            .map_err(|error| super::database(&error))?;
        assert_eq!(seen, Some(i64::try_from(NOW_MS).unwrap()));
        Ok((failure, unseen_before, unseen_after))
    })
    .await
    .unwrap();
    assert_eq!(failure, Some(OutboxFailure::RefusedPermanently));
    assert_eq!(unseen_before, Some(NOW_MS));
    assert_eq!(unseen_after, None);
}

/// The trust history with a user: pins, a change seen then kept, the
/// verification, latest first.
#[tokio::test]
async fn the_trust_history_is_latest_first() {
    let (_dir, store) = store();
    let (history, devices) = with(&store, |tx| {
        pin_identity_key(tx, BOB, &[1; 32], NOW_MS)?;
        pin_devices(tx, &[(BOB, BOB_DEVICE, vec![2; 32])], NOW_MS + 1)?;
        mark_verified(tx, BOB, NOW_MS + 2)?;
        Ok((trust_history(tx, BOB)?, pinned_devices(tx, BOB)?))
    })
    .await
    .unwrap();
    assert_eq!(
        history,
        [
            (NOW_MS + 2, TrustEvent::Verified),
            (NOW_MS + 1, TrustEvent::DevicePinned { device: BOB_DEVICE }),
            (NOW_MS, TrustEvent::IdentityPinned),
        ]
    );
    assert_eq!(devices.len(), 1);
    assert_eq!(devices[0].device_id, BOB_DEVICE);
    assert_eq!(devices[0].pinned_at_ms, NOW_MS + 1);
    assert!(devices[0].changes_seen_at_ms.is_empty());
}

/// The banner of a store reset comes back after a new reset only.
#[tokio::test]
async fn a_new_store_reset_shows_again() {
    let (_dir, store) = store();
    let seen = with(&store, |tx| {
        let reset = |tx: &rusqlite::Transaction<'_>, at: u64| {
            tx.execute(
                "INSERT INTO client_state (name, value) VALUES ('store_reset_at_ms', ?1) \
                 ON CONFLICT (name) DO UPDATE SET value = excluded.value",
                [i64::try_from(at).unwrap()],
            )
            .map_err(|error| super::database(&error))
        };
        let mut seen = vec![store_reset_unseen(tx)?];
        reset(tx, NOW_MS)?;
        seen.push(store_reset_unseen(tx)?);
        acknowledge_store_reset(tx)?;
        seen.push(store_reset_unseen(tx)?);
        reset(tx, NOW_MS + 10)?;
        seen.push(store_reset_unseen(tx)?);
        // Without a reset recorded, nothing is acknowledged ahead.
        tx.execute(
            "DELETE FROM client_state WHERE name LIKE 'store_reset_%'",
            [],
        )
        .map_err(|error| super::database(&error))?;
        acknowledge_store_reset(tx)?;
        reset(tx, NOW_MS + 20)?;
        seen.push(store_reset_unseen(tx)?);
        Ok(seen)
    })
    .await
    .unwrap();
    assert_eq!(
        seen,
        [
            None,
            Some(NOW_MS),
            None,
            Some(NOW_MS + 10),
            Some(NOW_MS + 20)
        ]
    );
}

/// Unread messages are counted rows, never a difference of numbers: a
/// restore skips 2^32 of them.
#[tokio::test]
async fn unread_messages_are_rows_across_a_restore() {
    let (_dir, store) = store();
    let unread = with(&store, |tx| {
        put_conversation(
            tx,
            &Conversation::new(CONVERSATION, State::Joined, NOW_MS),
            NOW_MS,
        )?;
        text(tx, 1, BOB_DEVICE, Some(BOB))?;
        text(tx, (1 << 32) + 1, BOB_DEVICE, Some(BOB))?;
        let before = unread(tx, CONVERSATION, ME)?;
        mark_read(tx, CONVERSATION, 1)?;
        Ok((before, unread(tx, CONVERSATION, ME)?))
    })
    .await
    .unwrap();
    assert_eq!(unread, (2, 1));
}

/// Schema 13: a decision to keep the pinned keys made before it stays, its
/// cause unknown; a cause never stands without the decision, and only for
/// the two alarms it answers.
#[tokio::test]
async fn a_decision_kept_before_version_13_has_no_cause() {
    use super::migrations::{MIGRATIONS, upgrade};
    let (_dir, store) = store();
    store
        .run(|connection| {
            // Back to version 12: the column of version 13 alone.
            connection
                .execute_batch("ALTER TABLE conversations DROP COLUMN recreate_cause")
                .and_then(|()| connection.pragma_update(None, "user_version", 12))
                .and_then(|()| {
                    connection.execute(
                        "INSERT INTO conversations (conversation_id, state, generation, cursor, \
                         acked_seq, read_only, tries, creations_refused, report, report_sends, \
                         created_at_ms, updated_at_ms, recreation_requested, recreate_pinned, \
                         alarm_generation) \
                         VALUES (?1, 1, 4, 12, 12, 0, 0, 0, 0, 0, 5, 5, 0, 1, 4)",
                        [CONVERSATION.as_bytes().as_slice()],
                    )
                })
                .map_err(|error| super::database(&error))?;
            assert_eq!(MIGRATIONS.len(), 13);
            upgrade(connection, 12, 13)
        })
        .await
        .unwrap();
    let kept = with(&store, |tx| conversation(tx, CONVERSATION))
        .await
        .unwrap()
        .unwrap();
    assert_eq!((kept.recreate_pinned, kept.recreate_cause), (Some(4), None));
    for refused in [
        "UPDATE conversations SET recreate_cause = 1",
        "UPDATE conversations SET recreate_pinned = 0, alarm_generation = NULL, recreate_cause = 6",
    ] {
        let done = with(&store, move |tx| {
            tx.execute_batch(refused)
                .map_err(|error| super::database(&error))
        })
        .await;
        assert!(done.is_err(), "{refused}");
    }
}
