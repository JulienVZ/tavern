// SPDX-License-Identifier: AGPL-3.0-or-later

//! Tests of what the sync engine keeps in the store (schema versions 5 to 8,
//! ADR 0019, tasks 10b and 10c).

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "tests panic on failure"
)]

use std::path::Path;

use uuid::Uuid;

/// This account, in the tests of the store.
const ME: Uuid = Uuid::from_u128(0xA11CE);

use super::sync::*;
use super::{Binding, DATABASE_FILE, LocalStore, LocalStoreError};

const NOW_MS: u64 = 1_794_000_000_000;
const DAY_MS: u64 = 24 * 60 * 60 * 1000;

fn binding() -> Binding {
    Binding {
        user_id: Uuid::from_u128(0x0000_0000_0000_7000_8000_0000_0000_0001),
        device_id: Uuid::from_u128(0x0000_0000_0000_7000_8000_0000_0000_00d1),
    }
}

fn conversation_id(n: u128) -> Uuid {
    Uuid::from_u128(0x0000_0000_0000_7000_8000_0000_0000_c000 + n)
}

/// A store without encryption, to read its file.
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

async fn known(store: &LocalStore, id: Uuid) {
    with(store, move |tx| {
        put_conversation(tx, &Conversation::new(id, State::Joined, NOW_MS), NOW_MS)
    })
    .await
    .unwrap();
}

fn file_bytes(path: &Path) -> Vec<u8> {
    let mut bytes = std::fs::read(path).unwrap();
    if let Ok(more) = std::fs::read(path.with_file_name(format!("{DATABASE_FILE}-wal"))) {
        bytes.extend(more);
    }
    bytes
}

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    haystack
        .windows(needle.len())
        .any(|window| window == needle)
}

/// Every state, and every value of the other fields, reads back as written;
/// a conversation is replaced as a whole.
#[tokio::test]
async fn a_conversation_reads_back_as_written() {
    let (_dir, store) = store();
    let states = [
        State::NoGroup,
        State::Creating,
        State::AwaitingWelcome,
        State::Joined,
        State::Resyncing,
        State::Joining,
        State::Outside,
        State::BeingRemoved { proposal: 42 },
        State::Unjoinable,
        State::NeedsRecreation,
        State::Broken(BrokenCause::Alarm),
        State::Broken(BrokenCause::ResyncBounds),
    ];
    let reports = [
        Report::None,
        Report::ToSend,
        Report::Sent,
        Report::RetryAt(NOW_MS + 5),
        Report::Done,
    ];
    let mut written = Vec::new();
    for (n, state) in states.into_iter().enumerate() {
        let mut conversation = Conversation::new(conversation_id(n as u128), state, NOW_MS - 7);
        conversation.generation = n as u64;
        conversation.cursor = 10 + n as u64;
        conversation.acked_seq = 9;
        conversation.read_only = n % 2 == 0;
        conversation.failed_epoch = (n % 3 == 0).then_some(4);
        conversation.tries = (n % 2 == 1).then_some((5, 2));
        conversation.creations_refused = u32::from(n == 2);
        conversation.leaf_updated_at_ms = Some(NOW_MS - DAY_MS);
        conversation.report = reports[n % reports.len()];
        conversation.report_sends = (n % 3) as u32;
        written.push(conversation);
    }
    let all = written.clone();
    with(&store, move |tx| {
        for conversation in &all {
            put_conversation(tx, conversation, NOW_MS)?;
        }
        Ok(())
    })
    .await
    .unwrap();
    let read = with(&store, |tx| conversations(tx)).await.unwrap();
    assert_eq!(read, written);

    // Replaced as a whole.
    let mut changed = written[3].clone();
    changed.state = State::BeingRemoved { proposal: 17 };
    changed.report = Report::None;
    let again = changed.clone();
    let id = changed.id;
    let read = with(&store, move |tx| {
        put_conversation(tx, &again, NOW_MS)?;
        conversation(tx, id)
    })
    .await
    .unwrap();
    assert_eq!(read, Some(changed));
    assert_eq!(
        with(&store, |tx| conversation(tx, conversation_id(99)))
            .await
            .unwrap(),
        None
    );
}

/// The schema refuses what the types cannot say: a removal without its
/// proposal, a broken conversation without its cause, a cursor behind the
/// acknowledgement, a report to retry without a time.
#[tokio::test]
async fn the_schema_refuses_inconsistent_states() {
    let (_dir, store) = store();
    let columns = "conversation_id, state, removal_seq, broken_cause, generation, cursor, \
        acked_seq, read_only, tries, creations_refused, report, report_sends, \
        report_retry_at_ms, created_at_ms, updated_at_ms";
    for values in [
        "8, NULL, NULL, 0, 0, 0, 0, 0, 0, 0, 0, NULL",
        "4, 3, NULL, 0, 0, 0, 0, 0, 0, 0, 0, NULL",
        "11, NULL, NULL, 0, 0, 0, 0, 0, 0, 0, 0, NULL",
        "4, NULL, 2, 0, 0, 0, 0, 0, 0, 0, 0, NULL",
        "4, NULL, NULL, 0, 3, 4, 0, 0, 0, 0, 0, NULL",
        "4, NULL, NULL, 0, 0, 0, 0, 0, 0, 3, 0, NULL",
        "4, NULL, NULL, 0, 0, 0, 0, 0, 0, 0, 3, 5",
        "12, NULL, NULL, 0, 0, 0, 0, 0, 0, 0, 0, NULL",
    ] {
        let sql =
            format!("INSERT INTO conversations ({columns}) VALUES (zeroblob(16), {values}, 1, 1)");
        let result = store
            .run(move |connection| {
                connection
                    .execute_batch(&sql)
                    .map_err(|error| super::database(&error))
            })
            .await;
        assert!(result.is_err(), "accepted: {values}");
    }
}

/// The cursor moves only from the value the caller read (invariant 1).
#[tokio::test]
async fn the_cursor_moves_only_from_where_it_was_read() {
    let (_dir, store) = store();
    let id = conversation_id(1);
    known(&store, id).await;
    let moves = with(&store, move |tx| {
        Ok([
            advance_cursor(tx, id, 0, 1, NOW_MS)?,
            advance_cursor(tx, id, 0, 2, NOW_MS)?,
            advance_cursor(tx, id, 1, 1, NOW_MS)?,
            advance_cursor(tx, id, 1, 3, NOW_MS)?,
        ])
    })
    .await
    .unwrap();
    assert_eq!(moves, [true, false, false, true]);
    let cursor = with(&store, move |tx| conversation(tx, id)).await.unwrap();
    assert_eq!(cursor.unwrap().cursor, 3);
}

fn a_commit(kind: CommitKind) -> PendingCommit {
    PendingCommit {
        kind,
        generation: 1,
        epoch: 4,
        commit: vec![1, 2, 3],
        commit_hash: [9; 32],
        welcome: (kind == CommitKind::Creation).then(|| vec![4]),
        group_info: vec![5, 6],
        seq: None,
        first_sent: None,
    }
}

/// One pending commit per conversation (invariant 4): kept, sent (its
/// first time kept), acknowledged, dropped; a second one is refused.
#[tokio::test]
async fn a_conversation_has_one_pending_commit_at_most() {
    let (_dir, store) = store();
    let id = conversation_id(1);
    known(&store, id).await;
    for kind in [
        CommitKind::Creation,
        CommitKind::Member,
        CommitKind::Join,
        CommitKind::Resync,
    ] {
        let commit = a_commit(kind);
        let kept = commit.clone();
        let read = with(&store, move |tx| {
            keep_pending_commit(tx, id, &kept, NOW_MS)?;
            pending_commit(tx, id)
        })
        .await
        .unwrap();
        assert_eq!(read, Some(commit.clone()));

        let second = with(&store, move |tx| {
            keep_pending_commit(tx, id, &a_commit(CommitKind::Member), NOW_MS)
        })
        .await;
        assert!(second.is_err(), "a second pending commit");

        let read = with(&store, move |tx| {
            pending_commit_sent(tx, id, NOW_MS, 5)?;
            pending_commit_sent(tx, id, NOW_MS + 1000, 30)?;
            pending_commit_acknowledged(tx, id, 12)?;
            pending_commit(tx, id)
        })
        .await
        .unwrap()
        .unwrap();
        assert_eq!(read.first_sent, Some((NOW_MS, 5)), "the first send kept");
        assert_eq!(read.seq, Some(12));
        let read = with(&store, move |tx| {
            drop_pending_commit(tx, id)?;
            pending_commit(tx, id)
        })
        .await
        .unwrap();
        assert_eq!(read, None);
    }
}

/// The resyncs caused by `OutOfSync` are counted over a window; those older
/// than 30 days are forgotten.
#[tokio::test]
async fn resyncs_are_counted_over_a_window() {
    let (_dir, store) = store();
    let (id, other) = (conversation_id(1), conversation_id(2));
    known(&store, id).await;
    known(&store, other).await;
    let counts = with(&store, move |tx| {
        record_resync(tx, id, NOW_MS - 40 * DAY_MS)?;
        record_resync(tx, id, NOW_MS - 20 * DAY_MS)?;
        record_resync(tx, other, NOW_MS - DAY_MS / 2)?;
        record_resync(tx, id, NOW_MS - DAY_MS / 2)?;
        Ok((
            resyncs_since(tx, id, NOW_MS - DAY_MS)?,
            resyncs_since(tx, id, NOW_MS - 30 * DAY_MS)?,
            resyncs_since(tx, id, 0)?,
        ))
    })
    .await
    .unwrap();
    // The one of 40 days ago was forgotten at the next record.
    assert_eq!(counts, (1, 2, 2));
}

/// The outbox keeps its order; an entry's ciphertext, failures, next try and
/// first send are written back; found by its ciphertext while waiting; once
/// in the sequence its text becomes a message with its local id.
#[tokio::test]
async fn the_outbox_moves_a_message_into_the_sequence() {
    let (_dir, store) = store();
    let id = conversation_id(1);
    let sender = binding().device_id;
    let entries = with(&store, move |tx| {
        let first = queue_message(tx, id, Uuid::from_u128(1), b"first", NOW_MS)?;
        let second = queue_message(tx, id, Uuid::from_u128(2), b"second", NOW_MS)?;
        queue_message(
            tx,
            conversation_id(2),
            Uuid::from_u128(3),
            b"elsewhere",
            NOW_MS,
        )?;
        assert!(first < second);
        outbox(tx, id)
    })
    .await
    .unwrap();
    assert_eq!(
        entries
            .iter()
            .map(|entry| entry.body.as_slice())
            .collect::<Vec<_>>(),
        [b"first".as_slice(), b"second"]
    );
    assert!(
        entries
            .iter()
            .all(|entry| entry.status == OutboxStatus::Waiting
                && entry.ciphertext.is_none()
                && entry.failures == 0)
    );

    let mut sent = entries[0].clone();
    sent.ciphertext = Some((vec![0xc1; 40], 1, 7));
    sent.failures = 2;
    sent.next_attempt_at_ms = Some(NOW_MS + 4000);
    sent.first_sent = Some((NOW_MS, 30));
    let written = sent.clone();
    let (found, unknown) = with(&store, move |tx| {
        update_outbox(tx, &written)?;
        Ok((
            outbox_by_ciphertext(tx, id, &[0xc1; 40])?,
            outbox_by_ciphertext(tx, id, &[0xc2; 40])?,
        ))
    })
    .await
    .unwrap();
    assert_eq!(found, Some(sent.clone()));
    assert_eq!(unknown, None);

    // A failed entry is not looked for in the sequence.
    let mut failed = sent.clone();
    failed.status = OutboxStatus::Failed;
    let written = failed.clone();
    let found = with(&store, move |tx| {
        update_outbox(tx, &written)?;
        outbox_by_ciphertext(tx, id, &[0xc1; 40])
    })
    .await
    .unwrap();
    assert_eq!(found, None);

    let local = sent.id;
    let (left, row) = with(&store, move |tx| {
        update_outbox(tx, &sent)?;
        deliver_outbox(tx, local, 5, sender, ME, NOW_MS + 10)?;
        let row: (Vec<u8>, i64, Option<i64>) = tx
            .query_row(
                "SELECT body, kind, outbox_id FROM messages WHERE conversation_id = ?1 AND seq = 5",
                [id.as_bytes().as_slice()],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )
            .map_err(|error| super::database(&error))?;
        Ok((outbox(tx, id)?, row))
    })
    .await
    .unwrap();
    assert_eq!(row, (b"first".to_vec(), 1, Some(local)));
    assert_eq!(left.len(), 1);
    assert_eq!(left[0].body, b"second");
    let again = with(&store, move |tx| {
        deliver_outbox(tx, local, 6, sender, ME, NOW_MS)
    })
    .await;
    assert!(again.is_err(), "delivered twice");
}

/// A message that cannot be decrypted, and numbers missed, are rows of the
/// conversation without a body; an empty range writes nothing.
#[tokio::test]
async fn unreadable_messages_and_gaps_are_rows_of_the_conversation() {
    let (_dir, store) = store();
    let id = conversation_id(1);
    let rows = with(&store, move |tx| {
        store_unreadable(tx, id, 3, Some(Uuid::from_u128(7)), NOW_MS)?;
        store_gap(tx, id, 4, 6, NOW_MS)?;
        // Widened once the resync that follows it is accepted.
        store_gap(tx, id, 4, 9, NOW_MS)?;
        store_gap(tx, id, 4, 5, NOW_MS)?;
        store_gap(tx, id, 10, 9, NOW_MS)?;
        store_gap(tx, id, 0, 0, NOW_MS)?;
        let mut statement = tx
            .prepare(
                "SELECT seq, kind, gap_until, length(body) FROM messages \
                 WHERE conversation_id = ?1 ORDER BY seq",
            )
            .map_err(|error| super::database(&error))?;
        let rows = statement
            .query_map([id.as_bytes().as_slice()], |row| {
                Ok((
                    row.get::<_, i64>(0)?,
                    row.get::<_, i64>(1)?,
                    row.get::<_, Option<i64>>(2)?,
                    row.get::<_, i64>(3)?,
                ))
            })
            .map_err(|error| super::database(&error))?
            .collect::<Result<Vec<_>, _>>()
            .map_err(|error| super::database(&error))?;
        Ok(rows)
    })
    .await
    .unwrap();
    assert_eq!(rows, [(3, 2, None, 0), (4, 3, Some(9), 0)]);
}

/// Review of 361a116..463d1e0, K1: an unreadable row gives way to the
/// text read at its number, never an error that would stall the reading;
/// a text already there is not replaced.
#[tokio::test]
async fn an_unreadable_row_gives_way_to_the_text() {
    let (_dir, store) = store();
    let id = conversation_id(1);
    let text = move |seq, body: &'static [u8]| super::StoredText {
        conversation: id,
        seq,
        sender_device: Some(Uuid::from_u128(7)),
        sender_user: Some(Uuid::from_u128(70)),
        sent_at_ms: NOW_MS,
        body,
    };
    let rows = with(&store, move |tx| {
        store_unreadable(tx, id, 3, Some(Uuid::from_u128(7)), NOW_MS)?;
        super::store_text(tx, &text(3, b"read"))?;
        messages(tx, id, Page::Before(None), 10)
    })
    .await
    .unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].kind, MessageKind::Text(b"read".to_vec()));
    let again = with(&store, move |tx| super::store_text(tx, &text(3, b"other"))).await;
    assert!(again.is_err(), "a text is never replaced");
}

/// The inbox: a Welcome is kept once whatever the replays; settled, its
/// bytes leave the file and its row stays until acknowledged, so that a
/// replay is still recognised; acknowledged first, it goes once settled.
#[tokio::test]
async fn the_inbox_keeps_a_welcome_once_and_erases_it() {
    let (dir, store) = store();
    let (first, second) = (Uuid::from_u128(0xa1), Uuid::from_u128(0xa2));
    let conversation = conversation_id(1);
    let payload: Vec<u8> = (0..64).map(|i| 0x80 ^ i).collect();
    let bytes = payload.clone();
    let received = with(&store, move |tx| {
        Ok([
            receive_welcome(tx, first, conversation, 7, &bytes, NOW_MS)?,
            receive_welcome(tx, first, conversation, 7, &bytes, NOW_MS + 1)?,
            receive_welcome(tx, second, conversation, 9, &bytes, NOW_MS + 2)?,
        ])
    })
    .await
    .unwrap();
    assert_eq!(
        received.each_ref().map(|received| received.new),
        [true, false, true]
    );
    assert!(received.iter().all(|received| received.dropped.is_empty()));
    store.erase_journal().await.unwrap();
    let path = dir.path().join(DATABASE_FILE);
    assert!(
        contains(&file_bytes(&path), &payload),
        "written in the file"
    );

    let waiting = with(&store, |tx| waiting_welcomes(tx)).await.unwrap();
    assert_eq!(waiting.len(), 2);
    assert_eq!(
        (
            waiting[0].welcome_id,
            waiting[0].joined_seq,
            waiting[0].acked
        ),
        (first, 7, false)
    );

    // Settled before its acknowledgement: kept, without its bytes; a replay
    // is still known.
    let (entry, replay) = with(&store, move |tx| {
        settle_welcome(tx, first)?;
        settle_welcome(tx, second)?;
        Ok((
            welcome(tx, first)?,
            receive_welcome(tx, first, conversation, 7, &[1; 64], NOW_MS + 3)?,
        ))
    })
    .await
    .unwrap();
    assert_eq!(entry.unwrap().payload, None);
    assert!(!replay.new);
    store.erase_journal().await.unwrap();
    assert!(
        !contains(&file_bytes(&path), &payload),
        "a settled Welcome left the file"
    );
    assert_eq!(
        with(&store, |tx| unacknowledged_welcomes(tx))
            .await
            .unwrap(),
        [first, second]
    );

    // Acknowledged: gone.
    let left = with(&store, move |tx| {
        welcome_acknowledged(tx, first)?;
        welcome_acknowledged(tx, second)?;
        Ok((welcome(tx, first)?, unacknowledged_welcomes(tx)?))
    })
    .await
    .unwrap();
    assert_eq!(left, (None, Vec::new()));

    // Acknowledged first, then settled: gone too.
    let third = Uuid::from_u128(0xa3);
    let left = with(&store, move |tx| {
        receive_welcome(tx, third, conversation, 11, &[2; 64], NOW_MS + 4)?;
        welcome_acknowledged(tx, third)?;
        let kept = welcome(tx, third)?.map(|entry| (entry.acked, entry.payload.is_some()));
        settle_welcome(tx, third)?;
        Ok((kept, welcome(tx, third)?))
    })
    .await
    .unwrap();
    assert_eq!(left, (Some((true, true)), None));
}

/// At most [`INBOX_LIMIT`] Welcomes wait: beyond, the oldest are dropped,
/// their bytes erased, and their conversations returned, each once, to be
/// recovered by a resync.
#[tokio::test]
async fn the_inbox_drops_its_oldest_welcomes_beyond_its_limit() {
    assert_eq!(INBOX_LIMIT, 500, "the plan of task 10b");
    let (_dir, store) = store();
    let limit = INBOX_LIMIT as u128;
    let dropped = with(&store, move |tx| {
        let mut dropped = Vec::new();
        for n in 0..limit + 3 {
            // The two oldest are of one conversation, the third of another.
            let conversation = conversation_id(match n {
                0 | 1 => 1,
                2 => 2,
                _ => 3,
            });
            let received = receive_welcome(
                tx,
                Uuid::from_u128(0xb000 + n),
                conversation,
                1,
                &[3; 32],
                NOW_MS + n as u64,
            )?;
            dropped.extend(received.dropped);
        }
        Ok(dropped)
    })
    .await
    .unwrap();
    assert_eq!(
        dropped,
        [conversation_id(1), conversation_id(1), conversation_id(2)]
    );
    let waiting = with(&store, |tx| waiting_welcomes(tx)).await.unwrap();
    assert_eq!(waiting.len(), INBOX_LIMIT);
    assert_eq!(
        waiting[0].welcome_id,
        Uuid::from_u128(0xb003),
        "the oldest went"
    );
    // Dropped, they are still acknowledged.
    let unacknowledged = with(&store, |tx| unacknowledged_welcomes(tx))
        .await
        .unwrap();
    assert_eq!(unacknowledged.len(), INBOX_LIMIT + 3);
}

/// A store of version 4 is brought to version 5 with its messages, which
/// become plain messages, and runs the engine's writes.
#[tokio::test]
async fn a_store_of_version_4_keeps_its_messages() {
    use super::migrations::{MIGRATIONS, upgrade};
    let (_dir, store) = store();
    let id = conversation_id(1);
    let kinds = store
        .run(move |connection| {
            let tables: Vec<String> = connection
                .prepare("SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%'")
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
            upgrade(connection, 1, 4)?;
            connection
                .execute(
                    "INSERT INTO messages (conversation_id, seq, sent_at_ms, body) \
                     VALUES (?1, 1, 5, x'68656c6c6f')",
                    [id.as_bytes().as_slice()],
                )
                .map_err(|error| super::database(&error))?;
            upgrade(connection, 4, super::migrations::LATEST_VERSION)?;
            let row: (i64, Option<i64>, Option<i64>, Vec<u8>) = connection
                .query_row(
                    "SELECT kind, gap_until, outbox_id, body FROM messages WHERE seq = 1",
                    [],
                    |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
                )
                .map_err(|error| super::database(&error))?;
            Ok(row)
        })
        .await
        .unwrap();
    assert_eq!(kinds, (1, None, None, b"hello".to_vec()));
    known(&store, id).await;
    with(&store, move |tx| store_gap(tx, id, 2, 3, NOW_MS))
        .await
        .unwrap();
}

/// Review of v2, minors 2 and 3: past the retention counted from the first
/// send, with the smaller of the retention announced then and the current
/// one; never before.
#[test]
fn the_retention_is_the_smaller_of_then_and_now() {
    assert!(!past_retention(None, 1, NOW_MS + 100 * DAY_MS));
    let first = Some((NOW_MS, 5));
    assert!(!past_retention(first, 30, NOW_MS + 5 * DAY_MS - 1));
    assert!(
        past_retention(first, 30, NOW_MS + 5 * DAY_MS),
        "raised since"
    );
    assert!(
        past_retention(first, 2, NOW_MS + 2 * DAY_MS),
        "lowered since"
    );
    assert!(!past_retention(first, 2, NOW_MS + 2 * DAY_MS - 1));
}

/// Review of a19dd6d..a8b802d, 2: alarms are kept apart, in order, with
/// what raised them; a conversation keeps a recreation asked for during an
/// alarm, and when its creations were last reset.
#[tokio::test]
async fn alarms_are_kept_apart() {
    let (_dir, store) = store();
    let id = conversation_id(1);
    let device = Uuid::from_u128(77);
    let user = Uuid::from_u128(78);
    let first = AlarmRecord {
        cause: AlarmCause::UnknownProposal,
        device: Some(device),
        user: None,
        at_ms: NOW_MS,
        lifted: false,
    };
    let second = AlarmRecord {
        cause: AlarmCause::Leaf,
        device: None,
        user: Some(user),
        at_ms: NOW_MS + 1,
        lifted: false,
    };
    let mut conversation = Conversation::new(id, State::Broken(BrokenCause::Alarm), NOW_MS);
    conversation.recreation_requested = true;
    conversation.creations_reset_at_ms = Some(NOW_MS - 5);
    // Task 11: the new values of a conversation, kept as written.
    conversation.client_outdated = Some(Outdated {
        since_ms: NOW_MS - 3,
        from_ms: Some(NOW_MS - 9),
    });
    conversation.recreate_pinned = Some(1 << 16);
    conversation.recreate_cause = Some(AlarmCause::DeviceChanged);
    let row = conversation.clone();
    let (new, again, alarms, read) = with(&store, move |tx| {
        put_conversation(tx, &row, NOW_MS)?;
        let new = record_alarm(tx, Some(id), &first)?;
        record_alarm(tx, Some(id), &second)?;
        record_alarm(tx, Some(conversation_id(2)), &first)?;
        // Raised again while open: the same alarm (task 11, I1).
        let again = record_alarm(tx, Some(id), &first)?;
        Ok::<_, LocalStoreError>((
            new,
            again,
            alarms(tx, id)?,
            super::sync::conversation(tx, id)?,
        ))
    })
    .await
    .unwrap();
    assert!(new && !again);
    assert_eq!(alarms, [first, second]);
    assert_eq!(read, Some(conversation));
}

/// Task 11 (review of plan v2, Im3): one alarm not lifted by conversation,
/// cause, user and device, NULL included: two alarms of the account, two
/// `Policy` alarms without a user, are one each; two devices of Bob whose
/// keys changed, two; an alarm about an identity key names no device. A
/// lifted alarm leaves room for a new one.
#[tokio::test]
async fn one_open_alarm_by_cause_user_and_device() {
    let (_dir, store) = store();
    let (me, bob) = (Uuid::from_u128(1), Uuid::from_u128(2));
    let id = conversation_id(1);
    let alarm = |cause, device: Option<u128>, user: Option<Uuid>| AlarmRecord {
        cause,
        device: device.map(Uuid::from_u128),
        user,
        at_ms: NOW_MS,
        lifted: false,
    };
    let recorded = with(&store, move |tx| {
        let mut recorded = Vec::new();
        for (conversation, record) in [
            (None, alarm(AlarmCause::OwnIdentityChanged, None, Some(me))),
            (None, alarm(AlarmCause::OwnIdentityChanged, None, Some(me))),
            (Some(id), alarm(AlarmCause::Policy, Some(7), None)),
            (Some(id), alarm(AlarmCause::Policy, Some(7), None)),
            (
                Some(id),
                alarm(AlarmCause::DeviceChanged, Some(21), Some(bob)),
            ),
            (
                Some(id),
                alarm(AlarmCause::DeviceChanged, Some(22), Some(bob)),
            ),
            (
                Some(id),
                alarm(AlarmCause::DeviceChanged, Some(22), Some(bob)),
            ),
            (
                Some(id),
                alarm(AlarmCause::IdentityChanged, Some(21), Some(bob)),
            ),
            (
                Some(id),
                alarm(AlarmCause::IdentityChanged, Some(22), Some(bob)),
            ),
            (
                Some(id),
                alarm(AlarmCause::IdentityChanged, None, Some(bob)),
            ),
        ] {
            recorded.push(record_alarm(tx, conversation, &record)?);
        }
        // Lifted, the account's alarm may be raised again.
        tx.execute(
            "UPDATE alarms SET lifted = 1, lifted_at_ms = 5 WHERE conversation_id IS NULL",
            [],
        )
        .map_err(|error| super::database(&error))?;
        recorded.push(record_alarm(
            tx,
            None,
            &alarm(AlarmCause::OwnIdentityChanged, None, Some(me)),
        )?);
        Ok::<_, LocalStoreError>(recorded)
    })
    .await
    .unwrap();
    assert_eq!(
        recorded,
        [
            true, false, true, false, true, true, false, true, false, false, true
        ]
    );
    let devices = store
        .blobs_for_tests("SELECT ifnull(device_id, x'') FROM alarms WHERE cause = 6")
        .await
        .unwrap();
    assert_eq!(devices, [Vec::<u8>::new()], "about a user, no device");
}

/// Task 11 (D3', C1; review of plan v2, Im3): a plain lifting lifts the
/// alarms of the other causes only, and says which; keeping the pinned key
/// keeps every change of that user for that cause not kept yet, every
/// device of theirs included, and lifts that user's alarms of that cause in
/// the conversation, nothing else.
#[tokio::test]
async fn lifting_and_keeping_the_pinned_key() {
    let (_dir, store) = store();
    let (bob, carol) = (Uuid::from_u128(2), Uuid::from_u128(3));
    let (id, other) = (conversation_id(1), conversation_id(2));
    let alarm = |cause, device: Option<u128>, user: Uuid| AlarmRecord {
        cause,
        device: device.map(Uuid::from_u128),
        user: Some(user),
        at_ms: NOW_MS,
        lifted: false,
    };
    let (lifted, open, others) = with(&store, move |tx| {
        for (conversation, record) in [
            (id, alarm(AlarmCause::Policy, Some(7), carol)),
            (id, alarm(AlarmCause::DeviceChanged, Some(21), bob)),
            (id, alarm(AlarmCause::DeviceChanged, Some(22), bob)),
            (id, alarm(AlarmCause::IdentityChanged, None, bob)),
            (other, alarm(AlarmCause::DeviceChanged, Some(21), bob)),
        ] {
            record_alarm(tx, Some(conversation), &record)?;
        }
        for (device, key) in [(21_u128, 1_u8), (22, 2), (22, 3)] {
            tx.execute(
                "INSERT INTO device_key_changes (user_id, device_id, served_key, seen_at_ms) \
                 VALUES (?1, ?2, ?3, 1)",
                rusqlite::params![
                    bob.as_bytes().as_slice(),
                    Uuid::from_u128(device).as_bytes().as_slice(),
                    [key; 32].as_slice()
                ],
            )
            .map_err(|error| super::database(&error))?;
        }
        tx.execute(
            "INSERT INTO identity_key_changes (user_id, served_key, seen_at_ms) VALUES (?1, ?2, 1)",
            rusqlite::params![bob.as_bytes().as_slice(), [9_u8; 32].as_slice()],
        )
        .map_err(|error| super::database(&error))?;
        let lifted = lift_alarms(tx, id, NOW_MS)?;
        keep_pinned(tx, id, bob, AlarmCause::DeviceChanged, NOW_MS)?;
        Ok::<_, LocalStoreError>((lifted, open_alarms(tx, id)?, open_alarms(tx, other)?))
    })
    .await
    .unwrap();
    assert_eq!(lifted, [1], "the Policy alarm alone");
    assert_eq!(open, [(AlarmCause::IdentityChanged, Some(bob))]);
    assert_eq!(others, [(AlarmCause::DeviceChanged, Some(bob))]);
    let kept = store
        .integers_for_tests("SELECT count(*) FROM device_key_changes WHERE kept_at_ms IS NOT NULL")
        .await
        .unwrap();
    assert_eq!(kept, [3], "every device of Bob");
    let identity = store
        .integers_for_tests("SELECT count(*) FROM identity_key_changes WHERE kept_at_ms IS NULL")
        .await
        .unwrap();
    assert_eq!(identity, [1], "another cause, not kept");
}

/// Task 11 (I6; review of plan v2, m1): nothing deletes an alarm, a change
/// of key or a pinned key, nothing replaces them (`REPLACE` included, by
/// the triggers `recursive_triggers` fires), and each changes only by its
/// lifting, by keeping the pinned key, or (a pinned key) by what was served
/// and verified.
#[tokio::test]
async fn alarms_changes_and_pins_are_never_lost() {
    let (_dir, store) = store();
    let setup = "
        INSERT INTO alarms (conversation_id, cause, user_id, at_ms, lifted)
            VALUES (x'00000000000000000000000000000001', 2, NULL, 1, 0);
        INSERT INTO identity_key_changes (user_id, served_key, seen_at_ms)
            VALUES (x'00000000000000000000000000000002', zeroblob(32), 1);
        INSERT INTO device_key_changes (user_id, device_id, served_key, seen_at_ms)
            VALUES (x'00000000000000000000000000000002', x'00000000000000000000000000000021',
                    zeroblob(32), 1);
        INSERT INTO identity_keys (user_id, identity_key, pinned_at_ms)
            VALUES (x'00000000000000000000000000000002', zeroblob(32), 1);
        INSERT INTO device_keys (user_id, device_id, signature_key, pinned_at_ms)
            VALUES (x'00000000000000000000000000000002', x'00000000000000000000000000000021',
                    zeroblob(32), 1);
    ";
    store.execute_for_tests(setup).await.unwrap();
    for refused in [
        "DELETE FROM alarms",
        "INSERT OR REPLACE INTO alarms (id, conversation_id, cause, at_ms, lifted)
             VALUES (1, x'00000000000000000000000000000001', 3, 1, 0)",
        "REPLACE INTO alarms (id, conversation_id, cause, at_ms, lifted)
             VALUES (1, x'00000000000000000000000000000001', 3, 1, 0)",
        "UPDATE alarms SET cause = 3",
        "UPDATE alarms SET lifted = 1",
        "DELETE FROM identity_key_changes",
        "INSERT OR REPLACE INTO identity_key_changes (user_id, served_key, seen_at_ms)
             VALUES (x'00000000000000000000000000000002', zeroblob(32), 2)",
        "UPDATE identity_key_changes SET seen_at_ms = 2",
        "DELETE FROM device_key_changes",
        "INSERT OR REPLACE INTO device_key_changes (user_id, device_id, served_key, seen_at_ms)
             VALUES (x'00000000000000000000000000000002', x'00000000000000000000000000000021',
                     zeroblob(32), 2)",
        "UPDATE device_key_changes SET served_key = randomblob(32)",
        "DELETE FROM identity_keys",
        "INSERT OR REPLACE INTO identity_keys (user_id, identity_key, pinned_at_ms)
             VALUES (x'00000000000000000000000000000002', randomblob(32), 2)",
        "UPDATE identity_keys SET identity_key = randomblob(32)",
        "UPDATE identity_keys SET pinned_at_ms = 2",
        "DELETE FROM device_keys",
        "INSERT OR REPLACE INTO device_keys (user_id, device_id, signature_key, pinned_at_ms)
             VALUES (x'00000000000000000000000000000002', x'00000000000000000000000000000021',
                     randomblob(32), 2)",
        "UPDATE device_keys SET signature_key = randomblob(32)",
    ] {
        assert!(
            store.execute_for_tests(refused).await.is_err(),
            "refused: {refused}"
        );
    }
    for allowed in [
        "UPDATE alarms SET lifted = 1, lifted_at_ms = 5",
        "UPDATE identity_key_changes SET kept_at_ms = 5",
        "UPDATE device_key_changes SET kept_at_ms = 5",
        "UPDATE identity_keys SET served_key = randomblob(32), served_at_ms = 5",
        "UPDATE identity_keys SET verified_key = zeroblob(32), verified_at_ms = 5",
    ] {
        store.execute_for_tests(allowed).await.unwrap();
    }
    for refused in [
        "UPDATE alarms SET lifted = 0, lifted_at_ms = NULL",
        "UPDATE alarms SET lifted_at_ms = 6",
        "UPDATE identity_key_changes SET kept_at_ms = NULL",
        "UPDATE device_key_changes SET kept_at_ms = 6",
    ] {
        assert!(
            store.execute_for_tests(refused).await.is_err(),
            "refused: {refused}"
        );
    }
    let counts = store
        .integers_for_tests(
            "SELECT (SELECT count(*) FROM alarms) + (SELECT count(*) FROM identity_key_changes) \
             + (SELECT count(*) FROM device_key_changes) + (SELECT count(*) FROM identity_keys) \
             + (SELECT count(*) FROM device_keys)",
        )
        .await
        .unwrap();
    assert_eq!(counts, [5], "nothing lost");
}

/// Task 11 (review of plan v2, m5): `recursive_triggers` is set on every
/// connection the store opens, the tests' included.
#[tokio::test]
async fn recursive_triggers_are_on() {
    let (_dir, store) = store();
    let on = store
        .integers_for_tests("SELECT * FROM pragma_recursive_triggers")
        .await
        .unwrap();
    assert_eq!(on, [1]);
}

/// Task 11 (I6, and the rule of CLAUDE.md for a migration that rebuilds a
/// table): `alarms` rebuilt at version 10 keeps every alarm, counted before
/// and after: those lifted as they were, those open merged by conversation,
/// cause, user and device (their number in `merged`); the triggers exist
/// on the final schema.
#[tokio::test]
async fn a_store_of_version_9_keeps_its_alarms() {
    use super::migrations::{MIGRATIONS, upgrade};
    let (_dir, store) = store();
    let counts = store
        .run(move |connection| {
            let tables: Vec<String> = connection
                .prepare("SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%'")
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
            upgrade(connection, 1, 9)?;
            // Version 9 kept an alarm each time it was raised.
            connection
                .execute_batch(
                    "INSERT INTO alarms (conversation_id, cause, device_id, user_id, at_ms, lifted)
                     VALUES (x'000000000000000000000000000000c1', 3, x'00000000000000000000000000000007', NULL, 10, 0),
                            (x'000000000000000000000000000000c1', 3, x'00000000000000000000000000000007', NULL, 11, 0),
                            (x'000000000000000000000000000000c1', 3, x'00000000000000000000000000000007', NULL, 12, 0),
                            (x'000000000000000000000000000000c1', 1, NULL, x'00000000000000000000000000000002', 13, 0),
                            (x'000000000000000000000000000000c1', 1, NULL, x'00000000000000000000000000000002', 14, 0),
                            (x'000000000000000000000000000000c2', 3, x'00000000000000000000000000000007', NULL, 15, 0),
                            (x'000000000000000000000000000000c1', 2, NULL, NULL, 16, 1),
                            (x'000000000000000000000000000000c1', 2, NULL, NULL, 17, 1);",
                )
                .map_err(|error| super::database(&error))?;
            let count = |connection: &rusqlite::Connection, sql: &str| -> Result<i64, LocalStoreError> {
                connection
                    .query_row(sql, [], |row| row.get(0))
                    .map_err(|error| super::database(&error))
            };
            let before = (
                count(connection, "SELECT count(*) FROM alarms WHERE lifted = 1")?,
                count(connection, "SELECT count(*) FROM alarms WHERE lifted = 0")?,
            );
            upgrade(connection, 9, super::migrations::LATEST_VERSION)?;
            let after = (
                count(connection, "SELECT count(*) FROM alarms WHERE lifted = 1")?,
                count(connection, "SELECT sum(merged) FROM alarms WHERE lifted = 0")?,
                count(connection, "SELECT count(*) FROM alarms WHERE lifted = 0")?,
            );
            let first = count(
                connection,
                "SELECT at_ms * 100 + merged FROM alarms \
                 WHERE cause = 3 AND conversation_id = x'000000000000000000000000000000c1'",
            )?;
            Ok((before, after, first))
        })
        .await
        .unwrap();
    let ((lifted, open), (lifted_after, merged, rows), first) = counts;
    assert_eq!((lifted, open), (2, 6));
    assert_eq!(lifted_after, lifted, "lifted, kept one by one");
    assert_eq!(merged, open, "every open alarm counted");
    assert_eq!(rows, 3, "merged by conversation, cause, user and device");
    assert_eq!(first, 10 * 100 + 3, "the oldest, three merged");
    assert_triggers(&store).await;
}

/// The triggers of version 10, on the tables of the final schema.
async fn assert_triggers(store: &LocalStore) {
    let found = store
        .blobs_for_tests(
            "SELECT CAST(t.name || ' ' || t.tbl_name AS BLOB) FROM sqlite_master t \
             JOIN sqlite_master s ON s.type = 'table' AND s.name = t.tbl_name \
             WHERE t.type = 'trigger' ORDER BY t.name",
        )
        .await
        .unwrap();
    let found: Vec<String> = found
        .into_iter()
        .map(|name| String::from_utf8(name).unwrap())
        .collect();
    assert_eq!(
        found,
        [
            "alarms_never_deleted alarms",
            "alarms_only_lifted alarms",
            "device_key_changes_never_deleted device_key_changes",
            "device_key_changes_only_kept device_key_changes",
            "device_keys_never_deleted device_keys",
            "device_keys_never_replaced device_keys",
            "identity_key_changes_never_deleted identity_key_changes",
            "identity_key_changes_only_kept identity_key_changes",
            "identity_keys_never_deleted identity_keys",
            "identity_keys_never_replaced identity_keys",
        ]
    );
}

/// The triggers of a new store: on its final schema.
#[tokio::test]
async fn a_new_store_has_its_triggers() {
    let (_dir, store) = store();
    assert_triggers(&store).await;
}

/// An identity key is pinned on first use and never replaced.
#[tokio::test]
async fn identity_keys_are_pinned_once() {
    let (_dir, store) = store();
    let (alice, bob) = (Uuid::from_u128(1), Uuid::from_u128(2));
    let (first, kept, pinned) = with(&store, move |tx| {
        let first = pin_identity_key(tx, alice, &[1; 32], NOW_MS)?;
        let kept = pin_identity_key(tx, alice, &[2; 32], NOW_MS + 1)?;
        Ok::<_, LocalStoreError>((first, kept, pinned_identity_keys(tx, &[alice, bob])?))
    })
    .await
    .unwrap();
    assert!(first);
    assert!(!kept, "another key is never pinned over the first");
    assert_eq!(pinned, vec![(alice, vec![1; 32])]);
}

/// A gap is written around the rows already kept (this device's own
/// messages, an earlier gap): every missing number shows, none is hidden
/// behind a row that starts the range.
#[tokio::test]
async fn a_gap_is_written_around_the_rows_kept() {
    let (_dir, store) = store();
    let id = conversation_id(1);
    let rows = with(&store, move |tx| {
        for seq in [6, 8] {
            tx.execute(
                "INSERT INTO messages (conversation_id, seq, sent_at_ms, body) VALUES (?1, ?2, 1, x'01')",
                rusqlite::params![id.as_bytes().as_slice(), seq],
            )
            .map_err(|error| LocalStoreError::Database(error.to_string()))?;
        }
        store_gap(tx, id, 10, 11, NOW_MS)?;
        store_gap(tx, id, 6, 13, NOW_MS)?;
        messages(tx, id, Page::Before(None), 100)
    })
    .await
    .unwrap();
    let kinds: Vec<(u64, MessageKind)> = rows.into_iter().map(|row| (row.seq, row.kind)).collect();
    assert_eq!(
        kinds,
        [
            (6, MessageKind::Text(vec![1])),
            (7, MessageKind::Gap { until: 7 }),
            (8, MessageKind::Text(vec![1])),
            (9, MessageKind::Gap { until: 9 }),
            (10, MessageKind::Gap { until: 13 }),
        ]
    );
}

/// Review of 10b, important 2: a message's original acknowledgement whose
/// number lies inside a gap (a resync covered it) cuts the gap around it,
/// at its start as in its middle, and never fails.
#[tokio::test]
async fn an_acknowledgement_inside_a_gap_cuts_it() {
    let (_dir, store) = store();
    let id = conversation_id(1);
    let rows = with(&store, move |tx| {
        put_conversation(tx, &Conversation::new(id, State::Joined, NOW_MS), NOW_MS)?;
        store_gap(tx, id, 5, 9, NOW_MS)?;
        let first = queue_message(tx, id, Uuid::new_v4(), b"first", NOW_MS)?;
        let middle = queue_message(tx, id, Uuid::new_v4(), b"middle", NOW_MS)?;
        deliver_outbox(tx, first, 5, Uuid::from_u128(9), ME, NOW_MS)?;
        deliver_outbox(tx, middle, 7, Uuid::from_u128(9), ME, NOW_MS)?;
        messages(tx, id, Page::Before(None), 100)
    })
    .await
    .unwrap();
    let kinds: Vec<(u64, MessageKind)> = rows.into_iter().map(|row| (row.seq, row.kind)).collect();
    assert_eq!(
        kinds,
        [
            (5, MessageKind::Text(b"first".to_vec())),
            (6, MessageKind::Gap { until: 6 }),
            (7, MessageKind::Text(b"middle".to_vec())),
            (8, MessageKind::Gap { until: 9 }),
        ]
    );
}

/// Task 10c: a store of version 7 is brought to version 8, a conversation
/// needing a recreation in it read with none of the new values (its target
/// taken from the next list); the new values then kept as written, and a
/// generation's line written once.
#[tokio::test]
async fn a_store_of_version_7_takes_the_recreations() {
    use super::migrations::{MIGRATIONS, upgrade};
    let (_dir, store) = store();
    let id = conversation_id(8);
    store
        .run(move |connection| {
            let tables: Vec<String> = connection
                .prepare("SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%'")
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
            upgrade(connection, 1, 7)?;
            connection
                .execute(
                    "INSERT INTO conversations (conversation_id, state, generation, cursor, \
                     acked_seq, read_only, tries, creations_refused, report, report_sends, \
                     created_at_ms, updated_at_ms, recreation_requested) \
                     VALUES (?1, 10, 3, 12, 12, 0, 0, 0, 0, 0, 5, 5, 0)",
                    [id.as_bytes().as_slice()],
                )
                .map_err(|error| super::database(&error))?;
            upgrade(connection, 7, super::migrations::LATEST_VERSION)
        })
        .await
        .unwrap();
    let migrated = with(&store, move |tx| conversation(tx, id))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(migrated.state, State::NeedsRecreation);
    assert_eq!((migrated.generation, migrated.cursor), (3, 12));
    assert_eq!(migrated.recreation, None);
    assert_eq!(migrated.resync_retry, ResyncRetry::None);
    assert_eq!(migrated.sent_since_update, 0);
    assert_eq!(migrated.continuation_of, None);
    assert_eq!(migrated.left, None);
    // Schema 9: the other user of a DM.
    let peer = with(&store, move |tx| {
        put_dm_peer(tx, id, Uuid::from_u128(0xb0b))?;
        dms_missing(tx, &[])
    })
    .await
    .unwrap();
    assert_eq!(peer, [(id, Uuid::from_u128(0xb0b))]);

    let mut written = migrated.clone();
    written.recreation = Some(Recreation {
        target: 65_536,
        cause: RecreationCause::Restore,
        not_before_ms: Some(NOW_MS + 20_000),
        old_read: true,
    });
    written.resync_retry = ResyncRetry::Failed;
    written.sent_since_update = 42;
    written.continuation_of = Some(conversation_id(9));
    written.left = Some((3, Some(RecreationCause::Restore)));
    let kept = written.clone();
    let read = with(&store, move |tx| {
        put_conversation(tx, &kept, NOW_MS)?;
        conversation(tx, id)
    })
    .await
    .unwrap()
    .unwrap();
    assert_eq!(read, written);
    // A second conversation cannot continue the same one.
    let mut other = Conversation::new(conversation_id(10), State::Joined, NOW_MS);
    other.continuation_of = Some(conversation_id(9));
    assert!(
        with(&store, move |tx| put_conversation(tx, &other, NOW_MS))
            .await
            .is_err()
    );
    // One line per generation.
    let lines: i64 = with(&store, move |tx| {
        put_generation_line(tx, id, 65_536, 40, Some(RecreationCause::Restore), NOW_MS)?;
        put_generation_line(tx, id, 65_536, 41, None, NOW_MS)?;
        tx.query_row(
            "SELECT count(*) FROM generation_lines WHERE conversation_id = ?1 AND seq = 40",
            [id.as_bytes().as_slice()],
            |row| row.get(0),
        )
        .map_err(|error| super::database(&error))
    })
    .await
    .unwrap();
    assert_eq!(lines, 1);
}

/// Task 10c: a restore's line carries the date of the backup restored at
/// its instance generation (kept from the notice); a dead group's, none.
#[tokio::test]
async fn a_restore_s_line_carries_the_backup_s_date() {
    let (_dir, store) = store();
    let (restored, dead) = (conversation_id(1), conversation_id(2));
    let rows = with(&store, move |tx| {
        tx.execute(
            "INSERT INTO client_state (name, value) VALUES ('backup_taken_at_ms:3', 1234)",
            [],
        )
        .map_err(|error| super::database(&error))?;
        put_generation_line(
            tx,
            restored,
            3 << 16,
            7,
            Some(RecreationCause::Restore),
            NOW_MS,
        )?;
        put_generation_line(tx, dead, 4, 7, Some(RecreationCause::DeadGroup), NOW_MS)?;
        Ok((
            messages(tx, restored, Page::Before(None), 10)?,
            messages(tx, dead, Page::Before(None), 10)?,
        ))
    })
    .await
    .unwrap();
    assert_eq!(
        rows.0[0].kind,
        MessageKind::Generation {
            generation: 3 << 16,
            cause: Some(RecreationCause::Restore),
            backup_taken_at_ms: Some(1234),
        }
    );
    assert_eq!(
        rows.1[0].kind,
        MessageKind::Generation {
            generation: 4,
            cause: Some(RecreationCause::DeadGroup),
            backup_taken_at_ms: None,
        }
    );
}

/// Task 10c, L: a DM the list no longer has is found by its pair; the DM
/// of that pair the list shows is linked to it as its row is made, the
/// messages still to send moved to it with new ids and no ciphertext (M4);
/// one continuation per DM. Listed again while its continuation is not,
/// the earlier DM loses the link (minor 4).
#[tokio::test]
async fn a_missing_dm_is_continued_by_the_dm_of_its_pair() {
    let (_dir, store) = store();
    let (earlier, next, other) = (conversation_id(1), conversation_id(2), conversation_id(3));
    let (bob, carol) = (Uuid::from_u128(0xb0b), Uuid::from_u128(0xca401));
    let (moved, first_id) = with(&store, move |tx| {
        put_conversation(
            tx,
            &Conversation::new(earlier, State::Joined, NOW_MS),
            NOW_MS,
        )?;
        put_dm_peer(tx, earlier, bob)?;
        put_dm_peer(tx, other, carol)?;
        let waiting = queue_message(tx, earlier, Uuid::from_u128(0xc1), b"later", NOW_MS)?;
        let first = outbox(tx, earlier)?[0].client_message_id;
        // A message failed before: moved too (review of 361a116..c5b2ee7,
        // minor 3).
        let failed = queue_message(tx, earlier, Uuid::from_u128(0xc2), b"failed", NOW_MS)?;
        let mut entry = outbox(tx, earlier)?.pop().unwrap();
        entry.status = OutboxStatus::Failed;
        update_outbox(tx, &entry)?;
        assert_eq!(
            dms_missing(tx, &[next, other])?,
            [(earlier, bob)],
            "the other DM is listed"
        );
        assert!(link_continuation(tx, next, earlier, NOW_MS)?);
        assert!(!link_continuation(tx, next, earlier, NOW_MS)?, "once");
        assert_eq!(continued_by(tx, earlier)?, Some(next));
        assert_eq!(
            conversation(tx, next)?.unwrap().continuation_of,
            Some(earlier)
        );
        assert!(dms_missing(tx, &[next, other])?.is_empty(), "continued");
        let moved = outbox(tx, next)?;
        assert!(outbox(tx, earlier)?.is_empty());
        assert_eq!(moved[0].id, waiting);
        assert_eq!(
            (moved[1].id, moved[1].status),
            (failed, OutboxStatus::Failed)
        );
        Ok((moved, first))
    })
    .await
    .unwrap();
    assert!(moved[0].ciphertext.is_none());
    assert_ne!(moved[0].client_message_id, first_id, "a new id");
    // The earlier DM listed again, its continuation not: the link is lost,
    // and the messages not sent come back (review of 361a116..c5b2ee7,
    // minor 2).
    let (unlinked, back, left) = with(&store, move |tx| {
        assert!(!unlink_continuation(tx, earlier, &[earlier, next])?);
        assert!(unlink_continuation(tx, earlier, &[earlier])?);
        Ok((
            continued_by(tx, earlier)?,
            outbox(tx, earlier)?,
            outbox(tx, next)?,
        ))
    })
    .await
    .unwrap();
    assert_eq!(unlinked, None);
    assert_eq!(
        back.iter()
            .map(|entry| entry.body.clone())
            .collect::<Vec<_>>(),
        [b"later".to_vec(), b"failed".to_vec()]
    );
    assert!(left.is_empty());
}

/// Review of 361a116..c5b2ee7, I1: the continuation kept already (its
/// Welcome came before the list), without a link: linked now, the messages
/// moved; once only.
#[tokio::test]
async fn a_continuation_kept_already_is_linked() {
    let (_dir, store) = store();
    let (earlier, next) = (conversation_id(1), conversation_id(2));
    let (linked, again, moved) = with(&store, move |tx| {
        put_conversation(
            tx,
            &Conversation::new(earlier, State::Joined, NOW_MS),
            NOW_MS,
        )?;
        queue_message(tx, earlier, Uuid::from_u128(0xc1), b"later", NOW_MS)?;
        put_conversation(tx, &Conversation::new(next, State::NoGroup, NOW_MS), NOW_MS)?;
        let linked = link_continuation(tx, next, earlier, NOW_MS)?;
        let again = link_continuation(tx, next, earlier, NOW_MS)?;
        Ok((linked, again, outbox(tx, next)?))
    })
    .await
    .unwrap();
    assert!(linked && !again);
    assert_eq!(moved.len(), 1);
    let row = with(&store, move |tx| conversation(tx, next))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(row.continuation_of, Some(earlier));
}
