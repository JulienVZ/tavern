// SPDX-License-Identifier: AGPL-3.0-or-later

//! Ordered reading (ADR 0019, task 10b, invariants 1 to 3), on a real group
//! between two stores.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "tests panic on failure"
)]

use tavern_protocol::gateway::v1 as proto;
use uuid::Uuid;

use super::*;
use crate::local::sync::{self as kept, Conversation, PendingCommit, State};
use crate::sync::testing::{CONVERSATION, Dm, NOW_MS, expected};

/// Alice's conversation, joined at the creation (number 1).
async fn joined(dm: &Dm, state: State) -> Conversation {
    let mut conversation = Conversation::new(CONVERSATION, state, NOW_MS);
    conversation.cursor = 1;
    let row = conversation.clone();
    dm.alice
        .store
        .transaction(move |transaction| kept::put_conversation(transaction, &row, NOW_MS))
        .await
        .unwrap();
    conversation
}

/// Reads `messages` as Alice's device, from the conversation as kept.
async fn read(
    dm: &Dm,
    pending: Option<PendingCommit>,
    messages: Vec<proto::StoredMessage>,
) -> Result<Read, Failure> {
    read_as(dm, pending, messages, false).await
}

/// The same, in neutral mode if `neutral` (the old sequence, task 10c).
async fn read_as(
    dm: &Dm,
    pending: Option<PendingCommit>,
    messages: Vec<proto::StoredMessage>,
    neutral: bool,
) -> Result<Read, Failure> {
    let (participants, keys, device, user) = (
        dm.participants.clone(),
        dm.keys.clone(),
        dm.alice.device_id,
        dm.alice.user_id,
    );
    dm.alice
        .store
        .transaction(move |transaction| {
            let conversation = kept::conversation(transaction, CONVERSATION)?.unwrap();
            let reader = Reader {
                device,
                user,
                expected: expected(&participants),
                roster: &keys,
                now_ms: NOW_MS,
                neutral,
            };
            read_batch(
                transaction,
                &reader,
                &conversation,
                pending.as_ref(),
                &messages,
            )
        })
        .await
}

/// The rows of Alice's conversation: number, kind, body.
async fn rows(dm: &Dm) -> Vec<(u64, i64, Vec<u8>)> {
    dm.alice
        .store
        .transaction(|transaction| {
            let mut statement = transaction
                .prepare("SELECT seq, kind, body FROM messages ORDER BY seq")
                .map_err(|error| crate::local::LocalStoreError::Database(error.to_string()))?;
            let rows = statement
                .query_map([], |row| {
                    Ok((row.get::<_, i64>(0)?, row.get(1)?, row.get(2)?))
                })
                .map_err(|error| crate::local::LocalStoreError::Database(error.to_string()))?
                .collect::<Result<Vec<(i64, i64, Vec<u8>)>, _>>()
                .map_err(|error| crate::local::LocalStoreError::Database(error.to_string()))?;
            Ok::<_, crate::local::LocalStoreError>(
                rows.into_iter()
                    .map(|(seq, kind, body)| (seq as u64, kind, body))
                    .collect(),
            )
        })
        .await
        .unwrap()
}

async fn cursor(dm: &Dm) -> u64 {
    dm.alice
        .store
        .transaction(|transaction| kept::conversation(transaction, CONVERSATION))
        .await
        .unwrap()
        .unwrap()
        .cursor
}

/// In order, what is at or below the cursor skipped, each text written
/// once, the cursor kept.
#[tokio::test]
async fn messages_are_read_in_order_once() {
    let mut dm = Dm::new().await;
    joined(&dm, State::Joined).await;
    let first = dm.bob_sends(b"one").await;
    let second = dm.bob_sends(b"two").await;
    let read1 = read(&dm, None, vec![dm.sequence[0].clone(), first.clone()])
        .await
        .unwrap();
    assert_eq!((read1.cursor, read1.stop, read1.written), (2, None, 1));
    // Replayed with the next one: only the next one is read.
    let read2 = read(&dm, None, vec![first, second]).await.unwrap();
    assert_eq!((read2.cursor, read2.written), (3, 1));
    assert_eq!(
        rows(&dm).await,
        [(2, 1, b"one".to_vec()), (3, 1, b"two".to_vec())]
    );
    assert_eq!(cursor(&dm).await, 3);
    // Task 12: each sender is the user of the credential verified.
    let bob = dm.bob.user_id;
    let senders = dm
        .alice
        .store
        .transaction(|transaction| {
            kept::messages(transaction, CONVERSATION, kept::Page::After(0), 10)
        })
        .await
        .unwrap()
        .into_iter()
        .map(|row| row.sender_user)
        .collect::<Vec<_>>();
    assert_eq!(senders, [Some(bob), Some(bob)]);
}

/// A gap stops the batch: what precedes it is kept, the gap written.
#[tokio::test]
async fn a_gap_stops_the_batch() {
    let mut dm = Dm::new().await;
    joined(&dm, State::Joined).await;
    let first = dm.bob_sends(b"one").await;
    let _lost = dm.bob_sends(b"lost").await;
    let third = dm.bob_sends(b"three").await;
    let read = read(&dm, None, vec![first, third]).await.unwrap();
    assert_eq!((read.cursor, read.stop), (2, Some(Trigger::Gap)));
    assert_eq!(rows(&dm).await, [(2, 1, b"one".to_vec()), (3, 3, vec![])]);
}

/// A message that cannot be decrypted is written as such, and the batch
/// goes on.
#[tokio::test]
async fn an_unreadable_message_does_not_stop_the_batch() {
    let mut dm = Dm::new().await;
    joined(&dm, State::Joined).await;
    let first = dm.bob_sends(b"one").await;
    let garbage = dm.garbage(proto::MessageKind::Application).await;
    let third = dm.bob_sends(b"three").await;
    let read = read(&dm, None, vec![first, garbage, third]).await.unwrap();
    assert_eq!((read.cursor, read.stop, read.written), (4, None, 3));
    assert_eq!(
        rows(&dm).await,
        [
            (2, 1, b"one".to_vec()),
            (3, 2, vec![]),
            (4, 1, b"three".to_vec())
        ]
    );
}

/// Another device's commit is processed, and what follows is read in the
/// new epoch; a commit this device cannot process stops the batch, with
/// what precedes it kept and nothing after it read.
#[tokio::test]
async fn commits_are_processed_and_an_invalid_one_stops_the_batch() {
    let mut dm = Dm::new().await;
    joined(&dm, State::Joined).await;
    let update = dm.bob_updates().await;
    let after = dm.bob_sends(b"after the update").await;
    let read1 = read(&dm, None, vec![update, after]).await.unwrap();
    assert_eq!((read1.cursor, read1.stop), (3, None));
    assert_eq!(rows(&dm).await, [(3, 1, b"after the update".to_vec())]);

    let garbage = dm.garbage(proto::MessageKind::Commit).await;
    let next = dm.bob_sends(b"never read").await;
    let read2 = read(&dm, None, vec![garbage, next]).await.unwrap();
    assert_eq!((read2.cursor, read2.stop), (3, Some(Trigger::OutOfSync)));
    assert_eq!(rows(&dm).await.len(), 1);
}

/// Review of v2, b: a message of another epoch than the device's is not
/// "unreadable": the device is out of sync.
#[tokio::test]
async fn a_message_of_another_epoch_means_out_of_sync() {
    let mut dm = Dm::new().await;
    joined(&dm, State::Joined).await;
    let message = dm.bob_sends(b"one").await;
    dm.claim_epoch(message.seq, message.epoch + 1);
    let read = read(&dm, None, vec![dm.sequence[1].clone()]).await.unwrap();
    assert_eq!((read.cursor, read.stop), (1, Some(Trigger::OutOfSync)));
    assert!(rows(&dm).await.is_empty());
}

/// Its own message is not processed; found in the sequence by its
/// ciphertext (its acknowledgement lost), it leaves the outbox for the
/// conversation, with its local id.
#[tokio::test]
async fn its_own_message_is_matched_to_its_outbox_entry() {
    let mut dm = Dm::new().await;
    joined(&dm, State::Joined).await;
    let local = dm
        .alice
        .store
        .transaction(|transaction| {
            let id = kept::queue_message(
                transaction,
                CONVERSATION,
                Uuid::from_u128(9),
                b"mine",
                NOW_MS,
            )?;
            let mut entry = kept::outbox(transaction, CONVERSATION)?.pop().unwrap();
            entry.ciphertext = Some((vec![0x5a; 80], 0, 1));
            kept::update_outbox(transaction, &entry)?;
            Ok::<_, crate::local::LocalStoreError>(id)
        })
        .await
        .unwrap();
    let mine = dm.alice_sent(1, &[0x5a; 80]);
    let read = read(&dm, None, vec![mine]).await.unwrap();
    assert_eq!((read.cursor, read.stop), (2, None));
    assert_eq!(rows(&dm).await, [(2, 1, b"mine".to_vec())]);
    let (outbox, outbox_id) = dm
        .alice
        .store
        .transaction(|transaction| {
            let outbox_id: Option<i64> = transaction
                .query_row("SELECT outbox_id FROM messages WHERE seq = 2", [], |row| {
                    row.get(0)
                })
                .map_err(|error| crate::local::LocalStoreError::Database(error.to_string()))?;
            Ok::<_, crate::local::LocalStoreError>((
                kept::outbox(transaction, CONVERSATION)?,
                outbox_id,
            ))
        })
        .await
        .unwrap();
    assert!(outbox.is_empty());
    assert_eq!(outbox_id, Some(local));
    // Task 12: found in the sequence, it is this account's, never unread.
    let me = dm.alice.user_id;
    let (sender, unread) = dm
        .alice
        .store
        .transaction(move |transaction| {
            let row = kept::messages(transaction, CONVERSATION, kept::Page::After(1), 1)?;
            Ok::<_, crate::local::LocalStoreError>((
                row[0].sender_user,
                kept::unread(transaction, CONVERSATION, me)?,
            ))
        })
        .await
        .unwrap();
    assert_eq!((sender, unread), (Some(me), 0));
}

/// Its own commit without the pending commit of that hash: out of sync.
#[tokio::test]
async fn its_own_commit_without_a_pending_one_means_out_of_sync() {
    let mut dm = Dm::new().await;
    joined(&dm, State::Joined).await;
    let mut commit = dm.garbage(proto::MessageKind::Commit).await;
    commit.sender_device_id = dm.alice.device_id.as_bytes().to_vec();
    let read = read(&dm, None, vec![commit]).await.unwrap();
    assert_eq!(read.stop, Some(Trigger::OutOfSync));
    assert_eq!(read.cursor, 1);
}

/// A member without the group's state resyncs.
#[tokio::test]
async fn a_member_without_state_resyncs() {
    let mut dm = Dm::new().await;
    joined(&dm, State::Joined).await;
    dm.alice
        .mls(|provider, _, _| {
            Group::load(provider, crate::sync::testing::identity())?
                .unwrap()
                .delete(provider)?;
            Ok(())
        })
        .await
        .unwrap();
    let message = dm.bob_sends(b"one").await;
    let read = read(&dm, None, vec![message]).await.unwrap();
    assert_eq!((read.cursor, read.stop), (1, Some(Trigger::NoState)));
}

/// The server's removal of this device: the batch stops there; being
/// removed, the device reads up to it and no further.
#[tokio::test]
async fn its_own_removal_stops_the_batch_and_bounds_reading() {
    let mut dm = Dm::new().await;
    joined(&dm, State::Joined).await;
    let first = dm.bob_sends(b"before").await;
    let removal = dm.server_removes_alice();
    let read1 = read(&dm, None, vec![first, removal]).await.unwrap();
    assert_eq!(
        (read1.cursor, read1.stop),
        (3, Some(Trigger::SelfRemoval { seq: 3 }))
    );
    // Being removed at 3, it reads nothing after it.
    dm.alice
        .store
        .transaction(|transaction| {
            let mut conversation = kept::conversation(transaction, CONVERSATION)?.unwrap();
            conversation.state = State::BeingRemoved { proposal: 3 };
            kept::put_conversation(transaction, &conversation, NOW_MS)
        })
        .await
        .unwrap();
    let after = dm.bob_sends(b"after").await;
    let all: Vec<_> = dm.sequence.clone();
    let read2 = read(&dm, None, all).await.unwrap();
    assert_eq!(read2.stop, Some(Trigger::RemovalReached));
    assert!(read2.cursor <= 3, "{}", read2.cursor);
    assert!(!rows(&dm).await.iter().any(|(seq, _, _)| *seq == after.seq));
}

/// An MLS vector: its length as a variable-length integer (one byte below
/// 64, two below 16384), then its bytes.
fn vector(bytes: &mut Vec<u8>, data: &[u8]) {
    let length = u16::try_from(data.len()).unwrap();
    assert!(length < 0x4000);
    if length < 64 {
        bytes.push(length as u8);
    } else {
        bytes.extend_from_slice(&(0x4000 | length).to_be_bytes());
    }
    bytes.extend_from_slice(data);
}

/// Review of a19dd6d..a8b802d, 4: an application message in the clear (a
/// `PublicMessage`), which OpenMLS refuses, is unreadable, never a local
/// failure tried again forever; the batch goes on.
#[tokio::test]
async fn an_application_message_in_the_clear_is_unreadable() {
    let mut dm = Dm::new().await;
    joined(&dm, State::Joined).await;
    let epoch = dm.epoch().await;
    let group_id = crate::sync::testing::identity().to_group_id();
    let mut clear = Vec::new();
    clear.extend_from_slice(&1u16.to_be_bytes()); // MLS 1.0
    clear.extend_from_slice(&1u16.to_be_bytes()); // a PublicMessage
    vector(&mut clear, group_id.as_slice());
    clear.extend_from_slice(&epoch.to_be_bytes());
    clear.push(1); // from a member...
    clear.extend_from_slice(&1u32.to_be_bytes()); // ...Bob's leaf
    vector(&mut clear, &[]); // no authenticated data
    clear.push(1); // application content
    vector(&mut clear, b"in the clear");
    vector(&mut clear, &[0; 64]); // a signature
    vector(&mut clear, &[0; 32]); // a membership tag
    let mut message = dm.garbage(proto::MessageKind::Application).await;
    message.mls_message = clear;
    let next = dm.bob_sends(b"next").await;
    let read = read(&dm, None, vec![message, next]).await.unwrap();
    assert_eq!((read.cursor, read.stop, read.written), (3, None, 2));
    assert_eq!(rows(&dm).await, [(2, 2, vec![]), (3, 1, b"next".to_vec())]);
}

/// Task 10c, rule G: the commit of a later generation of the conversation
/// (its recreation) stops the batch as such, never `OutOfSync`; what
/// precedes it is kept.
#[tokio::test]
async fn a_recreation_in_the_sequence_is_told_apart() {
    let mut dm = Dm::new().await;
    joined(&dm, State::Joined).await;
    let first = dm.bob_sends(b"before").await;
    let (recreation, _, _) = dm.bob_recreates(1).await;
    let read = read(&dm, None, vec![first, recreation]).await.unwrap();
    assert_eq!(
        (read.cursor, read.stop),
        (2, Some(Trigger::LaterGeneration))
    );
    assert!(!read.ended);
}

/// Task 10c, review of its plan, B: the old sequence read in neutral mode
/// moves only the cursor. A gap between numbers seen is written and read
/// past; a commit it cannot process, a message of another epoch and its
/// own removal are passed over (the message written as unreadable); the
/// commit of a later generation ends it, the cursor before it.
#[tokio::test]
async fn the_old_sequence_is_read_past_what_would_stop_it() {
    let mut dm = Dm::new().await;
    joined(&dm, State::Joined).await;
    let first = dm.bob_sends(b"first").await;
    let _purged = dm.bob_sends(b"purged").await;
    let after_gap = dm.bob_sends(b"after the gap").await;
    let bad = dm.garbage(proto::MessageKind::Commit).await;
    let removal = dm.server_removes_alice();
    let mut other_epoch = dm.bob_sends(b"another epoch").await;
    other_epoch.epoch += 5;
    let last = dm.bob_sends(b"last").await;
    let (recreation, _, _) = dm.bob_recreates(1).await;
    let messages = vec![
        first,
        after_gap,
        bad,
        removal,
        other_epoch.clone(),
        last.clone(),
        recreation,
    ];
    let read = read_as(&dm, None, messages, true).await.unwrap();
    assert_eq!(read.stop, None);
    assert!(read.ended);
    assert!(!read.removal_proposed);
    assert_eq!(read.cursor, last.seq, "before the recreation");
    let rows = rows(&dm).await;
    let text = |seq: u64| rows.iter().find(|(at, _, _)| *at == seq).cloned();
    assert_eq!(text(2).map(|row| row.2), Some(b"first".to_vec()));
    assert_eq!(text(3).map(|row| row.1), Some(3), "the gap");
    assert_eq!(text(4).map(|row| row.2), Some(b"after the gap".to_vec()));
    assert_eq!(
        text(other_epoch.seq).map(|row| row.1),
        Some(2),
        "unreadable"
    );
    assert_eq!(cursor(&dm).await, last.seq);
}

/// Issue #13: a commit adding a device of a later client stops the old
/// sequence too, never passed over (what follows it would be lost), from
/// the time it was sent; never an alarm.
#[tokio::test]
async fn a_later_client_s_device_stops_even_the_old_sequence() {
    let mut dm = Dm::new().await;
    joined(&dm, State::Joined).await;
    let later = crate::sync::testing::Device::with_certificate(2, 9, &dm.bob_root, Some(2));
    let first = dm.bob_sends(b"first").await;
    let (added, _) = dm.bob_adds_a_later_device(&later).await;
    for neutral in [false, true] {
        let read = read_as(&dm, None, vec![first.clone(), added.clone()], neutral)
            .await
            .unwrap();
        assert_eq!(
            (read.cursor, read.stop),
            (
                first.seq,
                Some(Trigger::ClientOutdated {
                    from_ms: Some(added.server_time_ms)
                })
            ),
            "neutral: {neutral}"
        );
    }
}
