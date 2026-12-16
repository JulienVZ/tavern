// SPDX-License-Identifier: AGPL-3.0-or-later

//! What the messaging screens read through the engine (task 12, lot 1): a
//! conversation and a window of its rows, the devices of its members, its
//! open alarms in order, the list with the DMs continued after a restore,
//! and where a message of the outbox stands.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "tests panic on failure"
)]

use uuid::Uuid;

use super::live::conversation_view;
use super::screens::{Devices, Kept, Window, listed, outgoing_status, read_kept};
use super::testing::{CONVERSATION, Dm, FakeInstance, NOW_MS};
use super::{OutgoingStatus, ResyncRetryView, engine_tests};
use crate::local::StoredText;
use crate::local::sync::{
    self as kept, AlarmCause, AlarmRecord, Conversation, MessageKind, MessageRow, OutboxStatus,
    Page, ResyncRetry, State,
};

fn row(seq: u64, sent_at_ms: u64) -> MessageRow {
    MessageRow {
        seq,
        sender_device: None,
        sent_at_ms,
        kind: MessageKind::Text(b"text".to_vec()),
        outbox_id: None,
        sender_user: None,
    }
}

fn kept_of(id: u128, unread: u64, last: Option<MessageRow>) -> Kept {
    Kept {
        conversation: Conversation::new(Uuid::from_u128(id), State::Joined, NOW_MS),
        outbox: Vec::new(),
        continued_by: None,
        open_alarms: Vec::new(),
        unread,
        peer: None,
        peer_name: None,
        member_devices: None,
        last,
        rows: Vec::new(),
    }
}

/// A DM continued after a restore is not listed; its continuation is, with
/// the unread messages of the whole chain, and the latest last row of the
/// earlier ones while it has none.
#[test]
fn a_continued_dm_is_listed_through_its_continuation() {
    let mut first = kept_of(1, 2, Some(row(3, 10)));
    let mut second = kept_of(2, 1, Some(row(1, 20)));
    let third = kept_of(3, 4, None);
    let alone = kept_of(9, 5, Some(row(7, 5)));
    first.continued_by = Some(Uuid::from_u128(2));
    second.continued_by = Some(Uuid::from_u128(3));
    let mut shown = listed(vec![first, alone, second, third]);
    shown.sort_by_key(|listed| listed.kept.conversation.id);
    let shown: Vec<_> = shown
        .iter()
        .map(|listed| {
            (
                listed.kept.conversation.id.as_u128(),
                listed.unread,
                listed.last.as_ref().map(|row| row.sent_at_ms),
            )
        })
        .collect();
    assert_eq!(shown, [(3, 7, Some(20)), (9, 5, Some(5))]);
}

/// A message waiting is sent only while its conversation sends.
#[test]
fn a_waiting_message_is_shown_waiting_while_nothing_is_sent() {
    let joined = Conversation::new(CONVERSATION, State::Joined, NOW_MS);
    let mut read_only = joined.clone();
    read_only.read_only = true;
    let outside = Conversation::new(CONVERSATION, State::Outside, NOW_MS);
    assert_eq!(
        outgoing_status(OutboxStatus::Waiting, &joined),
        OutgoingStatus::Sending
    );
    assert_eq!(
        outgoing_status(OutboxStatus::Waiting, &read_only),
        OutgoingStatus::Waiting
    );
    assert_eq!(
        outgoing_status(OutboxStatus::Waiting, &outside),
        OutgoingStatus::Waiting
    );
    assert_eq!(
        outgoing_status(OutboxStatus::Failed, &joined),
        OutgoingStatus::Failed
    );
    assert_eq!(
        outgoing_status(OutboxStatus::Expired, &outside),
        OutgoingStatus::Expired
    );
}

/// A joined conversation read with a window: each member's devices in the
/// group held, its open alarms (those only keeping lifts first), its retry
/// of resyncs, its outbox and the rows asked, together.
#[tokio::test]
async fn a_conversation_is_read_with_its_window() {
    let dm = Dm::new().await;
    engine_tests::joined(&dm).await;
    let (alice, bob) = (dm.alice.user_id, dm.bob.user_id);
    let bob_device = dm.bob.device_id;
    let read = dm
        .alice
        .store
        .transaction(move |transaction| {
            let mut conversation = kept::conversation(transaction, CONVERSATION)?.unwrap();
            conversation.resync_retry = ResyncRetry::Failed;
            kept::put_conversation(transaction, &conversation, NOW_MS)?;
            kept::put_dm_peer(transaction, CONVERSATION, bob)?;
            for (cause, device, user) in [
                (AlarmCause::Leaf, Some(bob_device), None),
                (AlarmCause::DeviceChanged, Some(bob_device), Some(bob)),
            ] {
                kept::record_alarm(
                    transaction,
                    Some(CONVERSATION),
                    &AlarmRecord {
                        cause,
                        device,
                        user,
                        at_ms: NOW_MS,
                        lifted: false,
                    },
                )?;
            }
            for seq in 2..=4 {
                crate::local::store_text(
                    transaction,
                    &StoredText {
                        conversation: CONVERSATION,
                        seq,
                        sender_device: Some(bob_device),
                        sender_user: Some(bob),
                        sent_at_ms: NOW_MS + seq,
                        body: b"hello",
                    },
                )?;
            }
            kept::queue_message(transaction, CONVERSATION, Uuid::new_v4(), b"out", NOW_MS)?;
            read_kept(
                transaction,
                CONVERSATION,
                alice,
                Devices::Read(None),
                Some(Window {
                    page: Page::After(2),
                    limit: 10,
                }),
            )
        })
        .await
        .unwrap()
        .unwrap();
    assert_eq!(read.member_devices, Some(vec![(alice, 1), (bob, 1)]));
    assert_eq!(
        read.open_alarms
            .iter()
            .map(|(cause, _)| *cause)
            .collect::<Vec<_>>(),
        [AlarmCause::DeviceChanged, AlarmCause::Leaf]
    );
    assert_eq!(read.conversation.resync_retry, ResyncRetry::Failed);
    assert_eq!(read.peer, Some(bob));
    assert_eq!(read.unread, 3);
    assert_eq!(read.outbox.len(), 1);
    assert_eq!(
        read.rows.iter().map(|row| row.seq).collect::<Vec<_>>(),
        [3, 4]
    );
    assert_eq!(read.last.map(|row| row.seq), Some(4));
}

/// Out of `Joined`, no devices are read: there is no group to read them in.
#[tokio::test]
async fn devices_are_read_in_joined_only() {
    let dm = Dm::new().await;
    let alice = dm.alice.user_id;
    let read = dm
        .alice
        .store
        .transaction(move |transaction| {
            kept::put_conversation(
                transaction,
                &Conversation::new(CONVERSATION, State::Outside, NOW_MS),
                NOW_MS,
            )?;
            read_kept(transaction, CONVERSATION, alice, Devices::Read(None), None)
        })
        .await
        .unwrap()
        .unwrap();
    assert_eq!(read.member_devices, None);
    assert!(read.rows.is_empty());
}

/// Mid-way review, minor 2: the view shows the retry of a conversation
/// broken by its resyncs as kept, `Failed` included (the banner of a
/// failed retry offers the recreation).
#[tokio::test]
async fn the_view_shows_the_retry_of_resyncs() {
    let dm = Dm::new().await;
    engine_tests::joined(&dm).await;
    let instance = FakeInstance::of(&dm);
    let running = engine_tests::start(&dm, &instance);
    for (kept_value, shown) in [
        (ResyncRetry::None, ResyncRetryView::None),
        (ResyncRetry::Trying, ResyncRetryView::Trying),
        (ResyncRetry::Failed, ResyncRetryView::Failed),
    ] {
        dm.alice
            .store
            .transaction(move |transaction| {
                let mut conversation = kept::conversation(transaction, CONVERSATION)?.unwrap();
                conversation.resync_retry = kept_value;
                kept::put_conversation(transaction, &conversation, NOW_MS)
            })
            .await
            .unwrap();
        let read = running
            .engine
            .kept(CONVERSATION, None)
            .await
            .unwrap()
            .unwrap();
        let (view, _) = conversation_view(&running.engine, read);
        assert_eq!(view.resync_retry, shown);
    }
    engine_tests::stop(running.engine).await;
}

/// Mid-way review, minor 5: the list loads no group, the devices of its
/// members being shown in the conversation's view only.
#[tokio::test]
async fn the_list_loads_no_group() {
    let dm = Dm::new().await;
    engine_tests::joined(&dm).await;
    let instance = FakeInstance::of(&dm);
    let running = engine_tests::start(&dm, &instance);
    let all = running.engine.all_kept().await.unwrap();
    assert_eq!(all.len(), 1);
    assert_eq!(all[0].conversation.state, State::Joined);
    assert_eq!(all[0].member_devices, None);
    let one = running
        .engine
        .kept(CONVERSATION, None)
        .await
        .unwrap()
        .unwrap();
    assert!(one.member_devices.is_some());
    engine_tests::stop(running.engine).await;
}
