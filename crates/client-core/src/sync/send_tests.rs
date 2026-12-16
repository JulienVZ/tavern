// SPDX-License-Identifier: AGPL-3.0-or-later

//! Commits and sending (ADR 0019, task 10b, commit 4), against a fake
//! instance that sequences what Alice's device sends: the group's creation,
//! the one pending commit (the server's removals, the leaf's update), its
//! merge in the order of the sequence, its idempotent resend, and the
//! outbox with its three classes of refusal and the retention.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "tests panic on failure"
)]

use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use tavern_crypto::mls::group_id::GroupIdentity;
use tavern_crypto::mls::{ExpectedGroup, Group, Incoming};
use tavern_protocol::gateway::v1 as proto;
use tavern_protocol::gateway::v1::client_frame::Payload as ClientPayload;
use tavern_protocol::gateway::v1::server_frame::Payload as ServerPayload;
use tokio::time::Instant;
use uuid::Uuid;

use super::engine_tests::{Running, connected, kept_conversation, start, stop, until};
use super::testing::{CONVERSATION, Dm, FakeInstance, NOW_MS};
use super::*;
use crate::error::MessageRefusal;
use crate::local::sync::{self as kept, Conversation, OutboxStatus, State};

/// Alice's conversation, joined, her leaf already updated (number 2):
/// nothing to commit at the pass.
async fn updated(dm: &mut Dm) {
    dm.alice_updates().await;
    let mut conversation = Conversation::new(CONVERSATION, State::Joined, NOW_MS);
    conversation.cursor = 2;
    conversation.acked_seq = 2;
    conversation.leaf_updated_at_ms = Some(NOW_MS);
    dm.alice
        .store
        .transaction(move |transaction| kept::put_conversation(transaction, &conversation, NOW_MS))
        .await
        .unwrap();
}

/// Alice's conversation joined by Welcome at the creation (number 1), her
/// leaf still her KeyPackage's.
async fn joined(dm: &Dm) {
    super::engine_tests::joined(dm).await;
}

/// The engine started on `dm`, connected, its pass done; the instance takes
/// commits.
async fn running(dm: &Dm) -> (Running, Arc<FakeInstance>) {
    let instance = FakeInstance::of(dm);
    instance.takes_commits.store(true, Ordering::Release);
    *instance.conversations.lock().unwrap() = vec![dm.listed().await];
    let running = start(dm, &instance);
    *instance.gateway.lock().unwrap() = Some(running.gateway.clone());
    running.gateway.send(connected(9)).await.unwrap();
    until("the pass", || async {
        !instance
            .sent(|payload| matches!(payload, ClientPayload::Heartbeat(_)))
            .is_empty()
    })
    .await;
    (running, instance)
}

async fn pending(dm: &Dm) -> Option<kept::PendingCommit> {
    dm.alice
        .store
        .transaction(|transaction| kept::pending_commit(transaction, CONVERSATION))
        .await
        .unwrap()
}

async fn outbox(dm: &Dm) -> Vec<kept::OutboxEntry> {
    dm.alice
        .store
        .transaction(|transaction| kept::outbox(transaction, CONVERSATION))
        .await
        .unwrap()
}

fn sends(instance: &FakeInstance) -> Vec<proto::SendMessage> {
    instance
        .sent(|payload| matches!(payload, ClientPayload::SendMessage(_)))
        .into_iter()
        .map(|payload| match payload {
            ClientPayload::SendMessage(send) => send,
            _ => unreachable!(),
        })
        .collect()
}

fn refused(code: proto::ErrorCode) -> Result<ServerPayload, RequestError> {
    Err(RequestError::Refused {
        code,
        retry_after_ms: 0,
        current_epoch: 0,
    })
}

/// The last message of the instance's sequence of `conversation`.
fn last(instance: &FakeInstance, conversation: Uuid) -> proto::StoredMessage {
    instance
        .sequence
        .lock()
        .unwrap()
        .iter()
        .rev()
        .find(|message| message.conversation_id == conversation.as_bytes())
        .unwrap()
        .clone()
}

/// A text is encrypted, kept, sent once, and read by the peer; its row
/// keeps its local id.
#[tokio::test(start_paused = true)]
async fn a_text_is_sent_and_read_by_the_peer() {
    let mut dm = Dm::new().await;
    updated(&mut dm).await;
    let (running, instance) = running(&dm).await;
    let local = running
        .engine
        .send_text(CONVERSATION, b"hello".to_vec())
        .await
        .unwrap();
    until("sent", || async { outbox(&dm).await.is_empty() }).await;
    let rows = running
        .engine
        .messages(CONVERSATION, kept::Page::Before(None), 10)
        .await
        .unwrap();
    let mine = rows.last().unwrap();
    assert_eq!(mine.outbox_id, Some(local));
    assert_eq!(mine.kind, kept::MessageKind::Text(b"hello".to_vec()));
    assert_eq!(sends(&instance).len(), 1);
    let sent = last(&instance, CONVERSATION);
    assert_eq!(sent.seq, mine.seq);
    match dm.bob_reads(&sent.mls_message).await {
        Incoming::Application { content, .. } => assert_eq!(content.expose(), b"hello"),
        other => panic!("{other:?}"),
    }
    stop(running.engine).await;
}

/// The group's creation: KeyPackages claimed, the first commit sent with
/// its Welcome, merged at its acknowledgement (the cursor its number); the
/// creator's leaf, its KeyPackage's, updated at once. The peer joins by the
/// Welcome and reads what follows.
#[tokio::test(start_paused = true)]
async fn the_group_is_created_then_its_leaf_updated() {
    let dm = Dm::new().await;
    let other = Uuid::from_u128(0xc2);
    let instance = FakeInstance::of(&dm);
    instance.takes_commits.store(true, Ordering::Release);
    let mut listed = dm.listed().await;
    (
        listed.conversation_id,
        listed.generation,
        listed.epoch,
        listed.joined,
    ) = (other, None, None, false);
    *instance.conversations.lock().unwrap() = vec![listed];
    let claimed = dm.bob.claimed(&dm.keys).await;
    instance
        .claims
        .lock()
        .unwrap()
        .insert(dm.bob.user_id, vec![vec![claimed]]);
    let running = start(&dm, &instance);
    running.gateway.send(connected(9)).await.unwrap();
    until("listed", || async {
        dm.alice
            .store
            .transaction(move |transaction| kept::conversation(transaction, other))
            .await
            .unwrap()
            .is_some()
    })
    .await;
    running
        .engine
        .shared
        .send(other, Input::Trigger(Trigger::Reserved));
    until("created and updated", || async {
        instance.submitted.lock().unwrap().len() == 2
            && dm
                .alice
                .store
                .transaction(move |transaction| {
                    Ok::<_, LocalStoreError>((
                        kept::conversation(transaction, other)?,
                        kept::pending_commit(transaction, other)?,
                    ))
                })
                .await
                .unwrap()
                .1
                .is_none()
    })
    .await;
    let kept_now = dm
        .alice
        .store
        .transaction(move |transaction| kept::conversation(transaction, other))
        .await
        .unwrap()
        .unwrap();
    assert_eq!((kept_now.state, kept_now.cursor), (State::Joined, 2));
    let submitted = instance.submitted.lock().unwrap().clone();
    assert_eq!((submitted[0].epoch, submitted[1].epoch), (0, 1));
    assert!(!submitted[0].mls_welcome.is_empty());
    assert!(!submitted[0].external && !submitted[1].external);

    // Bob joins by the Welcome, processes the update, reads what follows.
    let (participants, keys, sender) =
        (dm.participants.clone(), dm.keys.clone(), dm.external_sender);
    let (welcome, update) = (
        submitted[0].mls_welcome.clone(),
        submitted[1].mls_commit.clone(),
    );
    dm.bob
        .mls(move |provider, _, _| {
            let expected = ExpectedGroup {
                identity: GroupIdentity {
                    conversation_id: *other.as_bytes(),
                    generation: 0,
                },
                participants: &participants,
            };
            Group::join(provider, &welcome, &expected, &keys, &sender)?;
            let mut group = Group::load(provider, expected.identity)?.unwrap();
            group.process(provider, &update, &keys)?;
            Ok(())
        })
        .await
        .unwrap();
    running
        .engine
        .send_text(other, b"after the creation".to_vec())
        .await
        .unwrap();
    until("sent", || async { sends(&instance).len() == 1 }).await;
    let sent = last(&instance, other).mls_message;
    let keys = dm.keys.clone();
    let read = dm
        .bob
        .mls(move |provider, _, _| {
            let identity = GroupIdentity {
                conversation_id: *other.as_bytes(),
                generation: 0,
            };
            Ok(Group::load(provider, identity)?
                .unwrap()
                .process(provider, &sent, &keys)?)
        })
        .await
        .unwrap();
    assert!(
        matches!(read, Incoming::Application { content, .. } if content.expose() == b"after the creation")
    );
    stop(running.engine).await;
}

/// Review of v2, a: a creation refused as invalid is made again once with
/// KeyPackages claimed again, then left to another device.
#[tokio::test(start_paused = true)]
async fn a_creation_refused_twice_is_left_to_another_device() {
    let dm = Dm::new().await;
    let other = Uuid::from_u128(0xc3);
    let instance = FakeInstance::of(&dm);
    instance.takes_commits.store(true, Ordering::Release);
    let mut listed = dm.listed().await;
    (
        listed.conversation_id,
        listed.generation,
        listed.epoch,
        listed.joined,
    ) = (other, None, None, false);
    *instance.conversations.lock().unwrap() = vec![listed];
    let turns = vec![
        vec![dm.bob.claimed(&dm.keys).await],
        vec![dm.bob.claimed(&dm.keys).await],
    ];
    instance
        .claims
        .lock()
        .unwrap()
        .insert(dm.bob.user_id, turns);
    instance.answers.lock().unwrap().extend([
        refused(proto::ErrorCode::InvalidCommit),
        refused(proto::ErrorCode::InvalidCommit),
    ]);
    let running = start(&dm, &instance);
    running.gateway.send(connected(9)).await.unwrap();
    until("listed", || async {
        dm.alice
            .store
            .transaction(move |transaction| kept::conversation(transaction, other))
            .await
            .unwrap()
            .is_some()
    })
    .await;
    running
        .engine
        .shared
        .send(other, Input::Trigger(Trigger::Reserved));
    until("left to another device", || async {
        dm.alice
            .store
            .transaction(move |transaction| kept::conversation(transaction, other))
            .await
            .unwrap()
            .is_some_and(|conversation| conversation.creation_failed())
    })
    .await;
    let submitted = instance.submitted.lock().unwrap().clone();
    assert_eq!(submitted.len(), 2, "made again once");
    assert_ne!(submitted[0].mls_commit, submitted[1].mls_commit);
    tokio::time::sleep(Duration::from_secs(30)).await;
    assert_eq!(instance.submitted.lock().unwrap().len(), 2, "no third");
    stop(running.engine).await;
}

/// The server's removal of another leaf, read live, is committed after a
/// random delay of up to 2 seconds (I10), never at once; the commit merges
/// when the reading reaches it, and the next message of another device,
/// numbered just before it, is read first (C2).
#[tokio::test(start_paused = true)]
async fn the_server_s_removal_is_committed_after_a_delay_and_merged_in_order() {
    let mut dm = Dm::new().await;
    updated(&mut dm).await;
    let (running, instance) = running(&dm).await;
    // Bob's message of this epoch, sequenced right before Alice's commit.
    let before = dm.bob_sends(b"just before").await;
    dm.sequence.pop();
    instance.before_answer.lock().unwrap().push(before);
    let removal = dm.server_removes_bob();
    instance.sequence.lock().unwrap().push(removal.clone());
    let sent_at = Instant::now();
    running
        .gateway
        .send(GatewayEvent::Sequenced(removal))
        .await
        .unwrap();
    until("committed", || async {
        !instance.submitted.lock().unwrap().is_empty()
    })
    .await;
    let committed_at = instance
        .requests
        .lock()
        .unwrap()
        .iter()
        .find(|(_, payload)| matches!(payload, ClientPayload::SubmitCommit(_)))
        .unwrap()
        .0;
    let delay = committed_at - sent_at;
    assert!(
        delay >= Duration::from_millis(1) && delay <= Duration::from_millis(2_001),
        "{delay:?}"
    );
    until("merged", || async { pending(&dm).await.is_none() }).await;
    let kept_now = kept_conversation(&dm).await.unwrap();
    assert_eq!(
        kept_now.cursor, 5,
        "the removal (3), Bob's message (4), the commit (5)"
    );
    assert_eq!(
        super::engine_tests::texts(&dm).await,
        [(4, b"just before".to_vec())]
    );
    stop(running.engine).await;
}

/// The review of the plan of 10c, its probe (the CI failure of
/// `out_of_sync_twice_breaks_the_conversation`): the identity keys cannot
/// be read for 5 seconds around the server's removal, the cache empty (the
/// device just connected). The reading and the commit are tried again: the
/// removal is committed once the keys can be read, never left aside.
#[tokio::test(start_paused = true)]
async fn the_removal_is_committed_although_the_keys_failed_around_it() {
    let mut dm = Dm::new().await;
    updated(&mut dm).await;
    let instance = FakeInstance::of(&dm);
    instance.takes_commits.store(true, Ordering::Release);
    *instance.conversations.lock().unwrap() = vec![dm.listed().await];
    let failing_until = Instant::now() + Duration::from_secs(5);
    *instance.keys_fail_until.lock().unwrap() = Some(failing_until);
    let running = start(&dm, &instance);
    *instance.gateway.lock().unwrap() = Some(running.gateway.clone());
    running.gateway.send(connected(9)).await.unwrap();
    let removal = dm.server_removes_bob();
    instance.sequence.lock().unwrap().push(removal.clone());
    running
        .gateway
        .send(GatewayEvent::Sequenced(removal))
        .await
        .unwrap();
    until("committed", || async {
        !instance.submitted.lock().unwrap().is_empty()
    })
    .await;
    assert!(
        instance.keys_failed.load(Ordering::Acquire) > 0,
        "it failed"
    );
    assert!(Instant::now() >= failing_until);
    until("merged", || async { pending(&dm).await.is_none() }).await;
    assert_eq!(kept_conversation(&dm).await.unwrap().cursor, 4);
    assert_eq!(instance.submitted.lock().unwrap().len(), 1);
    stop(running.engine).await;
}

/// The same for `build` alone: the removal already read before a restart
/// (the cursor past it, no commit kept), and the keys failing for 5 seconds
/// from the connection, when the pass builds the commit. `Build` comes
/// again: committed.
#[tokio::test(start_paused = true)]
async fn a_build_whose_keys_failed_is_tried_again() {
    let mut dm = Dm::new().await;
    updated(&mut dm).await;
    let removal = dm.server_removes_bob();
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
    assert_eq!(kept_conversation(&dm).await.unwrap().cursor, 3);
    let instance = FakeInstance::of(&dm);
    instance.takes_commits.store(true, Ordering::Release);
    *instance.conversations.lock().unwrap() = vec![dm.listed().await];
    let failing_until = Instant::now() + Duration::from_secs(5);
    *instance.keys_fail_until.lock().unwrap() = Some(failing_until);
    let running = start(&dm, &instance);
    *instance.gateway.lock().unwrap() = Some(running.gateway.clone());
    running.gateway.send(connected(9)).await.unwrap();
    until("committed", || async {
        !instance.submitted.lock().unwrap().is_empty()
    })
    .await;
    assert!(
        instance.keys_failed.load(Ordering::Acquire) > 0,
        "it failed"
    );
    until("merged", || async { pending(&dm).await.is_none() }).await;
    assert_eq!(kept_conversation(&dm).await.unwrap().cursor, 4);
    stop(running.engine).await;
}

/// The reading alone: an instance in minor 8, where the engine reads and
/// builds nothing (no `Build` to read first), a message of Bob's arrives
/// while the keys cannot be read. The reading is tried again: read.
#[tokio::test(start_paused = true)]
async fn a_reading_whose_keys_failed_is_tried_again() {
    let mut dm = Dm::new().await;
    updated(&mut dm).await;
    let instance = FakeInstance::of(&dm);
    *instance.conversations.lock().unwrap() = vec![dm.listed().await];
    *instance.keys_fail_until.lock().unwrap() = Some(Instant::now() + Duration::from_secs(5));
    let running = start(&dm, &instance);
    *instance.gateway.lock().unwrap() = Some(running.gateway.clone());
    running.gateway.send(connected(8)).await.unwrap();
    let message = dm.bob_sends(b"while the keys fail").await;
    instance.sequence.lock().unwrap().push(message.clone());
    running
        .gateway
        .send(GatewayEvent::Sequenced(message))
        .await
        .unwrap();
    until("read", || async {
        kept_conversation(&dm).await.unwrap().cursor == 3
    })
    .await;
    assert!(
        instance.keys_failed.load(Ordering::Acquire) > 0,
        "it failed"
    );
    assert_eq!(
        super::engine_tests::texts(&dm).await,
        [(3, b"while the keys fail".to_vec())]
    );
    stop(running.engine).await;
}

/// Its acknowledgement lost, the commit is not sent again before the
/// sequence is read to its end: found there by its hash, it is merged once,
/// never sent again.
#[tokio::test(start_paused = true)]
async fn a_commit_whose_acknowledgement_is_lost_is_merged_once() {
    let mut dm = Dm::new().await;
    updated(&mut dm).await;
    let (running, instance) = running(&dm).await;
    instance.lose_ack.store(true, Ordering::Release);
    let removal = dm.server_removes_bob();
    instance.sequence.lock().unwrap().push(removal.clone());
    running
        .gateway
        .send(GatewayEvent::Sequenced(removal))
        .await
        .unwrap();
    until("sent", || async {
        !instance.submitted.lock().unwrap().is_empty()
    })
    .await;
    until("merged", || async { pending(&dm).await.is_none() }).await;
    tokio::time::sleep(Duration::from_secs(120)).await;
    assert_eq!(
        instance.submitted.lock().unwrap().len(),
        1,
        "found in the sequence, never sent again"
    );
    let commits = instance
        .sequence
        .lock()
        .unwrap()
        .iter()
        .filter(|message| message.kind == proto::MessageKind::Commit as i32)
        .count();
    assert_eq!(commits, 3, "the creation, Alice's update, this commit once");
    assert_eq!(kept_conversation(&dm).await.unwrap().cursor, 4);
    stop(running.engine).await;
}

/// No answer, and the instance did not take it: the sequence read to its
/// end does not have it, so the commit is sent again, the same bytes, and
/// merged once accepted.
#[tokio::test(start_paused = true)]
async fn a_commit_without_an_answer_not_taken_is_sent_again_after_the_reading() {
    let mut dm = Dm::new().await;
    updated(&mut dm).await;
    let (running, instance) = running(&dm).await;
    instance
        .answers
        .lock()
        .unwrap()
        .push_back(Err(RequestError::TimedOut));
    let removal = dm.server_removes_bob();
    instance.sequence.lock().unwrap().push(removal.clone());
    running
        .gateway
        .send(GatewayEvent::Sequenced(removal))
        .await
        .unwrap();
    until("sent again", || async {
        instance.submitted.lock().unwrap().len() == 2
    })
    .await;
    until("merged", || async { pending(&dm).await.is_none() }).await;
    let submitted = instance.submitted.lock().unwrap().clone();
    assert_eq!(submitted.len(), 2, "sent again once");
    assert_eq!(submitted[0].mls_commit, submitted[1].mls_commit);
    let requests: Vec<ClientPayload> = instance
        .requests
        .lock()
        .unwrap()
        .iter()
        .map(|(_, payload)| payload.clone())
        .collect();
    let commits: Vec<usize> = (0..requests.len())
        .filter(|at| matches!(requests[*at], ClientPayload::SubmitCommit(_)))
        .collect();
    assert!(
        requests[commits[0]..commits[1]]
            .iter()
            .any(|payload| matches!(payload, ClientPayload::FetchMessages(_))),
        "read before it was sent again"
    );
    stop(running.engine).await;
}

/// Row 9 of the crash points with the restart's first reading of the
/// sequence not sent (`row_9_a_member_s_commit_accepted_its_answer_lost`
/// failed so on the CI of 2dc093a): a member's commit accepted, the engine
/// stopped before its acknowledgement was written. The commit is in the
/// sequence: it is found there by its hash and merged, never sent again,
/// even when the reading that finds it comes late.
#[cfg(feature = "test-faults")]
#[tokio::test(start_paused = true)]
async fn a_commit_accepted_before_a_crash_waits_for_the_reading_that_finds_it() {
    let mut dm = Dm::new().await;
    updated(&mut dm).await;
    let (running, instance) = running(&dm).await;
    running
        .engine
        .crash_at(CrashPoint::CommitAccepted(FaultCommit::Member));
    let removal = dm.server_removes_bob();
    instance.sequence.lock().unwrap().push(removal.clone());
    running
        .gateway
        .send(GatewayEvent::Sequenced(removal))
        .await
        .unwrap();
    assert_eq!(
        running.engine.crashed().await,
        CrashPoint::CommitAccepted(FaultCommit::Member)
    );
    stop(running.engine).await;
    assert!(
        pending(&dm)
            .await
            .is_some_and(|pending| pending.seq.is_none())
    );
    assert_eq!(instance.submitted.lock().unwrap().len(), 1);

    // At the restart, the first reading is not sent.
    instance
        .fetch_errors
        .lock()
        .unwrap()
        .push_back(RequestError::NotSent);
    let again = start(&dm, &instance);
    *instance.gateway.lock().unwrap() = Some(again.gateway.clone());
    again.gateway.send(connected(9)).await.unwrap();
    until("found in the sequence and merged", || async {
        pending(&dm).await.is_none()
    })
    .await;
    assert_eq!(
        instance.submitted.lock().unwrap().len(),
        1,
        "never sent again"
    );
    stop(again.engine).await;
}

/// The leaf's update, due after a join (invariant 7), refused `STALE_EPOCH`
/// because another device committed first: abandoned, the sequence read up
/// to the winning commit, then built again at the new epoch (review of v2,
/// c; review of a19dd6d..a8b802d, minor 3).
#[tokio::test(start_paused = true)]
async fn a_commit_lost_to_another_is_built_again_after_the_reading() {
    let mut dm = Dm::new().await;
    joined(&dm).await;
    let theirs = dm.bob_updates().await;
    dm.sequence.pop();
    let instance = FakeInstance::of(&dm);
    instance.takes_commits.store(true, Ordering::Release);
    instance.before_answer.lock().unwrap().push(theirs);
    instance
        .answers
        .lock()
        .unwrap()
        .push_back(refused(proto::ErrorCode::StaleEpoch));
    *instance.conversations.lock().unwrap() = vec![dm.listed().await];
    let running = start(&dm, &instance);
    running.gateway.send(connected(9)).await.unwrap();
    until("built again and merged", || async {
        instance.submitted.lock().unwrap().len() == 2 && pending(&dm).await.is_none()
    })
    .await;
    let submitted = instance.submitted.lock().unwrap().clone();
    assert_eq!((submitted[0].epoch, submitted[1].epoch), (1, 2));
    assert_eq!(kept_conversation(&dm).await.unwrap().cursor, 3);
    stop(running.engine).await;
}

/// Decision 3: a definitive refusal fails the message at once, and the
/// next one is sent; a transient one is counted, the message failing at the
/// third, after waits of 1 and 2 seconds.
#[tokio::test(start_paused = true)]
async fn refusals_of_the_outbox_by_class() {
    let mut dm = Dm::new().await;
    updated(&mut dm).await;
    let (running, instance) = running(&dm).await;
    instance
        .answers
        .lock()
        .unwrap()
        .push_back(refused(proto::ErrorCode::PayloadTooLarge));
    let too_large = running
        .engine
        .send_text(CONVERSATION, b"too large".to_vec())
        .await
        .unwrap();
    running
        .engine
        .send_text(CONVERSATION, b"next".to_vec())
        .await
        .unwrap();
    until("the next sent", || async {
        outbox(&dm).await.iter().all(|entry| entry.id == too_large)
    })
    .await;
    assert_eq!(outbox(&dm).await[0].status, OutboxStatus::Failed);
    // Task 12: why it failed is kept; refused for good, it is never sent
    // again as it is.
    assert_eq!(
        outbox(&dm).await[0].failure,
        Some(kept::OutboxFailure::RefusedPermanently)
    );
    let retried = running
        .engine
        .outbox_action(CONVERSATION, too_large, screens::OutboxAction::Retry)
        .await
        .unwrap();
    assert_eq!(retried, Err(MessageRefusal::RefusedPermanently));

    instance.answers.lock().unwrap().extend([
        refused(proto::ErrorCode::Internal),
        refused(proto::ErrorCode::Internal),
        refused(proto::ErrorCode::Internal),
    ]);
    let started = Instant::now();
    let transient = running
        .engine
        .send_text(CONVERSATION, b"transient".to_vec())
        .await
        .unwrap();
    until("failed at the third", || async {
        outbox(&dm)
            .await
            .iter()
            .any(|entry| entry.id == transient && entry.status == OutboxStatus::Failed)
    })
    .await;
    let entry = outbox(&dm)
        .await
        .into_iter()
        .find(|entry| entry.id == transient)
        .unwrap();
    assert_eq!(entry.failures, 3);
    assert!(
        started.elapsed() >= Duration::from_secs(3),
        "waits of 1 and 2 s"
    );
    assert_eq!(entry.failure, Some(kept::OutboxFailure::FailedTransient));

    // Task 12: deleting a message still waiting is refused; a message that
    // failed is deleted; one that failed transiently is sent again with
    // its id, its failures counted from zero.
    let sent_before = sends(&instance).len();
    let id_before = sends(&instance).last().unwrap().client_message_id.clone();
    running
        .engine
        .outbox_action(CONVERSATION, too_large, screens::OutboxAction::Discard)
        .await
        .unwrap()
        .unwrap();
    assert!(outbox(&dm).await.iter().all(|entry| entry.id != too_large));
    running
        .engine
        .outbox_action(CONVERSATION, transient, screens::OutboxAction::Retry)
        .await
        .unwrap()
        .unwrap();
    until("sent again", || async { outbox(&dm).await.is_empty() }).await;
    let sent = sends(&instance);
    assert_eq!(sent.len(), sent_before + 1);
    assert_eq!(sent.last().unwrap().client_message_id, id_before);
    assert_eq!(
        running
            .engine
            .outbox_action(CONVERSATION, transient, screens::OutboxAction::Discard)
            .await
            .unwrap(),
        Err(MessageRefusal::NoSuchMessage)
    );
    stop(running.engine).await;
}

/// Decision 3: offline, nothing is sent and nothing counted; sent without
/// an answer, the same id and bytes go again, nothing counted.
#[tokio::test(start_paused = true)]
async fn the_outbox_counts_nothing_offline_or_unanswered() {
    let mut dm = Dm::new().await;
    updated(&mut dm).await;
    let (running, instance) = running(&dm).await;
    instance.connected.store(false, Ordering::Release);
    running
        .engine
        .send_text(CONVERSATION, b"offline".to_vec())
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_secs(5)).await;
    assert!(sends(&instance).is_empty());
    let waiting = outbox(&dm).await;
    assert_eq!((waiting[0].failures, waiting[0].first_sent), (0, None));

    instance.connected.store(true, Ordering::Release);
    // Three sends without an answer: none counted (a third counted one
    // would fail the message).
    instance.answers.lock().unwrap().extend([
        Err(RequestError::TimedOut),
        Err(RequestError::TimedOut),
        Err(RequestError::TimedOut),
    ]);
    running.gateway.send(connected(9)).await.unwrap();
    until("sent", || async { outbox(&dm).await.is_empty() }).await;
    let sent = sends(&instance);
    assert_eq!(sent.len(), 4);
    assert!(
        sent.iter()
            .all(|send| send.client_message_id == sent[0].client_message_id
                && send.mls_message == sent[0].mls_message)
    );
    stop(running.engine).await;
}

/// `STALE_EPOCH` on a message: the sequence read, the message encrypted
/// again for the new epoch, sent with the same id, and read by the peer.
#[tokio::test(start_paused = true)]
async fn a_message_of_a_past_epoch_is_encrypted_again() {
    let mut dm = Dm::new().await;
    updated(&mut dm).await;
    let (running, instance) = running(&dm).await;
    let theirs = dm.bob_updates().await;
    dm.sequence.pop();
    instance.before_answer.lock().unwrap().push(theirs);
    instance
        .answers
        .lock()
        .unwrap()
        .push_back(refused(proto::ErrorCode::StaleEpoch));
    running
        .engine
        .send_text(CONVERSATION, b"again".to_vec())
        .await
        .unwrap();
    until("sent", || async { outbox(&dm).await.is_empty() }).await;
    let sent = sends(&instance);
    assert_eq!(sent.len(), 2);
    assert_eq!(sent[0].client_message_id, sent[1].client_message_id);
    assert_ne!(sent[0].mls_message, sent[1].mls_message);
    match dm.bob_reads(&sent[1].mls_message).await {
        Incoming::Application { content, .. } => assert_eq!(content.expose(), b"again"),
        other => panic!("{other:?}"),
    }
    stop(running.engine).await;
}

/// Invariant 6 and review of v2, minor 3: a message first sent longer ago
/// than the retention (the smaller of the one announced then and now) is
/// never sent again.
#[tokio::test(start_paused = true)]
async fn a_message_past_the_retention_is_never_sent_again() {
    let mut dm = Dm::new().await;
    updated(&mut dm).await;
    dm.alice
        .store
        .transaction(|transaction| {
            kept::queue_message(
                transaction,
                CONVERSATION,
                Uuid::from_u128(1),
                b"old",
                NOW_MS,
            )?;
            let mut entry = kept::outbox(transaction, CONVERSATION)?.pop().unwrap();
            // First sent 6 days ago, when the retention was 5 days.
            entry.first_sent = Some((NOW_MS - 6 * state::DAY_MS, 5));
            kept::update_outbox(transaction, &entry)
        })
        .await
        .unwrap();
    let (running, instance) = running(&dm).await;
    until("past the retention", || async {
        outbox(&dm).await[0].status == OutboxStatus::Expired
    })
    .await;
    assert!(sends(&instance).is_empty());
    // As the application reads it.
    let (conversation, entries, _) = running
        .engine
        .conversation(CONVERSATION)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(conversation.state, State::Joined);
    assert_eq!(entries[0].body, b"old");
    assert_eq!(entries[0].status, OutboxStatus::Expired);
    stop(running.engine).await;
}

/// Task 12, mid-way review, minor 1: "retry" keeps the first send of a
/// failed message (the instance keeps its id twice the retention), so one
/// first sent past the retention becomes expired, never sent again.
#[tokio::test(start_paused = true)]
async fn a_failed_message_retried_keeps_its_first_send() {
    let mut dm = Dm::new().await;
    updated(&mut dm).await;
    let first_sent = Some((NOW_MS - 6 * state::DAY_MS, 5));
    let local_id = dm
        .alice
        .store
        .transaction(move |transaction| {
            kept::queue_message(
                transaction,
                CONVERSATION,
                Uuid::from_u128(2),
                b"failed long ago",
                NOW_MS,
            )?;
            let mut entry = kept::outbox(transaction, CONVERSATION)?.pop().unwrap();
            entry.status = OutboxStatus::Failed;
            entry.failures = 3;
            entry.failure = Some(kept::OutboxFailure::FailedTransient);
            entry.first_sent = first_sent;
            kept::update_outbox(transaction, &entry)?;
            Ok::<_, LocalStoreError>(entry.id)
        })
        .await
        .unwrap();
    let (running, instance) = running(&dm).await;
    running
        .engine
        .outbox_action(CONVERSATION, local_id, screens::OutboxAction::Retry)
        .await
        .unwrap()
        .unwrap();
    until("past the retention", || async {
        outbox(&dm).await[0].status == OutboxStatus::Expired
    })
    .await;
    let entry = outbox(&dm).await.remove(0);
    assert_eq!(entry.first_sent, first_sent);
    assert!(sends(&instance).is_empty());
    // Expired, it is no longer offered again.
    assert_eq!(
        running
            .engine
            .outbox_action(CONVERSATION, local_id, screens::OutboxAction::Retry)
            .await
            .unwrap(),
        Err(MessageRefusal::Expired)
    );
    stop(running.engine).await;
}

/// Invariant 4: while a commit waits, and while the server's removals wait
/// for their commit, the outbox is paused.
#[tokio::test(start_paused = true)]
async fn the_outbox_waits_for_the_pending_commit() {
    let dm = Dm::new().await;
    joined(&dm).await;
    // The instance takes no commit: the leaf's update stays pending.
    let instance = FakeInstance::of(&dm);
    *instance.conversations.lock().unwrap() = vec![dm.listed().await];
    let running = start(&dm, &instance);
    running.gateway.send(connected(9)).await.unwrap();
    until("the update pending", || async {
        pending(&dm).await.is_some()
    })
    .await;
    running
        .engine
        .send_text(CONVERSATION, b"waits".to_vec())
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_secs(5)).await;
    assert!(sends(&instance).is_empty());
    assert_eq!(outbox(&dm).await.len(), 1);
    assert_eq!(
        kept_conversation(&dm).await.unwrap().state,
        State::Joined,
        "nothing tried meanwhile"
    );
    stop(running.engine).await;
}

/// Review of v2, minor 2: a member's pending commit past the retention is
/// never sent again blindly: the sequence read, it is abandoned and built
/// again; a creation's is abandoned and the list read.
#[tokio::test(start_paused = true)]
async fn a_pending_commit_past_the_retention_is_never_sent_blindly() {
    let dm = Dm::new().await;
    joined(&dm).await;
    let instance = FakeInstance::of(&dm);
    *instance.conversations.lock().unwrap() = vec![dm.listed().await];
    let running = start(&dm, &instance);
    running.gateway.send(connected(9)).await.unwrap();
    until("the update pending", || async {
        pending(&dm).await.is_some()
    })
    .await;
    stop(running.engine).await;
    let first = pending(&dm).await.unwrap();
    dm.alice
        .store
        .transaction(|transaction| {
            transaction
                .execute(
                    "UPDATE pending_commits SET first_sent_at_ms = ?1, retention_days = 5",
                    [i64::try_from(NOW_MS - 6 * state::DAY_MS).unwrap()],
                )
                .map_err(|error| LocalStoreError::Database(error.to_string()))
        })
        .await
        .unwrap();
    instance.takes_commits.store(true, Ordering::Release);
    let before = instance.submitted.lock().unwrap().len();
    let running = start(&dm, &instance);
    running.gateway.send(connected(9)).await.unwrap();
    until("built again and merged", || async {
        instance.submitted.lock().unwrap().len() > before && pending(&dm).await.is_none()
    })
    .await;
    let submitted = instance.submitted.lock().unwrap().clone();
    assert!(
        submitted[before..]
            .iter()
            .all(|submit| submit.mls_commit != first.commit),
        "never sent again"
    );
    stop(running.engine).await;
}

/// The times at which requests matching `matching` were sent.
fn times(instance: &FakeInstance, matching: impl Fn(&ClientPayload) -> bool) -> Vec<Instant> {
    instance
        .requests
        .lock()
        .unwrap()
        .iter()
        .filter(|(_, payload)| matching(payload))
        .map(|(at, _)| *at)
        .fold(Vec::new(), |mut distinct, at| {
            // Two passes may send at the same instant: one try.
            if distinct.last() != Some(&at) {
                distinct.push(at);
            }
            distinct
        })
}

/// Whether each wait between `times` is longer than the one before, the
/// first at least a second.
fn waits_grow(times: &[Instant]) -> bool {
    let waits: Vec<Duration> = times.windows(2).map(|pair| pair[1] - pair[0]).collect();
    waits
        .first()
        .is_some_and(|first| *first >= Duration::from_secs(1))
        && waits.windows(2).all(|pair| pair[1] > pair[0])
}

/// Review of a8b802d..da59e63, 2: the gateway stays connected but sends
/// nothing (its queue full, a slow link): the pending commit is sent again
/// later and later without waiting for a pass, and accepted once the link
/// moves; the outbox, paused meanwhile, then goes on.
#[tokio::test(start_paused = true)]
async fn a_commit_never_sent_while_connected_is_sent_again_later() {
    let dm = Dm::new().await;
    joined(&dm).await;
    // Not taking commits: `NotSent`, connected.
    let instance = FakeInstance::of(&dm);
    *instance.conversations.lock().unwrap() = vec![dm.listed().await];
    let running = start(&dm, &instance);
    running.gateway.send(connected(9)).await.unwrap();
    running
        .engine
        .send_text(CONVERSATION, b"after the update".to_vec())
        .await
        .unwrap();
    let is_commit = |payload: &ClientPayload| matches!(payload, ClientPayload::SubmitCommit(_));
    until("four tries", || async {
        times(&instance, is_commit).len() >= 4
    })
    .await;
    let tried = times(&instance, is_commit);
    let waits: Vec<_> = tried.windows(2).map(|pair| pair[1] - pair[0]).collect();
    assert!(waits_grow(&tried[..4]), "{waits:?}");
    assert!(sends(&instance).is_empty(), "the outbox waits");
    instance.takes_commits.store(true, Ordering::Release);
    until("sent after the commit", || async {
        outbox(&dm).await.is_empty()
    })
    .await;
    assert!(pending(&dm).await.is_none());
    stop(running.engine).await;
}

/// Review of a8b802d..da59e63, 2 and minor 6: a message never sent though
/// connected, or sent without an answer, goes again later and later
/// (nothing counted), without waiting for a pass.
#[tokio::test(start_paused = true)]
async fn the_outbox_unsent_or_unanswered_waits_longer_each_time() {
    let mut dm = Dm::new().await;
    updated(&mut dm).await;
    let (running, instance) = running(&dm).await;
    instance.answers.lock().unwrap().extend([
        Err(RequestError::NotSent),
        Err(RequestError::NotSent),
        Err(RequestError::TimedOut),
        Err(RequestError::TimedOut),
    ]);
    running
        .engine
        .send_text(CONVERSATION, b"slow link".to_vec())
        .await
        .unwrap();
    until("sent", || async { outbox(&dm).await.is_empty() }).await;
    let is_send = |payload: &ClientPayload| matches!(payload, ClientPayload::SendMessage(_));
    let sent = times(&instance, is_send);
    assert_eq!(sent.len(), 5);
    assert!(waits_grow(&sent), "{sent:?}");
    stop(running.engine).await;
}

/// Commit 6a: a claim refused by the limits per pair waits as long as the
/// instance says, then the creation goes on, through `Engine::reserved`.
#[tokio::test(start_paused = true)]
async fn a_claim_refused_by_the_pair_s_limit_waits() {
    let dm = Dm::new().await;
    let other = Uuid::from_u128(0xc3);
    let instance = FakeInstance::of(&dm);
    instance.takes_commits.store(true, Ordering::Release);
    let claimed = dm.bob.claimed(&dm.keys).await;
    instance
        .claims
        .lock()
        .unwrap()
        .insert(dm.bob.user_id, vec![vec![claimed]]);
    instance
        .claim_errors
        .lock()
        .unwrap()
        .push_back(ClientError::Api {
            code: tavern_protocol::rest::ErrorCode::RateLimited,
            retry_after_ms: Some(30_000),
        });
    let running = start(&dm, &instance);
    running.gateway.send(connected(9)).await.unwrap();
    let started = Instant::now();
    running
        .engine
        .reserved(other, &[dm.alice.user_id, dm.bob.user_id]);
    until("created", || async {
        !instance.submitted.lock().unwrap().is_empty()
    })
    .await;
    assert!(started.elapsed() >= Duration::from_secs(30));
    stop(running.engine).await;
}

/// Commit 6a: an instance under gateway minor 9 is too old: shown, and the
/// device neither commits nor sends.
#[tokio::test(start_paused = true)]
async fn an_instance_too_old_is_read_only() {
    let dm = Dm::new().await;
    joined(&dm).await;
    let instance = FakeInstance::of(&dm);
    instance.takes_commits.store(true, Ordering::Release);
    *instance.conversations.lock().unwrap() = vec![dm.listed().await];
    let running = start(&dm, &instance);
    assert!(
        !running.engine.instance_too_old(),
        "unknown before connecting"
    );
    running.gateway.send(connected(8)).await.unwrap();
    running
        .engine
        .send_text(CONVERSATION, b"too old".to_vec())
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_secs(30)).await;
    assert!(running.engine.instance_too_old());
    assert!(instance.submitted.lock().unwrap().is_empty());
    assert!(sends(&instance).is_empty());
    stop(running.engine).await;
}

/// Final review of 10b, minor 7: a member's commit accepted, its number
/// known but not read yet, is never sent again, whatever asks for a send.
#[tokio::test(start_paused = true)]
async fn an_acknowledged_commit_is_never_sent_again() {
    let dm = Dm::new().await;
    joined(&dm).await;
    let instance = FakeInstance::of(&dm);
    instance.takes_commits.store(true, Ordering::Release);
    // Accepted at a number the sequence does not reach yet.
    instance
        .answers
        .lock()
        .unwrap()
        .push_back(Ok(ServerPayload::CommitAck(proto::CommitAck {
            seq: 99,
            new_epoch: 2,
            server_time_ms: NOW_MS,
        })));
    *instance.conversations.lock().unwrap() = vec![dm.listed().await];
    let running = start(&dm, &instance);
    running.gateway.send(connected(9)).await.unwrap();
    until("acknowledged", || async {
        pending(&dm)
            .await
            .is_some_and(|pending| pending.seq == Some(99))
    })
    .await;
    for text in [b"one".to_vec(), b"two".to_vec()] {
        running.engine.send_text(CONVERSATION, text).await.unwrap();
    }
    running.gateway.send(connected(9)).await.unwrap();
    tokio::time::sleep(Duration::from_secs(60)).await;
    assert_eq!(instance.submitted.lock().unwrap().len(), 1, "sent once");
    stop(running.engine).await;
}

/// Alice's conversation, her leaf updated `age` ago and `sent` messages
/// sent since.
async fn leaf_aged(dm: &mut Dm, age: u64, sent: u32) {
    updated(dm).await;
    let mut conversation = kept_conversation(dm).await.unwrap();
    conversation.leaf_updated_at_ms = Some(NOW_MS - age);
    conversation.sent_since_update = sent;
    dm.alice
        .store
        .transaction(move |transaction| kept::put_conversation(transaction, &conversation, NOW_MS))
        .await
        .unwrap();
}

/// Its update merged: the leaf's age and count start again (m4).
async fn leaf_renewed(dm: &Dm, instance: &FakeInstance) {
    until("updated and merged", || async {
        kept_conversation(dm).await.is_some_and(|kept| {
            kept.leaf_updated_at_ms.is_some_and(|at| at >= NOW_MS)
                && kept.sent_since_update == 0
                && kept.cursor == instance.sequence.lock().unwrap().len() as u64
        })
    })
    .await;
    assert_eq!(instance.submitted.lock().unwrap().len(), 1, "one update");
}

/// Task 10c, decision 3: a leaf updated 7 days ago is updated at the next
/// connection's pass.
#[tokio::test(start_paused = true)]
async fn a_leaf_seven_days_old_is_updated() {
    let mut dm = Dm::new().await;
    leaf_aged(&mut dm, state::LEAF_PERIOD_MS, 0).await;
    let (running, instance) = running(&dm).await;
    leaf_renewed(&dm, &instance).await;
    stop(running.engine).await;
}

/// Decision 3: checked every 24 hours too, connected or not: younger than
/// 7 days at the pass, due a day later.
#[tokio::test(start_paused = true)]
async fn a_leaf_is_checked_every_day() {
    let mut dm = Dm::new().await;
    leaf_aged(&mut dm, state::LEAF_PERIOD_MS - 12 * 3_600_000, 0).await;
    let (running, instance) = running(&dm).await;
    tokio::time::sleep(Duration::from_secs(3600)).await;
    assert!(instance.submitted.lock().unwrap().is_empty(), "not yet");
    tokio::time::sleep(Duration::from_secs(24 * 3600)).await;
    leaf_renewed(&dm, &instance).await;
    stop(running.engine).await;
}

/// Decision 3: the hundredth message this device sent makes the update
/// due; the count starts again once it is merged.
#[tokio::test(start_paused = true)]
async fn a_leaf_is_updated_after_a_hundred_messages() {
    let mut dm = Dm::new().await;
    leaf_aged(&mut dm, 0, state::MESSAGES_PER_UPDATE - 1).await;
    let (running, instance) = running(&dm).await;
    tokio::time::sleep(Duration::from_secs(60)).await;
    assert!(instance.submitted.lock().unwrap().is_empty(), "not yet");
    running
        .engine
        .send_text(CONVERSATION, b"the hundredth".to_vec())
        .await
        .unwrap();
    leaf_renewed(&dm, &instance).await;
    stop(running.engine).await;
}
