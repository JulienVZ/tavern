// SPDX-License-Identifier: AGPL-3.0-or-later

//! Joins (ADR 0019, task 10b, commit 5), against a fake instance: by
//! Welcome (the group read before anything is deleted, dropped untouched or
//! joined in one transaction rolled back whole), by external commit (the
//! earlier state deleted with it), the gap a resync writes, the tries of an
//! epoch, and the report of an unjoinable conversation.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "tests panic on failure"
)]

use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use tavern_crypto::mls::Group;
use tavern_crypto::mls::group_id::GroupIdentity;
use tavern_protocol::gateway::v1 as proto;
use tavern_protocol::gateway::v1::client_frame::Payload as ClientPayload;
use uuid::Uuid;

use super::engine_tests::{Running, connected, kept_conversation, start, stop, until};
use super::testing::{CONVERSATION, Device, Dm, FakeInstance, Later, NOW_MS};
use super::*;
use crate::local::sync::{self as kept, Conversation, State};
use tavern_crypto::mls::{ExpectedGroup, key_package};

/// Another conversation, whose group Bob creates with Alice's device.
const OTHER: Uuid = Uuid::from_u128(0x0f);

fn welcome_event(conversation: Uuid, welcome: Vec<u8>, joined_seq: u64) -> GatewayEvent {
    GatewayEvent::Welcome(proto::WelcomeEvent {
        welcome_id: Uuid::new_v4().as_bytes().to_vec(),
        conversation_id: conversation.as_bytes().to_vec(),
        mls_welcome: welcome,
        joined_seq,
    })
}

async fn kept_other(dm: &Dm, id: Uuid) -> Option<Conversation> {
    dm.alice
        .store
        .transaction(move |transaction| kept::conversation(transaction, id))
        .await
        .unwrap()
}

async fn put(dm: &Dm, conversation: Conversation) {
    dm.alice
        .store
        .transaction(move |transaction| kept::put_conversation(transaction, &conversation, NOW_MS))
        .await
        .unwrap();
}

/// Alice's KeyPackages, private parts included, as her store keeps them.
async fn key_packages(dm: &Dm) -> i64 {
    dm.alice
        .store
        .transaction(|transaction| {
            transaction
                .query_row("SELECT count(*) FROM mls_state", [], |row| row.get(0))
                .map_err(|error| LocalStoreError::Database(error.to_string()))
        })
        .await
        .unwrap()
}

async fn has_group(dm: &Dm, id: Uuid, generation: u32) -> bool {
    dm.alice
        .mls(move |provider, _, _| {
            Ok(Group::load(
                provider,
                GroupIdentity {
                    conversation_id: *id.as_bytes(),
                    generation,
                },
            )?
            .is_some())
        })
        .await
        .unwrap()
}

/// The engine started, connected, the instance taking commits.
async fn running(
    dm: &Dm,
    listed: Vec<tavern_protocol::rest::Conversation>,
) -> (Running, Arc<FakeInstance>) {
    let instance = FakeInstance::of(dm);
    instance.takes_commits.store(true, Ordering::Release);
    *instance.conversations.lock().unwrap() = listed;
    let running = start(dm, &instance);
    running.gateway.send(connected(9)).await.unwrap();
    (running, instance)
}

fn submitted(instance: &FakeInstance) -> Vec<proto::SubmitCommit> {
    instance.submitted.lock().unwrap().clone()
}

/// A Welcome is joined: its cursor is its `joined_seq`, in the join's
/// transaction (review of v2, critical point), and the leaf, its
/// KeyPackage's, is updated at once (invariant 7). The last-resort
/// KeyPackage it used calls for the upkeep of KeyPackages.
#[tokio::test(start_paused = true)]
async fn a_welcome_is_joined_and_its_leaf_updated() {
    let dm = Dm::new().await;
    let welcome = dm.welcome_from_bob_at(OTHER, 0, true).await;
    let (running, instance) = running(&dm, vec![dm.listed_other(OTHER).await]).await;
    // Bob's creation, number 1 of that conversation.
    instance.sequenced(
        OTHER.as_bytes(),
        0,
        proto::MessageKind::Commit,
        b"the creation",
    );
    running
        .gateway
        .send(welcome_event(OTHER, welcome, 1))
        .await
        .unwrap();
    until("joined, its leaf updated", || async {
        kept_other(&dm, OTHER)
            .await
            .is_some_and(|other| other.state == State::Joined && other.cursor == 2)
    })
    .await;
    let update = submitted(&instance);
    assert_eq!(update.len(), 1);
    assert_eq!((update[0].epoch, update[0].external), (1, false));
    assert_eq!(instance.upkeeps.load(Ordering::Acquire), 1);
    let waiting = dm
        .alice
        .store
        .transaction(|transaction| kept::waiting_welcomes(transaction))
        .await
        .unwrap();
    assert!(waiting.is_empty(), "the Welcome settled");
    stop(running.engine).await;
}

/// Review of a19dd6d..a8b802d, 5 (b) and (c): a Welcome of a later
/// generation than the list shows yet is joined over the earlier group,
/// deleted in the join's transaction; then a Welcome of an older
/// generation, which could be joined, is dropped, the storage untouched
/// (its KeyPackage's key still there, no group of that generation).
#[tokio::test(start_paused = true)]
async fn generations_decide_which_welcome_is_joined() {
    let dm = Dm::new().await;
    super::engine_tests::joined(&dm).await;
    let later = dm.welcome_from_bob_at(OTHER, 1, false).await;
    let older = dm.welcome_from_bob_at(OTHER, 0, false).await;
    let mut joined = Conversation::new(OTHER, State::Joined, NOW_MS);
    joined.cursor = 1;
    put(&dm, joined).await;
    // Alice holds a group of generation 0 for it.
    let (participants, keys, sender) =
        (dm.participants.clone(), dm.keys.clone(), dm.external_sender);
    dm.alice
        .mls(move |provider, signer, credential| {
            let expected = tavern_crypto::mls::ExpectedGroup {
                identity: GroupIdentity {
                    conversation_id: *OTHER.as_bytes(),
                    generation: 0,
                },
                participants: &participants,
            };
            let (mut group, _) =
                Group::create(provider, signer, credential, &expected, &sender, &[], &keys)?;
            group.merge_pending_commit(provider)?;
            Ok(())
        })
        .await
        .unwrap();
    // The list still shows generation 0.
    let (running, _instance) = running(&dm, vec![dm.listed_other(OTHER).await]).await;
    running
        .gateway
        .send(welcome_event(OTHER, later, 7))
        .await
        .unwrap();
    until("joined at generation 1", || async {
        kept_other(&dm, OTHER)
            .await
            .is_some_and(|kept| kept.state == State::Joined && kept.generation == 1)
    })
    .await;
    assert!(!has_group(&dm, OTHER, 0).await, "the earlier group deleted");
    assert!(has_group(&dm, OTHER, 1).await);

    let before = key_packages(&dm).await;
    running
        .gateway
        .send(welcome_event(OTHER, older, 1))
        .await
        .unwrap();
    until("dropped", || async {
        dm.alice
            .store
            .transaction(|transaction| kept::waiting_welcomes(transaction))
            .await
            .unwrap()
            .is_empty()
    })
    .await;
    tokio::time::sleep(Duration::from_secs(2)).await;
    let after = kept_other(&dm, OTHER).await.unwrap();
    assert_eq!((after.state, after.generation), (State::Joined, 1));
    assert!(!has_group(&dm, OTHER, 0).await, "never joined");
    assert_eq!(key_packages(&dm).await, before, "the storage untouched");
    stop(running.engine).await;
}

/// Review of a19dd6d..a8b802d, 5 (c): a join refused is rolled back whole:
/// nothing of it is kept, the KeyPackage's key included. Here the
/// Welcome's group has a participant the list does not have: an alarm.
#[tokio::test(start_paused = true)]
async fn a_refused_join_is_rolled_back_whole() {
    let dm = Dm::new().await;
    let welcome = dm.welcome_from_bob(OTHER).await;
    let mut listed = dm.listed_other(OTHER).await;
    let stranger = Uuid::from_u128(0x5eed);
    listed.members = vec![dm.alice.user_id, stranger];
    let (running, instance) = running(&dm, vec![listed]).await;
    // A participant with a key this device trusts: the alarm is Bob's leaf,
    // outside the conversation.
    let key = dm.keys.0[dm.alice.user_id.as_bytes()];
    instance
        .keys
        .lock()
        .unwrap()
        .0
        .insert(*stranger.as_bytes(), key);
    until("awaiting its Welcome", || async {
        kept_other(&dm, OTHER).await.is_some()
            && !instance
                .sent(|payload| matches!(payload, ClientPayload::Heartbeat(_)))
                .is_empty()
    })
    .await;
    tokio::time::sleep(Duration::from_secs(1)).await;
    let before = key_packages(&dm).await;
    running
        .gateway
        .send(welcome_event(OTHER, welcome, 1))
        .await
        .unwrap();
    until("the alarm", || async {
        kept_other(&dm, OTHER)
            .await
            .is_some_and(|kept| kept.state == State::Broken(kept::BrokenCause::Alarm))
    })
    .await;
    assert_eq!(key_packages(&dm).await, before, "nothing of the join kept");
    assert!(!has_group(&dm, OTHER, 0).await);
    let alarms = dm
        .alice
        .store
        .transaction(|transaction| kept::alarms(transaction, OTHER))
        .await
        .unwrap();
    assert_eq!(alarms[0].user, Some(dm.bob.user_id), "about Bob");
    stop(running.engine).await;
}

/// `Outside` (its earlier group still in the store), told to join: an
/// external commit, the earlier state deleted in its transaction (review of
/// v2, f), accepted and merged, the cursor its number; the device encrypts.
#[tokio::test(start_paused = true)]
async fn an_external_commit_joins_without_the_earlier_state() {
    let dm = Dm::new().await;
    put(&dm, Conversation::new(CONVERSATION, State::Outside, NOW_MS)).await;
    let mut listed = dm.listed().await;
    listed.joined = false;
    let instance = FakeInstance::of(&dm);
    instance.takes_commits.store(true, Ordering::Release);
    *instance.group_info.lock().unwrap() = Some(dm.creation_group_info());
    *instance.conversations.lock().unwrap() = vec![listed];
    let running = start(&dm, &instance);
    running.gateway.send(connected(9)).await.unwrap();
    until("joined", || async {
        kept_conversation(&dm)
            .await
            .is_some_and(|kept| kept.state == State::Joined)
    })
    .await;
    let commits = submitted(&instance);
    assert_eq!((commits[0].epoch, commits[0].external), (1, true));
    assert_eq!(kept_conversation(&dm).await.unwrap().cursor, 2);
    // A new device: no history before it joined (ADR 0006), no gap.
    assert!(
        running
            .engine
            .messages(CONVERSATION, kept::Page::Before(None), 10)
            .await
            .unwrap()
            .is_empty()
    );
    running
        .engine
        .send_text(CONVERSATION, b"back".to_vec())
        .await
        .unwrap();
    until("sent", || async {
        !instance
            .sent(|payload| matches!(payload, ClientPayload::SendMessage(_)))
            .is_empty()
    })
    .await;
    stop(running.engine).await;
}

/// A gap resyncs: once the external commit is accepted, the numbers
/// between the earlier cursor and it are written as a visible gap.
#[tokio::test(start_paused = true)]
async fn a_resync_writes_the_numbers_missed_as_a_gap() {
    let mut dm = Dm::new().await;
    super::engine_tests::joined(&dm).await;
    dm.bob_sends(b"lost").await;
    dm.bob_sends(b"after").await;
    let instance = FakeInstance::of(&dm);
    instance.sequence.lock().unwrap().remove(1);
    instance.takes_commits.store(true, Ordering::Release);
    *instance.group_info.lock().unwrap() = Some(dm.creation_group_info());
    *instance.conversations.lock().unwrap() = vec![dm.listed().await];
    let running = start(&dm, &instance);
    running.gateway.send(connected(9)).await.unwrap();
    until("resynced", || async {
        kept_conversation(&dm)
            .await
            .is_some_and(|kept| kept.state == State::Joined && kept.cursor > 3)
    })
    .await;
    let cursor = kept_conversation(&dm).await.unwrap().cursor;
    let rows = running
        .engine
        .messages(CONVERSATION, kept::Page::Before(None), 10)
        .await
        .unwrap();
    assert_eq!(rows[0].seq, 2);
    assert_eq!(rows[0].kind, kept::MessageKind::Gap { until: cursor - 1 });
    stop(running.engine).await;
}

/// `STALE_EPOCH` three times at one epoch: the external commit waits for
/// another epoch, and is tried again once one shows.
#[tokio::test(start_paused = true)]
async fn an_external_commit_waits_after_three_tries_at_one_epoch() {
    let dm = Dm::new().await;
    put(&dm, Conversation::new(CONVERSATION, State::Outside, NOW_MS)).await;
    let mut listed = dm.listed().await;
    listed.joined = false;
    let instance = FakeInstance::of(&dm);
    instance.takes_commits.store(true, Ordering::Release);
    *instance.group_info.lock().unwrap() = Some(dm.creation_group_info());
    instance
        .answers
        .lock()
        .unwrap()
        .extend([Err(stale()), Err(stale()), Err(stale())]);
    *instance.conversations.lock().unwrap() = vec![listed.clone()];
    let running = start(&dm, &instance);
    running.gateway.send(connected(9)).await.unwrap();
    until("waiting for another epoch", || async {
        kept_conversation(&dm)
            .await
            .is_some_and(|kept| kept.failed_epoch == Some(1))
    })
    .await;
    tokio::time::sleep(Duration::from_secs(30)).await;
    assert_eq!(submitted(&instance).len(), 3, "no fourth at that epoch");
    // The list at another epoch: tried again.
    listed.epoch = Some(2);
    *instance.conversations.lock().unwrap() = vec![listed];
    running.gateway.send(connected(9)).await.unwrap();
    until("tried again", || async { submitted(&instance).len() == 4 }).await;
    stop(running.engine).await;
}

fn stale() -> RequestError {
    RequestError::Refused {
        code: proto::ErrorCode::StaleEpoch,
        retry_after_ms: 0,
        current_epoch: 0,
    }
}

/// An external commit refused as invalid: unjoinable, reported once; a
/// report refused `RATE_LIMITED` is sent once more after its wait, and no
/// more.
#[tokio::test(start_paused = true)]
async fn an_unjoinable_conversation_is_reported_once() {
    let dm = Dm::new().await;
    put(&dm, Conversation::new(CONVERSATION, State::Outside, NOW_MS)).await;
    let mut listed = dm.listed().await;
    listed.joined = false;
    let instance = FakeInstance::of(&dm);
    instance.takes_commits.store(true, Ordering::Release);
    *instance.group_info.lock().unwrap() = Some(dm.creation_group_info());
    instance
        .answers
        .lock()
        .unwrap()
        .push_back(Err(RequestError::Refused {
            code: proto::ErrorCode::InvalidCommit,
            retry_after_ms: 0,
            current_epoch: 0,
        }));
    instance
        .reports
        .lock()
        .unwrap()
        .push_back(Err(RequestError::Refused {
            code: proto::ErrorCode::RateLimited,
            retry_after_ms: 5_000,
            current_epoch: 0,
        }));
    *instance.conversations.lock().unwrap() = vec![listed];
    let running = start(&dm, &instance);
    running.gateway.send(connected(9)).await.unwrap();
    let reports = || {
        instance
            .sent(|payload| matches!(payload, ClientPayload::ReportUnjoinable(_)))
            .len()
    };
    until("reported again after the wait", || async { reports() == 2 }).await;
    tokio::time::sleep(Duration::from_secs(60)).await;
    assert_eq!(reports(), 2, "no more");
    let kept_now = kept_conversation(&dm).await.unwrap();
    assert_eq!(kept_now.state, State::Unjoinable);
    assert_eq!(kept_now.report, kept::Report::Done);
    stop(running.engine).await;
}

/// Review of a8b802d..da59e63, 3: a device removed (its removal read up to
/// the proposal) comes back by external commit; the numbers it missed
/// between its cursor and its commit are a visible gap. A new device writes
/// none (`an_external_commit_joins_without_the_earlier_state`).
#[tokio::test(start_paused = true)]
async fn a_device_back_after_its_removal_sees_the_gap() {
    let mut dm = Dm::new().await;
    super::engine_tests::joined(&dm).await;
    dm.server_removes_alice();
    dm.bob_sends(b"while away").await;
    dm.bob_sends(b"still away").await;
    let (running, instance) = running(&dm, vec![dm.listed().await]).await;
    *instance.group_info.lock().unwrap() = Some(dm.creation_group_info());
    until("back", || async {
        kept_conversation(&dm)
            .await
            .is_some_and(|kept| kept.state == State::Joined && kept.cursor == 5)
    })
    .await;
    let rows = running
        .engine
        .messages(CONVERSATION, kept::Page::Before(None), 10)
        .await
        .unwrap();
    assert_eq!(rows.len(), 1, "{rows:?}");
    assert_eq!(
        (rows[0].seq, rows[0].kind.clone()),
        (3, kept::MessageKind::Gap { until: 4 })
    );
    stop(running.engine).await;
}

/// Review of a8b802d..da59e63, minor 3: a Welcome of the generation joined,
/// while the device reads up to its removal, is dropped: the group it reads
/// with stays.
#[tokio::test(start_paused = true)]
async fn a_welcome_of_the_same_generation_is_dropped_while_being_removed() {
    let dm = Dm::new().await;
    let mut removed = Conversation::new(OTHER, State::BeingRemoved { proposal: 3 }, NOW_MS);
    removed.cursor = 1;
    put(&dm, removed).await;
    let (running, instance) = running(&dm, vec![dm.listed_other(OTHER).await]).await;
    running
        .gateway
        .send(welcome_event(OTHER, dm.welcome_from_bob(OTHER).await, 1))
        .await
        .unwrap();
    until("dropped", || async {
        instance
            .sent(|payload| matches!(payload, ClientPayload::AckWelcome(_)))
            .len()
            == 1
    })
    .await;
    assert_eq!(
        kept_other(&dm, OTHER).await.unwrap().state,
        State::BeingRemoved { proposal: 3 }
    );
    assert!(!has_group(&dm, OTHER, 0).await);
    stop(running.engine).await;
}

/// The crash point "a report to send": marked sent, the client stopped
/// before its answer. At the next start it is sent again, once, its first
/// send still counted.
#[tokio::test(start_paused = true)]
async fn a_report_left_unanswered_is_sent_again_once() {
    let dm = Dm::new().await;
    let mut listed = dm.listed().await;
    listed.joined = false;
    // Unjoinable at the epoch the list shows: it waits for another.
    let mut unjoinable = Conversation::new(CONVERSATION, State::Unjoinable, NOW_MS);
    unjoinable.report = kept::Report::Sent;
    unjoinable.report_sends = 1;
    unjoinable.failed_epoch = listed.epoch;
    put(&dm, unjoinable).await;
    let (running, instance) = running(&dm, vec![listed]).await;
    until("reported", || async {
        !instance
            .sent(|payload| matches!(payload, ClientPayload::ReportUnjoinable(_)))
            .is_empty()
    })
    .await;
    tokio::time::sleep(Duration::from_secs(60)).await;
    assert_eq!(
        instance
            .sent(|payload| matches!(payload, ClientPayload::ReportUnjoinable(_)))
            .len(),
        1
    );
    let kept = kept_conversation(&dm).await.unwrap();
    assert_eq!((kept.report, kept.report_sends), (kept::Report::Done, 2));
    stop(running.engine).await;
}

async fn alarms_of(dm: &Dm, id: Uuid) -> Vec<kept::AlarmRecord> {
    dm.alice
        .store
        .transaction(move |transaction| kept::alarms(transaction, id))
        .await
        .unwrap()
}

/// Review of 10b, important 1: the instance serves Bob's identity key
/// differently from the one pinned: an alarm about Bob, the pinned key
/// kept (the instance's part).
#[tokio::test(start_paused = true)]
async fn a_changed_identity_key_raises_an_alarm_about_its_user() {
    let dm = Dm::new().await;
    super::engine_tests::joined(&dm).await;
    let instance = FakeInstance::of(&dm);
    instance.takes_commits.store(true, Ordering::Release);
    *instance.conversations.lock().unwrap() = vec![dm.listed().await];
    instance.changed_keys.lock().unwrap().push(dm.bob.user_id);
    let running = start(&dm, &instance);
    running.gateway.send(connected(9)).await.unwrap();
    until("the alarm", || async {
        kept_conversation(&dm)
            .await
            .is_some_and(|kept| kept.state == State::Broken(kept::BrokenCause::Alarm))
    })
    .await;
    // Task 11 (I1): about Bob's identity, once whatever the connections.
    for _ in 0..3 {
        running.gateway.send(connected(9)).await.unwrap();
    }
    until("the keys read again", || async {
        instance.keys_read.lock().unwrap().len() >= 5
    })
    .await;
    let alarms = alarms_of(&dm, CONVERSATION).await;
    assert_eq!(alarms.len(), 1);
    assert_eq!(
        (alarms[0].cause, alarms[0].user),
        (kept::AlarmCause::IdentityChanged, Some(dm.bob.user_id))
    );
    stop(running.engine).await;
}

/// Task 11 (review of plan v2, m6): a conversation listed after Bob's
/// change of key was recorded gets the alarm at its first reading of keys,
/// Bob waiting on that change.
#[tokio::test(start_paused = true)]
async fn a_conversation_read_while_a_change_waits_raises_the_alarm() {
    let dm = Dm::new().await;
    super::engine_tests::joined(&dm).await;
    let instance = FakeInstance::of(&dm);
    *instance.conversations.lock().unwrap() = vec![dm.listed().await];
    instance.pending_keys.lock().unwrap().push(dm.bob.user_id);
    let running = start(&dm, &instance);
    running.gateway.send(connected(9)).await.unwrap();
    until("the alarm", || async {
        kept_conversation(&dm)
            .await
            .is_some_and(|kept| kept.state == State::Broken(kept::BrokenCause::Alarm))
    })
    .await;
    let alarms = alarms_of(&dm, CONVERSATION).await;
    assert_eq!(
        (alarms.len(), alarms[0].cause, alarms[0].user),
        (1, kept::AlarmCause::IdentityChanged, Some(dm.bob.user_id))
    );
    stop(running.engine).await;
}

/// Review of 10b, important 1: a KeyPackage whose identity does not verify
/// at a creation is an alarm about its user, and no claim follows.
#[tokio::test(start_paused = true)]
async fn an_untrusted_key_package_at_a_creation_raises_an_alarm() {
    let dm = Dm::new().await;
    let other = Uuid::from_u128(0xc4);
    let instance = FakeInstance::of(&dm);
    instance.takes_commits.store(true, Ordering::Release);
    instance
        .claim_errors
        .lock()
        .unwrap()
        .push_back(ClientError::UntrustedKeyMaterial);
    let running = start(&dm, &instance);
    // Reserved before the connection is known: it waits for it.
    running
        .engine
        .reserved(other, &[dm.alice.user_id, dm.bob.user_id]);
    tokio::time::sleep(Duration::from_secs(1)).await;
    running.gateway.send(connected(9)).await.unwrap();
    until("the alarm", || async {
        kept_other(&dm, other)
            .await
            .is_some_and(|kept| kept.state == State::Broken(kept::BrokenCause::Alarm))
    })
    .await;
    let alarms = alarms_of(&dm, other).await;
    assert!(
        alarms
            .iter()
            .all(|alarm| alarm.cause == kept::AlarmCause::Leaf && alarm.user.is_some())
    );
    // Nothing more: no claim, no commit, even after a pass.
    running.gateway.send(connected(9)).await.unwrap();
    tokio::time::sleep(Duration::from_secs(60)).await;
    assert!(instance.submitted.lock().unwrap().is_empty());
    assert!(instance.claim_errors.lock().unwrap().is_empty());
    stop(running.engine).await;
}

/// Task 11 (found by the end-to-end test of a changed key at a creation):
/// a member waiting on a change of identity key raises the alarm, and no
/// claim and no commit follow, whatever comes before the alarm (a claim's
/// packages under the changed key would be left out, and the group
/// created without them).
#[tokio::test(start_paused = true)]
async fn a_creation_with_a_member_waiting_on_a_change_claims_nothing() {
    let dm = Dm::new().await;
    let other = Uuid::from_u128(0xc5);
    let instance = FakeInstance::of(&dm);
    instance.takes_commits.store(true, Ordering::Release);
    instance.changed_keys.lock().unwrap().push(dm.bob.user_id);
    instance.pending_keys.lock().unwrap().push(dm.bob.user_id);
    let running = start(&dm, &instance);
    running
        .engine
        .reserved(other, &[dm.alice.user_id, dm.bob.user_id]);
    tokio::time::sleep(Duration::from_secs(1)).await;
    running.gateway.send(connected(9)).await.unwrap();
    until("the alarm", || async {
        kept_other(&dm, other)
            .await
            .is_some_and(|kept| kept.state == State::Broken(kept::BrokenCause::Alarm))
    })
    .await;
    tokio::time::sleep(Duration::from_secs(60)).await;
    assert!(instance.claimed_for.lock().unwrap().is_empty(), "no claim");
    assert!(instance.submitted.lock().unwrap().is_empty(), "no commit");
    let alarms = alarms_of(&dm, other).await;
    assert_eq!(
        (alarms.len(), alarms[0].cause),
        (1, kept::AlarmCause::IdentityChanged)
    );
    stop(running.engine).await;
}

/// Review of 10b, minor 3: a participant whose identity key this device
/// does not trust (never pinned, no longer a friend) makes the
/// conversation wait, shown, never an alarm; once a friend again, its
/// Welcome is joined.
#[tokio::test(start_paused = true)]
async fn a_participant_without_a_trusted_key_makes_it_wait() {
    let dm = Dm::new().await;
    let welcome = dm.welcome_from_bob(OTHER).await;
    let instance = FakeInstance::of(&dm);
    instance.takes_commits.store(true, Ordering::Release);
    let bob_key = instance
        .keys
        .lock()
        .unwrap()
        .0
        .remove(dm.bob.user_id.as_bytes())
        .unwrap();
    *instance.conversations.lock().unwrap() = vec![dm.listed_other(OTHER).await];
    let running = start(&dm, &instance);
    running.gateway.send(connected(9)).await.unwrap();
    running
        .gateway
        .send(welcome_event(OTHER, welcome, 1))
        .await
        .unwrap();
    until("waiting", || async {
        running.engine.keys_unavailable(OTHER)
    })
    .await;
    tokio::time::sleep(Duration::from_secs(10)).await;
    let waiting = kept_other(&dm, OTHER).await.unwrap();
    assert_ne!(waiting.state, State::Joined);
    assert_ne!(waiting.state, State::Broken(kept::BrokenCause::Alarm));
    assert!(alarms_of(&dm, OTHER).await.is_empty());
    // Friends again: trusted, the Welcome joined.
    instance
        .keys
        .lock()
        .unwrap()
        .0
        .insert(*dm.bob.user_id.as_bytes(), bob_key);
    running
        .gateway
        .send(GatewayEvent::FriendshipChanged {
            user_id: dm.bob.user_id,
            relation: crate::gateway::Relation::Friends,
        })
        .await
        .unwrap();
    until("joined", || async {
        kept_other(&dm, OTHER)
            .await
            .is_some_and(|kept| kept.state == State::Joined)
    })
    .await;
    assert!(!running.engine.keys_unavailable(OTHER));
    stop(running.engine).await;
}

/// The rows of Alice's conversation as the application reads them.
async fn rows_of(dm: &Dm) -> Vec<kept::MessageRow> {
    dm.alice
        .store
        .transaction(|transaction| {
            kept::messages(transaction, CONVERSATION, kept::Page::Before(None), 100)
        })
        .await
        .unwrap()
}

/// Task 10c, rule G by the list: a conversation broken by its resyncs
/// (which the passes do not read), recreated by another device, Alice
/// outside the later generation. The old sequence is read to its end first
/// (Bob's last message, in neutral mode), then she enters the later
/// generation by external commit: no gap (m3), the generation's line at its
/// number, the old group deleted.
#[tokio::test(start_paused = true)]
async fn a_later_generation_in_the_list_is_entered_after_the_old_sequence() {
    let mut dm = Dm::new().await;
    super::engine_tests::joined(&dm).await;
    let mut broken = kept_conversation(&dm).await.unwrap();
    broken.state = State::Broken(kept::BrokenCause::ResyncBounds);
    put(&dm, broken).await;
    let last = dm.bob_sends(b"last of the old group").await;
    let (_recreation, _, group_info) = dm.bob_recreates(1).await;
    let instance = FakeInstance::of(&dm);
    instance.takes_commits.store(true, Ordering::Release);
    *instance.group_info.lock().unwrap() = Some(group_info);
    let mut listed = dm.listed().await;
    (listed.generation, listed.epoch, listed.joined) = (Some(1), Some(1), false);
    *instance.conversations.lock().unwrap() = vec![listed];
    let running = start(&dm, &instance);
    *instance.gateway.lock().unwrap() = Some(running.gateway.clone());
    running.gateway.send(connected(9)).await.unwrap();
    until("joined the later generation", || async {
        kept_conversation(&dm)
            .await
            .is_some_and(|kept| kept.state == State::Joined && kept.generation == 1)
    })
    .await;
    assert!(
        !has_group(&dm, CONVERSATION, 0).await,
        "the old group deleted"
    );
    let rows = rows_of(&dm).await;
    assert!(
        rows.iter().any(|row| row.seq == last.seq
            && row.kind == kept::MessageKind::Text(b"last of the old group".to_vec())),
        "read before: {rows:?}"
    );
    assert!(
        !rows
            .iter()
            .any(|row| matches!(row.kind, kept::MessageKind::Gap { .. })),
        "no gap: {rows:?}"
    );
    let line = rows
        .iter()
        .find(|row| matches!(row.kind, kept::MessageKind::Generation { .. }))
        .unwrap();
    assert_eq!(
        line.kind,
        kept::MessageKind::Generation {
            generation: 1,
            cause: None,
            backup_taken_at_ms: None,
        }
    );
    // At the number of her external commit, the last one read.
    let joined_at = instance.acks.lock().unwrap().values().next().unwrap().seq;
    assert_eq!(line.seq, joined_at);
    assert_eq!(kept_conversation(&dm).await.unwrap().cursor, joined_at);
    stop(running.engine).await;
}

/// Found by the end-to-end test of a restore (task 11, commit 3, a failure
/// in the whole suite): two readings of the list, each asking to read the
/// old sequence before entering the later generation. The first enters it
/// (its Welcome awaited, the cursor still the old one); the second, queued
/// before, is no longer due: never a reading of the later generation's
/// sequence from the old cursor, which wrote a gap up to the recreation.
#[tokio::test(start_paused = true)]
async fn an_old_reading_no_longer_due_reads_nothing() {
    let mut dm = Dm::new().await;
    super::engine_tests::joined(&dm).await;
    let (recreation, _, _) = dm.bob_recreates(1).await;
    dm.bob_sends_in(1, b"in the later generation").await;
    let instance = FakeInstance::of(&dm);
    // Added by the recreation: served what follows it.
    instance.joined_seq.store(recreation.seq, Ordering::Release);
    let mut listed = dm.listed().await;
    (listed.generation, listed.epoch, listed.joined) = (Some(1), Some(1), true);
    *instance.conversations.lock().unwrap() = vec![listed];
    let running = start(&dm, &instance);
    running.gateway.send(connected(9)).await.unwrap();
    running.gateway.send(connected(9)).await.unwrap();
    until("the later generation entered", || async {
        kept_conversation(&dm)
            .await
            .is_some_and(|kept| kept.generation == 1)
    })
    .await;
    tokio::time::sleep(Duration::from_secs(5)).await;
    let rows = rows_of(&dm).await;
    assert!(
        !rows
            .iter()
            .any(|row| matches!(row.kind, kept::MessageKind::Gap { .. })),
        "no gap: {rows:?}"
    );
    stop(running.engine).await;
}

/// The same guard, input by input: a reading of the old sequence for a
/// recreation outside `NeedsRecreation` (or once read), or for a generation
/// held already, sends nothing.
#[tokio::test(start_paused = true)]
async fn an_old_reading_no_longer_due_sends_nothing() {
    let dm = Dm::new().await;
    super::engine_tests::joined(&dm).await;
    let instance = FakeInstance::of(&dm);
    let running = start(&dm, &instance);
    for after in [
        AfterOldRead::Schedule,
        AfterOldRead::Adopt {
            generation: 0,
            joined: true,
        },
    ] {
        running
            .engine
            .shared
            .send(CONVERSATION, Input::ReadOld(after));
    }
    tokio::time::sleep(Duration::from_secs(5)).await;
    assert!(
        instance
            .sent(|payload| matches!(payload, ClientPayload::FetchMessages(_)))
            .is_empty()
    );
    stop(running.engine).await;
}

/// Task 10c, rule G by a Welcome: one of a later generation, received
/// before the pass reads the sequence, while Alice is a member of the old
/// group. The old sequence is read to its end first, then the Welcome
/// joined: its line at the recreation's number.
#[tokio::test(start_paused = true)]
async fn a_welcome_of_a_later_generation_waits_for_the_old_sequence() {
    let mut dm = Dm::new().await;
    super::engine_tests::joined(&dm).await;
    let last = dm.bob_sends(b"sent just before").await;
    let (recreation, welcome, _) = dm.bob_recreates(1).await;
    let instance = FakeInstance::of(&dm);
    *instance.conversations.lock().unwrap() = vec![dm.listed().await];
    // Queued before the pass's barrier: in the inbox before any reading.
    instance
        .before_heartbeat
        .lock()
        .unwrap()
        .push(welcome_event(CONVERSATION, welcome, recreation.seq));
    let running = start(&dm, &instance);
    *instance.gateway.lock().unwrap() = Some(running.gateway.clone());
    running.gateway.send(connected(9)).await.unwrap();
    until("joined", || async {
        kept_conversation(&dm)
            .await
            .is_some_and(|kept| kept.state == State::Joined && kept.generation == 1)
    })
    .await;
    let rows = rows_of(&dm).await;
    assert!(
        rows.iter().any(|row| row.seq == last.seq
            && row.kind == kept::MessageKind::Text(b"sent just before".to_vec())),
        "{rows:?}"
    );
    assert!(rows.iter().any(|row| row.seq == recreation.seq
        && matches!(
            row.kind,
            kept::MessageKind::Generation { generation: 1, .. }
        )));
    assert!(
        !rows
            .iter()
            .any(|row| matches!(row.kind, kept::MessageKind::Gap { .. }))
    );
    assert_eq!(kept_conversation(&dm).await.unwrap().cursor, recreation.seq);
    stop(running.engine).await;
}

/// Task 10c, I8: a device left out of a recreation, its row still at the
/// old generation, is told to join; the GroupInfo is of the later
/// generation. It enters it first, then joins by external commit at it:
/// never `UnexpectedGroup`, unjoinable or a report; its line, no gap.
#[tokio::test(start_paused = true)]
async fn a_join_with_a_stale_generation_enters_the_later_one() {
    let mut dm = Dm::new().await;
    super::engine_tests::joined(&dm).await;
    let mut outside = kept_conversation(&dm).await.unwrap();
    outside.state = State::Outside;
    put(&dm, outside).await;
    let (_recreation, _, group_info) = dm.bob_recreates(1).await;
    let instance = FakeInstance::of(&dm);
    instance.takes_commits.store(true, Ordering::Release);
    *instance.group_info.lock().unwrap() = Some(group_info);
    // The list it read last, still at the old generation.
    let mut listed = dm.listed().await;
    listed.joined = false;
    *instance.conversations.lock().unwrap() = vec![listed];
    let running = start(&dm, &instance);
    *instance.gateway.lock().unwrap() = Some(running.gateway.clone());
    running.gateway.send(connected(9)).await.unwrap();
    running
        .gateway
        .send(GatewayEvent::JoinConversation {
            conversation_id: CONVERSATION,
        })
        .await
        .unwrap();
    until("joined the later generation", || async {
        kept_conversation(&dm)
            .await
            .is_some_and(|kept| kept.state == State::Joined && kept.generation == 1)
    })
    .await;
    assert!(
        instance
            .sent(|payload| matches!(payload, ClientPayload::ReportUnjoinable(_)))
            .is_empty(),
        "no report"
    );
    let rows = rows_of(&dm).await;
    assert!(rows.iter().any(|row| matches!(
        row.kind,
        kept::MessageKind::Generation { generation: 1, .. }
    )));
    assert!(
        !rows
            .iter()
            .any(|row| matches!(row.kind, kept::MessageKind::Gap { .. }))
    );
    stop(running.engine).await;
}

/// Review of 361a116..463d1e0, K1: Alice's device, added by Bob's
/// recreation, is served only what follows its number (as the instance
/// does), and Bob's first message of the later generation comes first. The
/// old sequence ends at it: no gap, nothing written at its number; the
/// Welcome joined, the message read, the conversation never stalled.
#[tokio::test(start_paused = true)]
async fn a_message_of_the_later_generation_ends_the_old_sequence() {
    let mut dm = Dm::new().await;
    super::engine_tests::joined(&dm).await;
    let (recreation, welcome, _) = dm.bob_recreates(1).await;
    let first = dm.bob_sends_in(1, b"first of the new group").await;
    let instance = FakeInstance::of(&dm);
    instance.joined_seq.store(recreation.seq, Ordering::Release);
    *instance.conversations.lock().unwrap() = vec![dm.listed().await];
    instance
        .before_heartbeat
        .lock()
        .unwrap()
        .push(welcome_event(CONVERSATION, welcome, recreation.seq));
    let running = start(&dm, &instance);
    *instance.gateway.lock().unwrap() = Some(running.gateway.clone());
    running.gateway.send(connected(9)).await.unwrap();
    the_first_message_is_read(&dm, &running, &first).await;
    stop(running.engine).await;
}

/// K1 by the list: it shows the later generation with Alice's device in
/// it (`joined: true`), and the Welcome waits. The same outcome.
#[tokio::test(start_paused = true)]
async fn a_message_of_the_later_generation_ends_the_old_sequence_by_the_list() {
    let mut dm = Dm::new().await;
    super::engine_tests::joined(&dm).await;
    let (recreation, welcome, _) = dm.bob_recreates(1).await;
    let first = dm.bob_sends_in(1, b"first of the new group").await;
    let instance = FakeInstance::of(&dm);
    instance.joined_seq.store(recreation.seq, Ordering::Release);
    let mut listed = dm.listed().await;
    (listed.generation, listed.epoch, listed.joined) = (Some(1), Some(1), true);
    listed.last_seq = first.seq;
    *instance.conversations.lock().unwrap() = vec![listed];
    instance
        .before_heartbeat
        .lock()
        .unwrap()
        .push(welcome_event(CONVERSATION, welcome, recreation.seq));
    let running = start(&dm, &instance);
    *instance.gateway.lock().unwrap() = Some(running.gateway.clone());
    running.gateway.send(connected(9)).await.unwrap();
    the_first_message_is_read(&dm, &running, &first).await;
    stop(running.engine).await;
}

/// Alice joined the later generation and read `first`, its first message:
/// no gap, no unreadable row, never stalled.
async fn the_first_message_is_read(dm: &Dm, running: &Running, first: &proto::StoredMessage) {
    until("joined and read", || async {
        kept_conversation(dm).await.is_some_and(|kept| {
            kept.state == State::Joined && kept.generation == 1 && kept.cursor == first.seq
        })
    })
    .await;
    let rows = rows_of(dm).await;
    assert!(
        rows.iter().any(|row| row.seq == first.seq
            && row.kind == kept::MessageKind::Text(b"first of the new group".to_vec())),
        "{rows:?}"
    );
    assert!(
        !rows.iter().any(|row| matches!(
            row.kind,
            kept::MessageKind::Gap { .. } | kept::MessageKind::Unreadable
        )),
        "{rows:?}"
    );
    assert!(!running.engine.stalled(CONVERSATION));
}

/// Review of 361a116..463d1e0, I1: the first reading of the old sequence
/// is refused for the instance's limits. Not its end: it is read again,
/// and Bob's last message of the old group is read before the later
/// generation is entered.
#[tokio::test(start_paused = true)]
async fn a_refused_reading_of_the_old_sequence_is_tried_again() {
    let mut dm = Dm::new().await;
    super::engine_tests::joined(&dm).await;
    let mut broken = kept_conversation(&dm).await.unwrap();
    broken.state = State::Broken(kept::BrokenCause::ResyncBounds);
    put(&dm, broken).await;
    let last = dm.bob_sends(b"last of the old group").await;
    let (_recreation, _, group_info) = dm.bob_recreates(1).await;
    let instance = FakeInstance::of(&dm);
    instance.takes_commits.store(true, Ordering::Release);
    *instance.group_info.lock().unwrap() = Some(group_info);
    instance
        .fetch_errors
        .lock()
        .unwrap()
        .push_back(RequestError::Refused {
            code: proto::ErrorCode::RateLimited,
            retry_after_ms: 1_000,
            current_epoch: 0,
        });
    let mut listed = dm.listed().await;
    (listed.generation, listed.epoch, listed.joined) = (Some(1), Some(1), false);
    *instance.conversations.lock().unwrap() = vec![listed];
    let running = start(&dm, &instance);
    *instance.gateway.lock().unwrap() = Some(running.gateway.clone());
    running.gateway.send(connected(9)).await.unwrap();
    until("joined the later generation", || async {
        kept_conversation(&dm)
            .await
            .is_some_and(|kept| kept.state == State::Joined && kept.generation == 1)
    })
    .await;
    assert!(instance.fetch_errors.lock().unwrap().is_empty());
    let rows = rows_of(&dm).await;
    assert!(
        rows.iter().any(|row| row.seq == last.seq
            && row.kind == kept::MessageKind::Text(b"last of the old group".to_vec())),
        "{rows:?}"
    );
    stop(running.engine).await;
}

/// The CI failure of `row_2_a_welcome_kept_and_not_acknowledged` (commit 5
/// of task 10c): at a connection, the Welcome the instance replays is
/// written before the pass's list is read, and this engine does not know
/// the conversation's members yet. It waits for them (the pass then hands
/// the Welcome to the rules of the inbox): never joined against an empty
/// roster, which would make every leaf an unexpected participant, an
/// alarm.
#[tokio::test(start_paused = true)]
async fn a_welcome_before_the_list_waits_for_the_members() {
    let dm = Dm::new().await;
    let welcome = dm.welcome_from_bob_at(OTHER, 0, true).await;
    let instance = FakeInstance::of(&dm);
    instance.takes_commits.store(true, Ordering::Release);
    *instance.conversations.lock().unwrap() = vec![dm.listed_other(OTHER).await];
    *instance.list_delay.lock().unwrap() = Duration::from_secs(5);
    instance.sequenced(
        OTHER.as_bytes(),
        0,
        proto::MessageKind::Commit,
        b"the creation",
    );
    let running = start(&dm, &instance);
    running.gateway.send(connected(9)).await.unwrap();
    running
        .gateway
        .send(welcome_event(OTHER, welcome, 1))
        .await
        .unwrap();
    until("joined", || async {
        kept_other(&dm, OTHER)
            .await
            .is_some_and(|other| other.state == State::Joined)
    })
    .await;
    assert!(alarms_of(&dm, OTHER).await.is_empty());
    stop(running.engine).await;
}

// --- Issue #13: a device of a later client ---

/// Issue #13: Bob adds a device of his on a later client. Alice's device
/// stops before that commit, never an alarm, waiting for an update from the
/// time it was sent; a notification reads nothing; past the retention, the
/// instance serves what follows: a gap, and a resync not counted in the
/// bounds, whose external commit waits for an update too (the GroupInfo
/// still holds the later device).
#[tokio::test(start_paused = true)]
async fn a_later_client_s_device_stops_the_reading_until_an_update() {
    let mut dm = Dm::new().await;
    super::engine_tests::joined(&dm).await;
    let later = Device::with_certificate(2, 9, &dm.bob_root, Some(2));
    let (added, group_info) = dm.bob_adds_a_later_device(&later).await;
    let after = dm.bob_sends(b"after").await;
    let instance = FakeInstance::of(&dm);
    instance.takes_commits.store(true, Ordering::Release);
    *instance.conversations.lock().unwrap() = vec![dm.listed().await];
    let running = start(&dm, &instance);
    running.gateway.send(connected(9)).await.unwrap();
    until("waiting for an update", || async {
        kept_conversation(&dm)
            .await
            .is_some_and(|kept| kept.client_outdated.is_some())
    })
    .await;
    let kept = kept_conversation(&dm).await.unwrap();
    assert_eq!(kept.state, State::Joined);
    assert_eq!(kept.cursor, added.seq - 1, "stopped before the commit");
    assert_eq!(
        kept.client_outdated.and_then(|outdated| outdated.from_ms),
        Some(added.server_time_ms)
    );
    assert!(alarms_of(&dm, CONVERSATION).await.is_empty(), "no alarm");
    // A notification reads nothing.
    let fetches = || {
        instance
            .sent(|payload| matches!(payload, ClientPayload::FetchMessages(_)))
            .len()
    };
    let before = fetches();
    running
        .gateway
        .send(GatewayEvent::Sequenced(after.clone()))
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_secs(5)).await;
    assert_eq!(fetches(), before);
    assert_eq!(kept_conversation(&dm).await.unwrap().cursor, added.seq - 1);
    let submits = || {
        instance
            .sent(|payload| matches!(payload, ClientPayload::SubmitCommit(_)))
            .len()
    };
    let submitted = submits();
    // Past the retention: the instance serves only what follows.
    instance
        .sequence
        .lock()
        .unwrap()
        .retain(|message| message.seq > added.seq);
    *instance.group_info.lock().unwrap() = Some(group_info);
    running.gateway.send(connected(9)).await.unwrap();
    until("resyncing", || async {
        kept_conversation(&dm)
            .await
            .is_some_and(|kept| kept.state == State::Resyncing)
    })
    .await;
    tokio::time::sleep(Duration::from_secs(5)).await;
    let kept = kept_conversation(&dm).await.unwrap();
    assert!(
        kept.client_outdated.is_some(),
        "the GroupInfo holds it still"
    );
    let counted = dm
        .alice
        .store
        .integers_for_tests("SELECT count(*) FROM resyncs")
        .await
        .unwrap();
    assert_eq!(counted, [0], "not counted in the bounds");
    let gaps = dm
        .alice
        .store
        .integers_for_tests("SELECT count(*) FROM messages WHERE kind = 3")
        .await
        .unwrap();
    assert_eq!(gaps, [1]);
    assert_eq!(submits(), submitted, "no external commit sent");
    stop(running.engine).await;
}

/// Issue #13: the Welcome of a group a later client created stays in the
/// inbox, the conversation waiting for an update from its arrival; the
/// same client started again keeps waiting, another version takes it up.
#[tokio::test(start_paused = true)]
async fn a_welcome_of_a_later_client_waits_in_the_inbox() {
    let dm = Dm::new().await;
    let later = Device::with_certificate(2, 9, &dm.bob_root, Some(2));
    let claimed = key_package::validate_claimed(
        &dm.alice.package_bytes().await,
        dm.alice.leaf(),
        &Later(dm.keys.clone()),
    )
    .unwrap();
    let (participants, keys, sender) =
        (dm.participants.clone(), dm.keys.clone(), dm.external_sender);
    let welcome = later
        .mls(move |provider, signer, credential| {
            let expected = ExpectedGroup {
                identity: GroupIdentity {
                    conversation_id: *OTHER.as_bytes(),
                    generation: 0,
                },
                participants: &participants,
            };
            let (_, commit) = Group::create(
                provider,
                signer,
                credential,
                &expected,
                &sender,
                &[claimed],
                &Later(keys),
            )?;
            Ok(commit.welcome.unwrap())
        })
        .await
        .unwrap();
    let instance = FakeInstance::of(&dm);
    *instance.conversations.lock().unwrap() = vec![dm.listed_other(OTHER).await];
    let running = start(&dm, &instance);
    running.gateway.send(connected(9)).await.unwrap();
    running
        .gateway
        .send(welcome_event(OTHER, welcome, 1))
        .await
        .unwrap();
    until("waiting for an update", || async {
        kept_other(&dm, OTHER)
            .await
            .is_some_and(|kept| kept.client_outdated.is_some())
    })
    .await;
    let waits = || async {
        dm.alice
            .store
            .integers_for_tests("SELECT count(*) FROM inbox WHERE payload IS NOT NULL")
            .await
            .unwrap()
    };
    assert_eq!(waits().await, [1], "kept in the inbox");
    assert!(alarms_of(&dm, OTHER).await.is_empty());
    let first = kept_other(&dm, OTHER).await.unwrap().client_outdated;
    assert_eq!(first.and_then(|outdated| outdated.from_ms), Some(NOW_MS));
    // The pass tries it again: still waiting, still kept.
    running.gateway.send(connected(9)).await.unwrap();
    tokio::time::sleep(Duration::from_secs(5)).await;
    assert_eq!(waits().await, [1]);
    assert!(
        kept_other(&dm, OTHER)
            .await
            .unwrap()
            .client_outdated
            .is_some()
    );
    stop(running.engine).await;
    // The same client again: still waiting.
    let same = start(&dm, &instance);
    tokio::time::sleep(Duration::from_secs(5)).await;
    assert!(
        kept_other(&dm, OTHER)
            .await
            .unwrap()
            .client_outdated
            .is_some()
    );
    stop(same.engine).await;
    // Another version: taken up again (the flag cleared before any pass,
    // the Welcome tried at the next one).
    let updated = super::engine_tests::start_as(&dm, &instance, super::client_version() + 1);
    until("the flag cleared", || async {
        kept_other(&dm, OTHER)
            .await
            .is_some_and(|kept| kept.client_outdated.is_none())
    })
    .await;
    assert_eq!(waits().await, [1]);
    stop(updated.engine).await;
}
