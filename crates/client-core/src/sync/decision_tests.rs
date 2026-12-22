// SPDX-License-Identifier: AGPL-3.0-or-later

//! The decisions of trust (ADR 0019, task 11, commit 4), against a fake
//! instance: keeping the pinned key, then the recreation with the pinned
//! keys and no new alarm; the plain lifting refused while a changed key is
//! open, and keeping it while another alarm stays open; a changed device
//! key, by the claim (its change and its alarm in one transaction) and from
//! one group to another; no generation up to the one kept joined again, by
//! the external commit or by a Welcome; and a reading of the old sequence
//! stopped by a later client's certificate, taken up once updated.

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
use tavern_protocol::rest;
use uuid::Uuid;

use super::engine_tests::{Running, connected, joined, kept_conversation, start, stop, until};
use super::live::conversation_view;
use super::testing::{CONVERSATION, Device, Dm, FakeInstance, NOW_MS};
use super::*;
use crate::local::sync::{self as kept, AlarmRecord, BrokenCause, Conversation, State};

/// Another conversation, whose group Bob creates with Alice's device.
const OTHER: Uuid = Uuid::from_u128(0x0f);

async fn conversation_of(dm: &Dm, id: Uuid) -> Option<Conversation> {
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

async fn alarms_of(dm: &Dm, id: Uuid) -> Vec<AlarmRecord> {
    dm.alice
        .store
        .transaction(move |transaction| kept::alarms(transaction, id))
        .await
        .unwrap()
}

async fn count(dm: &Dm, sql: &'static str) -> i64 {
    dm.alice.store.integers_for_tests(sql).await.unwrap()[0]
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

/// The conversation as the interface gets it.
async fn view_of(running: &Running) -> ConversationView {
    let read = running
        .engine
        .kept(CONVERSATION, None)
        .await
        .unwrap()
        .unwrap();
    conversation_view(&running.engine, read).0
}

fn alarmed(conversation: &Option<Conversation>) -> bool {
    conversation
        .as_ref()
        .is_some_and(|kept| kept.state == State::Broken(BrokenCause::Alarm))
}

/// The instance of `dm` listing `listed`, Bob's device with a package to
/// claim, commits taken.
async fn instance_of(dm: &Dm, listed: Vec<rest::Conversation>) -> Arc<FakeInstance> {
    let instance = FakeInstance::of(dm);
    instance.takes_commits.store(true, Ordering::Release);
    *instance.conversations.lock().unwrap() = listed;
    let package = dm.bob.claimed(&dm.keys).await;
    instance
        .claims
        .lock()
        .unwrap()
        .insert(dm.bob.user_id, vec![vec![package]]);
    instance
}

/// The engine of `dm` started on `instance`, and connected.
async fn connected_on(dm: &Dm, instance: &Arc<FakeInstance>) -> Running {
    let running = start(dm, instance);
    *instance.gateway.lock().unwrap() = Some(running.gateway.clone());
    running.gateway.send(connected(9)).await.unwrap();
    running
}

async fn running(dm: &Dm, listed: Vec<rest::Conversation>) -> (Running, Arc<FakeInstance>) {
    let instance = instance_of(dm, listed).await;
    (connected_on(dm, &instance).await, instance)
}

/// Mid-way review of task 11, point 3 and test 1: Bob's identity key served
/// differently, the alarm; the plain lifting refused; the user keeps the
/// pinned key: the change kept (the instance no longer reports Bob waiting
/// on it), the keys read of Bob forgotten in the same step, and the group
/// recreated at once with the pinned keys (rank 0), Bob's package claimed,
/// without a new alarm; the recreation noted until the later generation is
/// joined.
#[tokio::test(start_paused = true)]
async fn keeping_the_pinned_key_recreates_without_a_new_alarm() {
    let dm = Dm::new().await;
    joined(&dm).await;
    let instance = instance_of(&dm, vec![dm.listed().await]).await;
    instance.changed_keys.lock().unwrap().push(dm.bob.user_id);
    instance.pending_keys.lock().unwrap().push(dm.bob.user_id);
    let running = connected_on(&dm, &instance).await;
    until("the alarm", || async {
        alarmed(&kept_conversation(&dm).await)
    })
    .await;
    // The plain lifting: refused, only keeping the pinned key lifts it.
    running.engine.lift_alarm(CONVERSATION);
    tokio::time::sleep(Duration::from_secs(5)).await;
    assert!(alarmed(&kept_conversation(&dm).await));
    assert!(
        alarms_of(&dm, CONVERSATION)
            .await
            .iter()
            .all(|alarm| !alarm.lifted)
    );
    // Kept: the instance's reading of this store no longer finds Bob
    // waiting on a change.
    instance.changed_keys.lock().unwrap().clear();
    instance.pending_keys.lock().unwrap().clear();
    running.engine.keep_pinned(
        CONVERSATION,
        dm.bob.user_id,
        kept::AlarmCause::IdentityChanged,
    );
    until("recreated with the pinned keys", || async {
        kept_conversation(&dm)
            .await
            .is_some_and(|kept| kept.state == State::Joined && kept.generation == 1)
    })
    .await;
    tokio::time::sleep(Duration::from_secs(60)).await;
    let kept = kept_conversation(&dm).await.unwrap();
    assert_eq!(kept.state, State::Joined, "no new alarm");
    assert_eq!(kept.recreate_pinned, None, "done once joined later");
    assert_eq!(kept.recreate_cause, None);
    let alarms = alarms_of(&dm, CONVERSATION).await;
    assert_eq!(alarms.len(), 1);
    assert!(alarms[0].lifted);
    assert_eq!(alarms[0].cause, kept::AlarmCause::IdentityChanged);
    assert!(
        instance
            .claimed_for
            .lock()
            .unwrap()
            .iter()
            .any(|(_, user)| *user == dm.bob.user_id)
    );
    assert!(
        !has_group(&dm, CONVERSATION, 0).await,
        "the old group deleted"
    );
    assert!(has_group(&dm, CONVERSATION, 1).await);
    stop(running.engine).await;
}

/// Review of plan v2, Im4 (mid-way review, test 8): the plain lifting is
/// refused while a changed identity key or a changed device key is open;
/// keeping the pinned key while another alarm stays open keeps the
/// conversation in its alarm, the recreation noted; that other one lifted,
/// the list decides: the recreation with the pinned keys.
#[tokio::test(start_paused = true)]
async fn an_alarm_left_open_keeps_the_conversation_in_it() {
    for kept_only in [
        kept::AlarmCause::IdentityChanged,
        kept::AlarmCause::DeviceChanged,
    ] {
        let dm = Dm::new().await;
        joined(&dm).await;
        let mut broken = kept_conversation(&dm).await.unwrap();
        broken.state = State::Broken(BrokenCause::Alarm);
        put(&dm, broken).await;
        let (bob, device) = (dm.bob.user_id, dm.bob.device_id);
        dm.alice
            .store
            .transaction(move |transaction| {
                for (cause, device) in [(kept_only, Some(device)), (kept::AlarmCause::Policy, None)]
                {
                    kept::record_alarm(
                        transaction,
                        Some(CONVERSATION),
                        &AlarmRecord {
                            cause,
                            device,
                            user: Some(bob),
                            at_ms: NOW_MS,
                            lifted: false,
                        },
                    )?;
                }
                Ok::<_, LocalStoreError>(())
            })
            .await
            .unwrap();
        let (running, _instance) = running(&dm, vec![dm.listed().await]).await;
        running.engine.lift_alarm(CONVERSATION);
        tokio::time::sleep(Duration::from_secs(5)).await;
        assert!(alarmed(&kept_conversation(&dm).await), "{kept_only:?}");
        assert!(
            alarms_of(&dm, CONVERSATION)
                .await
                .iter()
                .all(|alarm| !alarm.lifted),
            "nothing lifted: {kept_only:?}"
        );
        running.engine.keep_pinned(CONVERSATION, bob, kept_only);
        until("kept", || async {
            kept_conversation(&dm)
                .await
                .is_some_and(|kept| kept.recreate_pinned == Some(0))
        })
        .await;
        tokio::time::sleep(Duration::from_secs(5)).await;
        let kept = kept_conversation(&dm).await.unwrap();
        assert_eq!(
            kept.state,
            State::Broken(BrokenCause::Alarm),
            "{kept_only:?}"
        );
        let view = view_of(&running).await;
        assert_eq!(view.open_alarms, [AlarmKind::Policy]);
        assert_eq!(view.recreate_cause, Some(kept_only.into()));
        let alarms = alarms_of(&dm, CONVERSATION).await;
        assert!(
            alarms
                .iter()
                .any(|alarm| alarm.cause == kept_only && alarm.lifted)
        );
        assert!(
            alarms
                .iter()
                .any(|alarm| alarm.cause == kept::AlarmCause::Policy && !alarm.lifted)
        );
        // The other one lifted: out of the alarm, the list decides.
        running.engine.lift_alarm(CONVERSATION);
        until("recreated with the pinned keys", || async {
            kept_conversation(&dm)
                .await
                .is_some_and(|kept| kept.state == State::Joined && kept.generation == 1)
        })
        .await;
        assert!(
            alarms_of(&dm, CONVERSATION)
                .await
                .iter()
                .all(|alarm| alarm.lifted)
        );
        stop(running.engine).await;
    }
}

/// Mid-way review of task 11, important (test 2): a device seen before
/// shows up in a claim with another key: the change noted and its alarm
/// recorded in one transaction. Stopped right after it, the alarm is there
/// at the restart, with the change, once.
#[cfg(feature = "test-faults")]
#[tokio::test(start_paused = true)]
async fn a_changed_device_in_a_claim_raises_its_alarm_with_the_change() {
    let dm = Dm::new().await;
    let (bob, device) = (dm.bob.user_id, dm.bob.device_id);
    let instance = FakeInstance::of(&dm);
    instance.takes_commits.store(true, Ordering::Release);
    instance.claim_errors_for.lock().unwrap().insert(
        bob,
        [ClientError::DeviceKeyChanged {
            user: bob,
            device,
            key: [4; 32],
        }]
        .into(),
    );
    let running = start(&dm, &instance);
    running.engine.crash_at(CrashPoint::DeviceChangeRaised);
    running.engine.reserved(OTHER, &[dm.alice.user_id, bob]);
    running.gateway.send(connected(9)).await.unwrap();
    assert_eq!(
        running.engine.crashed().await,
        CrashPoint::DeviceChangeRaised
    );
    stop(running.engine).await;
    let check = || async {
        assert!(alarmed(&conversation_of(&dm, OTHER).await));
        let alarms = alarms_of(&dm, OTHER).await;
        assert_eq!(alarms.len(), 1);
        assert_eq!(
            (alarms[0].cause, alarms[0].user, alarms[0].device),
            (kept::AlarmCause::DeviceChanged, Some(bob), Some(device))
        );
        assert_eq!(
            count(&dm, "SELECT count(*) FROM device_key_changes").await,
            1
        );
    };
    check().await;
    // Started again: nothing more, nothing lost.
    let again = start(&dm, &instance);
    again.gateway.send(connected(9)).await.unwrap();
    tokio::time::sleep(Duration::from_secs(60)).await;
    check().await;
    assert!(instance.submitted.lock().unwrap().is_empty(), "no commit");
    stop(again.engine).await;
}

/// Mid-way review of task 11, test 2 (task 11, P): Bob's device, pinned as
/// it showed up in the DM, shows up with another key in the group of
/// another conversation: an alarm about it there, its key recorded once;
/// the DM goes on.
#[tokio::test(start_paused = true)]
async fn a_device_keeps_its_key_from_one_group_to_another() {
    let mut dm = Dm::new().await;
    joined(&dm).await;
    let hello = dm.bob_sends(b"hello").await;
    let instance = FakeInstance::of(&dm);
    *instance.conversations.lock().unwrap() = vec![dm.listed().await, dm.listed_other(OTHER).await];
    let running = start(&dm, &instance);
    running.gateway.send(connected(9)).await.unwrap();
    until("read, its devices pinned", || async {
        kept_conversation(&dm)
            .await
            .is_some_and(|kept| kept.cursor == hello.seq)
    })
    .await;
    assert_eq!(count(&dm, "SELECT count(*) FROM device_keys").await, 2);
    // The same device of Bob's, with another key, creates another group.
    let replaced = Device::new(2, &dm.bob_root);
    assert_eq!(replaced.device_id, dm.bob.device_id);
    dm.bob = replaced;
    let welcome = dm.welcome_from_bob(OTHER).await;
    running
        .gateway
        .send(GatewayEvent::Welcome(proto::WelcomeEvent {
            welcome_id: Uuid::new_v4().as_bytes().to_vec(),
            conversation_id: OTHER.as_bytes().to_vec(),
            mls_welcome: welcome,
            joined_seq: 1,
        }))
        .await
        .unwrap();
    until("the alarm", || async {
        alarmed(&conversation_of(&dm, OTHER).await)
    })
    .await;
    let alarms = alarms_of(&dm, OTHER).await;
    assert_eq!(
        (alarms.len(), alarms[0].cause, alarms[0].device),
        (1, kept::AlarmCause::DeviceChanged, Some(dm.bob.device_id))
    );
    assert_eq!(
        count(&dm, "SELECT count(*) FROM device_key_changes").await,
        1
    );
    assert!(!has_group(&dm, OTHER, 0).await, "never joined");
    assert_eq!(
        kept_conversation(&dm).await.unwrap().state,
        State::Joined,
        "the DM goes on"
    );
    stop(running.engine).await;
}

/// Review of plan v2, Im5 (mid-way review, test 3): joining from outside,
/// the GroupInfo the instance serves is of a generation up to the one at
/// which the user kept the pinned keys: never joined, nor tried again at
/// that epoch; the conversation outside, the list read.
#[tokio::test(start_paused = true)]
async fn a_group_info_of_the_generation_kept_is_never_joined() {
    let dm = Dm::new().await;
    let mut joining = Conversation::new(CONVERSATION, State::Joining, NOW_MS);
    joining.generation = 1;
    joining.recreate_pinned = Some(0);
    put(&dm, joining).await;
    let mut listed = dm.listed().await;
    listed.generation = Some(1);
    listed.joined = false;
    let instance = FakeInstance::of(&dm);
    instance.takes_commits.store(true, Ordering::Release);
    *instance.conversations.lock().unwrap() = vec![listed];
    // The creation's GroupInfo: generation 0, epoch 1.
    *instance.group_info.lock().unwrap() = Some(dm.creation_group_info());
    let running = start(&dm, &instance);
    running.gateway.send(connected(9)).await.unwrap();
    until("outside", || async {
        kept_conversation(&dm)
            .await
            .is_some_and(|kept| kept.state == State::Outside)
    })
    .await;
    tokio::time::sleep(Duration::from_secs(120)).await;
    let kept = kept_conversation(&dm).await.unwrap();
    assert_eq!(
        (kept.state, kept.failed_epoch, kept.recreate_pinned),
        (State::Outside, Some(1), Some(0))
    );
    let group_infos = instance
        .sent(|payload| matches!(payload, ClientPayload::FetchGroupInfo(_)))
        .len();
    assert_eq!(group_infos, 1, "not tried again at that epoch");
    assert!(instance.submitted.lock().unwrap().is_empty(), "no commit");
    stop(running.engine).await;
}

/// Review of plan v2, Im5 (mid-way review, test 3): a Welcome of a
/// generation up to the one at which the user kept the pinned keys is
/// dropped, never joined, whatever the state (here, waiting for the
/// recreation with the pinned keys, whose old sequence is not read yet).
#[tokio::test(start_paused = true)]
async fn a_welcome_of_the_generation_kept_is_dropped() {
    let dm = Dm::new().await;
    let mut waiting = Conversation::new(OTHER, State::Outside, NOW_MS);
    waiting.recreate_pinned = Some(0);
    put(&dm, waiting).await;
    let welcome = dm.welcome_from_bob(OTHER).await;
    let instance = FakeInstance::of(&dm);
    instance.takes_commits.store(true, Ordering::Release);
    *instance.conversations.lock().unwrap() = vec![dm.listed_other(OTHER).await];
    // The old sequence cannot be read for a while: the recreation waits.
    for _ in 0..20 {
        instance
            .fetch_errors
            .lock()
            .unwrap()
            .push_back(RequestError::TimedOut);
    }
    let running = start(&dm, &instance);
    running.gateway.send(connected(9)).await.unwrap();
    until("waiting for the recreation", || async {
        conversation_of(&dm, OTHER)
            .await
            .is_some_and(|kept| kept.state == State::NeedsRecreation)
    })
    .await;
    running
        .gateway
        .send(GatewayEvent::Welcome(proto::WelcomeEvent {
            welcome_id: Uuid::new_v4().as_bytes().to_vec(),
            conversation_id: OTHER.as_bytes().to_vec(),
            mls_welcome: welcome,
            joined_seq: 1,
        }))
        .await
        .unwrap();
    until("the Welcome settled", || async {
        count(&dm, "SELECT count(*) FROM inbox WHERE payload IS NOT NULL").await == 0
            && count(&dm, "SELECT count(*) FROM inbox").await == 1
    })
    .await;
    tokio::time::sleep(Duration::from_secs(5)).await;
    assert!(!has_group(&dm, OTHER, 0).await, "never joined");
    let kept = conversation_of(&dm, OTHER).await.unwrap();
    assert_ne!(kept.state, State::Joined);
    assert_eq!(kept.recreate_pinned, Some(0));
    stop(running.engine).await;
}

/// Mid-way review of task 11, minor 4 (test 7): the old sequence read
/// before a later generation is entered stops at a later client's
/// certificate: not read to its end, nothing adopted; the client updated
/// (the instance serving only what follows by then), the pass reads it
/// again and the later generation is entered.
#[tokio::test(start_paused = true)]
async fn an_old_sequence_stopped_by_a_later_client_is_read_again_once_updated() {
    let mut dm = Dm::new().await;
    joined(&dm).await;
    let later = Device::with_certificate(2, 9, &dm.bob_root, Some(2));
    let (added, _) = dm.bob_adds_a_later_device(&later).await;
    let mut listed = dm.listed().await;
    listed.generation = Some(1);
    listed.joined = false;
    let instance = FakeInstance::of(&dm);
    *instance.conversations.lock().unwrap() = vec![listed];
    let running = start(&dm, &instance);
    running.gateway.send(connected(9)).await.unwrap();
    until("waiting for an update", || async {
        kept_conversation(&dm)
            .await
            .is_some_and(|kept| kept.client_outdated.is_some())
    })
    .await;
    tokio::time::sleep(Duration::from_secs(5)).await;
    let kept = kept_conversation(&dm).await.unwrap();
    assert_eq!((kept.state, kept.generation), (State::Joined, 0));
    assert_eq!(kept.cursor, added.seq - 1);
    // Not read to its end: stopped there.
    assert_eq!(
        read_to_end(&running.engine.shared, CONVERSATION, &|| Input::Read)
            .await
            .unwrap(),
        OldSequence::Later
    );
    stop(running.engine).await;
    // Updated, past the retention: the instance serves only what follows.
    instance
        .sequence
        .lock()
        .unwrap()
        .retain(|message| message.seq > added.seq);
    let updated = super::engine_tests::start_as(&dm, &instance, super::client_version() + 1);
    updated.gateway.send(connected(9)).await.unwrap();
    until("the later generation entered", || async {
        kept_conversation(&dm)
            .await
            .is_some_and(|kept| kept.generation == 1 && kept.client_outdated.is_none())
    })
    .await;
    stop(updated.engine).await;
}

/// Task 11, section 6 (crash points): the pinned key kept (its change kept,
/// the recreation noted, the alarm lifted), the engine stopped before it
/// reads the list; at the restart, the pass makes the recreation with the
/// pinned keys, once.
#[cfg(feature = "test-faults")]
#[tokio::test(start_paused = true)]
async fn a_pinned_key_kept_before_the_list_is_recreated_at_the_pass() {
    let dm = Dm::new().await;
    joined(&dm).await;
    let instance = instance_of(&dm, vec![dm.listed().await]).await;
    instance.changed_keys.lock().unwrap().push(dm.bob.user_id);
    instance.pending_keys.lock().unwrap().push(dm.bob.user_id);
    let running = connected_on(&dm, &instance).await;
    until("the alarm", || async {
        alarmed(&kept_conversation(&dm).await)
    })
    .await;
    instance.changed_keys.lock().unwrap().clear();
    instance.pending_keys.lock().unwrap().clear();
    running.engine.crash_at(CrashPoint::Decided);
    running.engine.keep_pinned(
        CONVERSATION,
        dm.bob.user_id,
        kept::AlarmCause::IdentityChanged,
    );
    assert_eq!(running.engine.crashed().await, CrashPoint::Decided);
    stop(running.engine).await;
    let kept = kept_conversation(&dm).await.unwrap();
    assert_eq!(
        (kept.state, kept.recreate_pinned, kept.recreate_cause),
        (
            State::Outside,
            Some(0),
            Some(kept::AlarmCause::IdentityChanged)
        )
    );
    assert!(alarms_of(&dm, CONVERSATION).await[0].lifted);
    let again = connected_on(&dm, &instance).await;
    until("recreated with the pinned keys", || async {
        kept_conversation(&dm)
            .await
            .is_some_and(|kept| kept.state == State::Joined && kept.generation == 1)
    })
    .await;
    tokio::time::sleep(Duration::from_secs(60)).await;
    let creations = instance
        .submitted
        .lock()
        .unwrap()
        .iter()
        .filter(|commit| commit.epoch == 0)
        .count();
    assert_eq!(creations, 1, "once");
    assert_eq!(alarms_of(&dm, CONVERSATION).await.len(), 1, "no new alarm");
    stop(again.engine).await;
}

/// Task 11, section 6 (crash points): a plain lifting written, the engine
/// stopped before it reads the list; at the restart the conversation is
/// outside, and the pass's list decides (here, a group to join from
/// outside: an external commit).
#[cfg(feature = "test-faults")]
#[tokio::test(start_paused = true)]
async fn a_lifting_before_the_list_is_taken_up_at_the_pass() {
    let dm = Dm::new().await;
    joined(&dm).await;
    let mut broken = kept_conversation(&dm).await.unwrap();
    broken.state = State::Broken(BrokenCause::Alarm);
    put(&dm, broken).await;
    let bob = dm.bob.user_id;
    dm.alice
        .store
        .transaction(move |transaction| {
            kept::record_alarm(
                transaction,
                Some(CONVERSATION),
                &AlarmRecord {
                    cause: kept::AlarmCause::Policy,
                    device: None,
                    user: Some(bob),
                    at_ms: NOW_MS,
                    lifted: false,
                },
            )
        })
        .await
        .unwrap();
    let mut listed = dm.listed().await;
    listed.joined = false;
    let instance = instance_of(&dm, vec![listed]).await;
    *instance.group_info.lock().unwrap() = Some(dm.creation_group_info());
    let running = connected_on(&dm, &instance).await;
    tokio::time::sleep(Duration::from_secs(5)).await;
    running.engine.crash_at(CrashPoint::Decided);
    running.engine.lift_alarm(CONVERSATION);
    assert_eq!(running.engine.crashed().await, CrashPoint::Decided);
    stop(running.engine).await;
    assert_eq!(kept_conversation(&dm).await.unwrap().state, State::Outside);
    assert!(alarms_of(&dm, CONVERSATION).await[0].lifted);
    assert!(!has_group(&dm, CONVERSATION, 0).await, "deleted with it");
    let again = connected_on(&dm, &instance).await;
    until("an external commit", || async {
        instance
            .submitted
            .lock()
            .unwrap()
            .iter()
            .any(|commit| commit.epoch == 1)
    })
    .await;
    stop(again.engine).await;
}

/// Section 7, Im6, on the fake instance: the pinned key kept while the
/// instance still serves another; the recreation refused `INVALID_COMMIT`,
/// made again once, given up; a new connection with the key still served
/// differently makes nothing. The pinned key served again: the pass reads
/// the keys of the conversation given up, the change of circumstances
/// makes the recreation again, accepted.
#[tokio::test(start_paused = true)]
async fn a_recreation_given_up_goes_again_once_the_pinned_key_is_served() {
    let dm = Dm::new().await;
    joined(&dm).await;
    let instance = instance_of(&dm, vec![dm.listed().await]).await;
    let turns = vec![
        vec![dm.bob.claimed(&dm.keys).await],
        vec![dm.bob.claimed(&dm.keys).await],
        vec![dm.bob.claimed(&dm.keys).await],
    ];
    instance
        .claims
        .lock()
        .unwrap()
        .insert(dm.bob.user_id, turns);
    instance.changed_keys.lock().unwrap().push(dm.bob.user_id);
    instance.pending_keys.lock().unwrap().push(dm.bob.user_id);
    let running = connected_on(&dm, &instance).await;
    until("the alarm", || async {
        alarmed(&kept_conversation(&dm).await)
    })
    .await;
    // Kept: the change no longer waits; the instance still refuses the
    // leaves under the pinned key.
    instance.changed_keys.lock().unwrap().clear();
    instance.pending_keys.lock().unwrap().clear();
    let refusal = || {
        Err(RequestError::Refused {
            code: proto::ErrorCode::InvalidCommit,
            retry_after_ms: 0,
            current_epoch: 0,
        })
    };
    instance
        .answers
        .lock()
        .unwrap()
        .extend([refusal(), refusal()]);
    // The creations sent (epoch 0), from here on.
    let before = instance.submitted.lock().unwrap().len();
    let submitted = || {
        instance.submitted.lock().unwrap()[before..]
            .iter()
            .filter(|commit| commit.epoch == 0)
            .count()
    };
    running.engine.keep_pinned(
        CONVERSATION,
        dm.bob.user_id,
        kept::AlarmCause::IdentityChanged,
    );
    until("given up", || async {
        kept_conversation(&dm)
            .await
            .is_some_and(|kept| kept.creation_failed())
    })
    .await;
    assert_eq!(submitted(), 2, "made again once");
    // What the interface gets while it waits for the instance (the
    // banner's row 9): the alarm is lifted, so only the decision kept
    // tells which key it is about.
    let view = view_of(&running).await;
    assert_eq!(view.state, ConversationState::NeedsRecreation);
    assert!(view.recreate_pinned && view.creation_failed);
    assert_eq!(view.open_alarms, []);
    assert_eq!(view.recreate_cause, Some(AlarmKind::IdentityChanged));
    // A new connection, the key still served differently: nothing.
    running.gateway.send(connected(9)).await.unwrap();
    tokio::time::sleep(Duration::from_secs(60)).await;
    assert_eq!(submitted(), 2, "not made again");
    // The pinned key served again, seen at the next connection.
    instance.restored_keys.lock().unwrap().push(dm.bob.user_id);
    running.gateway.send(connected(9)).await.unwrap();
    until("recreated with the pinned keys", || async {
        kept_conversation(&dm)
            .await
            .is_some_and(|kept| kept.state == State::Joined && kept.generation == 1)
    })
    .await;
    assert_eq!(submitted(), 3);
    assert_eq!(alarms_of(&dm, CONVERSATION).await.len(), 1, "no new alarm");
    stop(running.engine).await;
}
