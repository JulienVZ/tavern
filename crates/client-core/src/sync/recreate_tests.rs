// SPDX-License-Identifier: AGPL-3.0-or-later

//! Recreations (ADR 0019, task 10c, commit 3), against a fake instance: a
//! dead group recreated by this device at its turn, the old group deleted
//! with the commit kept; the check just before the claim; a claim refused
//! between users who are no longer friends; an alarm lifted; the user's
//! retry of a conversation broken by its resyncs, then its recreation.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "tests panic on failure"
)]

use std::sync::Arc;
use std::sync::atomic::Ordering;

use tavern_crypto::mls::Group;
use tavern_crypto::mls::group_id::GroupIdentity;
use tavern_protocol::rest;

use super::engine_tests::{Running, connected, joined, kept_conversation, start, stop, until};
use super::testing::{CONVERSATION, Dm, FakeInstance, NOW_MS};
use super::*;
use crate::local::sync::{self as kept, BrokenCause, RecreationCause, ResyncRetry, State};

async fn has_group(dm: &Dm, generation: u32) -> bool {
    dm.alice
        .mls(move |provider, _, _| {
            Ok(Group::load(
                provider,
                GroupIdentity {
                    conversation_id: *CONVERSATION.as_bytes(),
                    generation,
                },
            )?
            .is_some())
        })
        .await
        .unwrap()
}

async fn put(dm: &Dm, conversation: kept::Conversation) {
    dm.alice
        .store
        .transaction(move |transaction| kept::put_conversation(transaction, &conversation, NOW_MS))
        .await
        .unwrap();
}

/// The list as the instance shows it once the group is dead: generation 0,
/// to recreate.
async fn dead(dm: &Dm) -> rest::Conversation {
    let mut listed = dm.listed().await;
    listed.needs_recreation = true;
    listed
}

/// The engine of `dm` started on `listed` (and on `later` from that time
/// on), Bob's devices with a package to claim, commits taken.
async fn running_on(
    dm: &Dm,
    listed: rest::Conversation,
    later: Option<(std::time::Duration, rest::Conversation)>,
) -> (Running, Arc<FakeInstance>) {
    let instance = FakeInstance::of(dm);
    instance.takes_commits.store(true, Ordering::Release);
    *instance.conversations.lock().unwrap() = vec![listed];
    if let Some((after, list)) = later {
        *instance.list_from.lock().unwrap() =
            Some((tokio::time::Instant::now() + after, vec![list]));
    }
    let package = dm.bob.claimed(&dm.keys).await;
    instance
        .claims
        .lock()
        .unwrap()
        .insert(dm.bob.user_id, vec![vec![package]]);
    let running = start(dm, &instance);
    *instance.gateway.lock().unwrap() = Some(running.gateway.clone());
    running.gateway.send(connected(9)).await.unwrap();
    (running, instance)
}

async fn running(dm: &Dm, listed: rest::Conversation) -> (Running, Arc<FakeInstance>) {
    running_on(dm, listed, None).await
}

/// A dead group: the old sequence read, at its turn (at most 30 seconds
/// for the second of two devices) this device claims Bob's packages only
/// (no other device of its own), keeps its recreation with the old group
/// deleted, and holds the next generation once accepted, with its line.
#[tokio::test(start_paused = true)]
async fn a_dead_group_is_recreated_at_this_device_s_turn() {
    let dm = Dm::new().await;
    joined(&dm).await;
    let started = tokio::time::Instant::now();
    let (running, instance) = running(&dm, dead(&dm).await).await;
    until("recreated", || async {
        kept_conversation(&dm)
            .await
            .is_some_and(|kept| kept.state == State::Joined && kept.generation == 1)
    })
    .await;
    let claims = instance.claimed_for.lock().unwrap().clone();
    assert_eq!(
        claims.iter().map(|(_, user)| *user).collect::<Vec<_>>(),
        [dm.bob.user_id],
        "no claim for its own user without another device"
    );
    // Its rank among the leaves of its old group: 20 to 30 seconds a rank.
    let key = |device: Uuid| {
        tavern_crypto::token::hash(
            &[CONVERSATION.as_bytes().as_slice(), device.as_bytes()].concat(),
        )
    };
    let rank = u64::from(key(dm.alice.device_id) > key(dm.bob.device_id));
    let waited = claims[0].0 - started;
    assert!(
        waited >= std::time::Duration::from_secs(20 * rank)
            && waited < std::time::Duration::from_secs(30 * rank + 5),
        "rank {rank}, waited {waited:?}"
    );
    assert!(!has_group(&dm, 0).await, "the old group deleted");
    assert!(has_group(&dm, 1).await);
    // Its recreation, a first commit, then the update of its leaf.
    let submitted = instance.submitted.lock().unwrap().clone();
    assert_eq!(submitted[0].epoch, 0, "a first commit");
    assert_eq!(
        submitted.iter().filter(|commit| commit.epoch == 0).count(),
        1,
        "one recreation"
    );
    let rows = dm
        .alice
        .store
        .transaction(|transaction| {
            kept::messages(transaction, CONVERSATION, kept::Page::Before(None), 100)
        })
        .await
        .unwrap();
    assert!(rows.iter().any(|row| row.kind
        == kept::MessageKind::Generation {
            generation: 1,
            cause: Some(RecreationCause::DeadGroup),
            backup_taken_at_ms: None,
        }));
    stop(running.engine).await;
}

/// Rule D: just before its claim, the list shows the target recreated by
/// another device: no claim; the list decides (rule G), and the device
/// waits for its Welcome.
#[tokio::test(start_paused = true)]
async fn the_list_just_before_the_claim_stops_a_recreation() {
    let dm = Dm::new().await;
    joined(&dm).await;
    // The pass reads the dead group; from 15 seconds on, before this
    // device's turn (rank 1: 20 to 30 seconds), the list shows the target
    // recreated by another device: the read just before the claim.
    let mut recreated = dm.listed().await;
    (recreated.generation, recreated.epoch) = (Some(1), Some(1));
    let (running, instance) = running_on(
        &dm,
        dead(&dm).await,
        Some((std::time::Duration::from_secs(15), recreated)),
    )
    .await;
    until("the later generation entered", || async {
        kept_conversation(&dm)
            .await
            .is_some_and(|kept| kept.generation == 1)
    })
    .await;
    assert!(instance.claimed_for.lock().unwrap().is_empty(), "no claim");
    assert!(
        instance
            .submitted
            .lock()
            .unwrap()
            .iter()
            .all(|commit| commit.epoch != 0),
        "no recreation"
    );
    stop(running.engine).await;
}

/// I4: the claim refused `FORBIDDEN` (no longer friends): read-only, never
/// claimed again in a loop; friends again, recreated.
#[tokio::test(start_paused = true)]
async fn a_claim_refused_between_non_friends_waits_for_the_friendship() {
    let dm = Dm::new().await;
    joined(&dm).await;
    let instance_error = ClientError::Api {
        code: rest::ErrorCode::Forbidden,
        retry_after_ms: None,
    };
    let (running, instance) = {
        let listed = dead(&dm).await;
        let instance = FakeInstance::of(&dm);
        instance.takes_commits.store(true, Ordering::Release);
        instance
            .claim_errors
            .lock()
            .unwrap()
            .push_back(instance_error);
        *instance.conversations.lock().unwrap() = vec![listed];
        let package = dm.bob.claimed(&dm.keys).await;
        instance
            .claims
            .lock()
            .unwrap()
            .insert(dm.bob.user_id, vec![vec![package]]);
        let running = start(&dm, &instance);
        *instance.gateway.lock().unwrap() = Some(running.gateway.clone());
        running.gateway.send(connected(9)).await.unwrap();
        (running, instance)
    };
    until("read-only", || async {
        kept_conversation(&dm)
            .await
            .is_some_and(|kept| kept.state == State::NeedsRecreation && kept.read_only)
    })
    .await;
    tokio::time::sleep(std::time::Duration::from_secs(600)).await;
    assert_eq!(instance.claimed_for.lock().unwrap().len(), 1, "one claim");
    // Friends again: the list read, the read-only flag lifted.
    running
        .gateway
        .send(GatewayEvent::FriendshipChanged {
            user_id: dm.bob.user_id,
            relation: crate::gateway::Relation::Friends,
        })
        .await
        .unwrap();
    until("recreated", || async {
        kept_conversation(&dm)
            .await
            .is_some_and(|kept| kept.state == State::Joined && kept.generation == 1)
    })
    .await;
    stop(running.engine).await;
}

/// Minor 7: an alarm lifted (task 11's action), the local group deleted,
/// outside; the list, which still asks for a recreation, decides.
#[tokio::test(start_paused = true)]
async fn an_alarm_lifted_lets_the_list_decide() {
    let dm = Dm::new().await;
    joined(&dm).await;
    let mut alarmed = kept_conversation(&dm).await.unwrap();
    alarmed.state = State::Broken(BrokenCause::Alarm);
    alarmed.recreation_requested = true;
    put(&dm, alarmed).await;
    let (running, _instance) = running(&dm, dead(&dm).await).await;
    tokio::time::sleep(std::time::Duration::from_secs(5)).await;
    assert_eq!(
        kept_conversation(&dm).await.unwrap().state,
        State::Broken(BrokenCause::Alarm),
        "nothing by itself"
    );
    running.engine.lift_alarm(CONVERSATION);
    until("recreated", || async {
        kept_conversation(&dm)
            .await
            .is_some_and(|kept| kept.state == State::Joined && kept.generation == 1)
    })
    .await;
    assert!(!kept_conversation(&dm).await.unwrap().recreation_requested);
    stop(running.engine).await;
}

/// Decision 4: a conversation broken by its resyncs, retried by the user;
/// the retry fails (no GroupInfo to join): broken again, its recreation
/// offered; asked for, made at once (rank 0) at the next generation.
#[tokio::test(start_paused = true)]
async fn a_broken_conversation_is_retried_then_recreated() {
    let dm = Dm::new().await;
    joined(&dm).await;
    let mut broken = kept_conversation(&dm).await.unwrap();
    broken.state = State::Broken(BrokenCause::ResyncBounds);
    put(&dm, broken).await;
    let (running, instance) = running(&dm, dm.listed().await).await;
    instance
        .answers
        .lock()
        .unwrap()
        .push_back(Err(RequestError::Refused {
            code: proto::ErrorCode::InvalidCommit,
            retry_after_ms: 0,
            current_epoch: 0,
        }));
    *instance.group_info.lock().unwrap() = Some(dm.creation_group_info());
    running.engine.retry_conversation(CONVERSATION);
    until("its retry failed", || async {
        kept_conversation(&dm).await.is_some_and(|kept| {
            kept.state == State::Broken(BrokenCause::ResyncBounds)
                && kept.resync_retry == ResyncRetry::Failed
        })
    })
    .await;
    // The recreation asked for: the list then says so (the instance takes a
    // user's request at the next generation).
    let started = tokio::time::Instant::now();
    running.engine.recreate_conversation(CONVERSATION);
    until("recreated", || async {
        kept_conversation(&dm)
            .await
            .is_some_and(|kept| kept.state == State::Joined && kept.generation == 1)
    })
    .await;
    assert!(
        started.elapsed() < std::time::Duration::from_secs(5),
        "at once"
    );
    stop(running.engine).await;
}

/// Rule D without a local group: the participants are ranked by
/// SHA-256(conversation ‖ user), an order of each conversation's own: over
/// several conversations, rank 0 falls on either side, never on the same
/// user in all (after a restore, that one would make every claim).
#[test]
fn the_designated_user_differs_from_one_conversation_to_another() {
    let (alice, bob) = (
        *uuid::Uuid::from_u128(0xa11ce).as_bytes(),
        *uuid::Uuid::from_u128(0xb0b).as_bytes(),
    );
    let participants = [alice, bob];
    let mut first = std::collections::HashSet::new();
    for n in 0..20u128 {
        let conversation = uuid::Uuid::from_u128(0x0000_0000_0000_7000_8000_0000_0000_c000 + n);
        let ranks = [
            place_in(conversation, &alice, &participants),
            place_in(conversation, &bob, &participants),
        ];
        let mut sorted = ranks;
        sorted.sort_unstable();
        assert_eq!(sorted, [0, 1], "one rank each");
        first.insert(if ranks[0] == 0 { alice } else { bob });
    }
    assert_eq!(first.len(), 2, "rank 0 on both sides");
}

/// Review of 361a116..463d1e0, minor 3: a claim that fails for one user
/// keeps what it got for the others; tried again, a user served is never
/// claimed again (its packages are single-use, its pair limited to 3 an
/// hour). Each user's first claim fails here, whatever their order: each
/// is claimed twice, never three times.
#[tokio::test(start_paused = true)]
async fn a_user_served_is_not_claimed_again_at_the_next_try() {
    let dm = Dm::new().await;
    joined(&dm).await;
    let instance = FakeInstance::of(&dm);
    instance.takes_commits.store(true, Ordering::Release);
    *instance.conversations.lock().unwrap() = vec![dead(&dm).await];
    let device = |device_id, current| rest::DeviceInfo {
        device_id,
        platform: rest::Platform::Linux,
        certificate: rest::B64(Vec::new()),
        name_encrypted: None,
        created_at_ms: NOW_MS,
        last_seen_at_ms: Some(NOW_MS),
        current,
    };
    // Another active device of Alice's: her own user is claimed too.
    *instance.own_devices.lock().unwrap() = vec![
        device(dm.alice.device_id, true),
        device(Uuid::from_u128(0xa2), false),
    ];
    let failure = || ClientError::Api {
        code: rest::ErrorCode::Internal,
        retry_after_ms: None,
    };
    for user in [dm.alice.user_id, dm.bob.user_id] {
        instance
            .claim_errors_for
            .lock()
            .unwrap()
            .insert(user, [failure()].into());
    }
    let package = dm.bob.claimed(&dm.keys).await;
    instance
        .claims
        .lock()
        .unwrap()
        .insert(dm.bob.user_id, vec![vec![package]]);
    let running = start(&dm, &instance);
    *instance.gateway.lock().unwrap() = Some(running.gateway.clone());
    running.gateway.send(connected(9)).await.unwrap();
    until("recreated", || async {
        kept_conversation(&dm)
            .await
            .is_some_and(|kept| kept.state == State::Joined && kept.generation == 1)
    })
    .await;
    let claims = instance.claimed_for.lock().unwrap().clone();
    for user in [dm.alice.user_id, dm.bob.user_id] {
        assert_eq!(
            claims.iter().filter(|(_, of)| *of == user).count(),
            2,
            "{claims:?}"
        );
    }
    stop(running.engine).await;
}

/// Minor 2: without a local group, the account's devices that cannot be
/// read are read again once before the rank is set.
#[tokio::test(start_paused = true)]
async fn the_account_s_devices_are_read_again_before_the_rank() {
    let dm = Dm::new().await;
    joined(&dm).await;
    // Its local group lost.
    dm.alice
        .mls(|provider, _, _| {
            Group::load(provider, super::testing::identity())?
                .unwrap()
                .delete(provider)?;
            Ok(())
        })
        .await
        .unwrap();
    let instance = FakeInstance::of(&dm);
    *instance.conversations.lock().unwrap() = vec![dead(&dm).await];
    instance.own_devices_failing.store(1, Ordering::Release);
    let running = start(&dm, &instance);
    *instance.gateway.lock().unwrap() = Some(running.gateway.clone());
    running.gateway.send(connected(9)).await.unwrap();
    until("its turn set", || async {
        kept_conversation(&dm).await.is_some_and(|kept| {
            kept.recreation
                .is_some_and(|recreation| recreation.not_before_ms.is_some())
        })
    })
    .await;
    assert_eq!(instance.own_devices_reads.load(Ordering::Acquire), 2);
    stop(running.engine).await;
}

/// Minor 2: without a local group, a device whose account's devices are
/// unknown is at rank 1 at least: never rank 0 for every device.
#[test]
fn a_device_whose_account_is_unknown_is_never_at_rank_0() {
    let (alice, bob) = (
        *uuid::Uuid::from_u128(0xa11ce).as_bytes(),
        *uuid::Uuid::from_u128(0xb0b).as_bytes(),
    );
    let (alice_device, bob_device) = (
        *uuid::Uuid::from_u128(0xa1).as_bytes(),
        *uuid::Uuid::from_u128(0xb1).as_bytes(),
    );
    for n in 0..20u128 {
        let conversation = uuid::Uuid::from_u128(0x0000_0000_0000_7000_8000_0000_0000_c000 + n);
        for (user, device) in [(alice, alice_device), (bob, bob_device)] {
            assert!(
                rank_without_group(conversation, (user, device), &[alice, bob], None, false) >= 1
            );
        }
        // Known, one of them goes first.
        let known = [(alice, alice_device), (bob, bob_device)].map(|(user, device)| {
            rank_without_group(
                conversation,
                (user, device),
                &[alice, bob],
                Some(vec![device]),
                false,
            )
        });
        assert!(known.contains(&0), "{known:?}");
    }
}
