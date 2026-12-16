// SPDX-License-Identifier: AGPL-3.0-or-later

//! Trust between users (ADR 0019, task 11, commit 2): the keys served and
//! the changes recorded once, a user waiting on a change, the alarm of the
//! account, the pins of devices, and how a leaf or a claimed KeyPackage
//! that does not verify is classified.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "tests panic on failure"
)]

use tavern_crypto::identity::AccountRootSecret;
use tavern_crypto::mls::key_package;
use uuid::Uuid;

use super::live::record_served;
use super::testing::{Device, NOW_MS};
use super::*;
use crate::account::claimed_package;
use crate::local::sync as kept;

fn root() -> AccountRootSecret {
    AccountRootSecret::generate()
}

fn identity_of(root: &AccountRootSecret) -> Vec<u8> {
    root.identity_key().unwrap().public().to_bytes().to_vec()
}

async fn served(
    device: &Device,
    served: Vec<(Uuid, Vec<u8>)>,
    wanted: Vec<Uuid>,
    now: u64,
) -> TrustedKeys {
    let me = device.user_id;
    device
        .store
        .transaction(move |transaction| record_served(transaction, &served, &wanted, me, now))
        .await
        .unwrap()
}

async fn count(device: &Device, sql: &'static str) -> i64 {
    device.store.integers_for_tests(sql).await.unwrap()[0]
}

/// Review of plan v2, Cr1, Im2 and Im6: pinned on first use; a key served
/// differently recorded once (its insertion the alarm), the user waiting
/// on it while it is served and not kept; served the pinned key again,
/// waiting no more, a change of circumstances, and its key never replaced.
#[tokio::test]
async fn a_contact_s_served_key_is_recorded_once() {
    let (alice, bob) = (Device::new(1, &root()), Uuid::from_u128(2));
    let (k, f) = (identity_of(&root()), identity_of(&root()));
    let first = served(&alice, vec![(bob, k.clone())], vec![bob], NOW_MS).await;
    assert!(first.changed.is_empty() && first.pending.is_empty());
    let lie = served(&alice, vec![(bob, f.clone())], vec![bob], NOW_MS + 1).await;
    assert_eq!((lie.changed, lie.pending.clone()), (vec![bob], vec![bob]));
    for _ in 0..3 {
        let again = served(&alice, vec![(bob, f.clone())], vec![bob], NOW_MS + 2).await;
        assert!(again.changed.is_empty(), "inserted once");
        assert_eq!(again.pending, [bob]);
    }
    assert_eq!(
        count(&alice, "SELECT count(*) FROM identity_key_changes").await,
        1
    );
    let back = served(&alice, vec![(bob, k.clone())], vec![bob], NOW_MS + 3).await;
    assert!(back.pending.is_empty());
    assert_eq!(back.restored, [bob]);
    assert_eq!(
        back.keys
            .0
            .get(bob.as_bytes())
            .map(|key| key.to_bytes().to_vec()),
        Some(k.clone()),
        "the pinned key, always"
    );
    // Kept: served again, it is no longer waited on.
    served(&alice, vec![(bob, f.clone())], vec![bob], NOW_MS + 4).await;
    alice
        .store
        .execute_for_tests("UPDATE identity_key_changes SET kept_at_ms = 1")
        .await
        .unwrap();
    let kept_now = served(&alice, vec![(bob, f)], vec![bob], NOW_MS + 5).await;
    assert!(kept_now.pending.is_empty() && kept_now.changed.is_empty());
}

/// Task 11 (S, Cr1, m3): this account's own key served differently raises
/// the alarm of the account, once while open, never one of a conversation;
/// served right again, it raises nothing more.
#[tokio::test]
async fn this_account_s_key_served_differently_alarms_the_account() {
    let alice = Device::new(1, &root());
    let me = alice.user_id;
    let (k, f) = (vec![7_u8; 32], vec![9_u8; 32]);
    let pinned = served(&alice, vec![(me, k.clone())], vec![me], NOW_MS).await;
    assert!(!pinned.account_alarm, "the application is told of nothing");
    for at in 1..4 {
        let lie = served(&alice, vec![(me, f.clone())], vec![me], NOW_MS + at).await;
        assert!(
            lie.changed.is_empty() && lie.pending.is_empty(),
            "no conversation"
        );
        // Task 12 (I2): raised, or still open, the application is told
        // (`SyncEvent::Account`).
        assert!(lie.account_alarm);
    }
    assert_eq!(
        count(
            &alice,
            "SELECT count(*) FROM alarms WHERE cause = 7 AND conversation_id IS NULL AND lifted = 0"
        )
        .await,
        1
    );
    alice
        .store
        .execute_for_tests("UPDATE alarms SET lifted = 1, lifted_at_ms = 5")
        .await
        .unwrap();
    let right = served(&alice, vec![(me, k)], vec![me], NOW_MS + 5).await;
    assert!(!right.account_alarm);
    assert_eq!(
        count(&alice, "SELECT count(*) FROM alarms WHERE lifted = 0").await,
        0
    );
}

/// The trust of Alice's device: Bob's pinned key, `recorded` keys of his
/// recorded as served, Bob's device pinned with `pinned`, and the keys of
/// `changes` recorded for it.
async fn trust(
    alice: &Device,
    bob: &Device,
    pinned_identity: &AccountRootSecret,
    recorded: Vec<Vec<u8>>,
    pinned: Option<Vec<u8>>,
    changes: Vec<Vec<u8>>,
) -> Trust {
    let (bob_user, bob_device, me) = (bob.user_id, bob.device_id, alice.user_id);
    let keys = Keys(
        [
            (
                *bob_user.as_bytes(),
                pinned_identity.identity_key().unwrap().public(),
            ),
            (*me.as_bytes(), root().identity_key().unwrap().public()),
        ]
        .into_iter()
        .collect(),
    );
    alice
        .store
        .transaction(move |transaction| {
            for key in &recorded {
                transaction
                    .execute(
                        "INSERT INTO identity_key_changes (user_id, served_key, seen_at_ms) \
                         VALUES (?1, ?2, 1)",
                        rusqlite::params![bob_user.as_bytes().as_slice(), key],
                    )
                    .unwrap();
                // This account's own recorded keys are never offered (Cr1).
                transaction
                    .execute(
                        "INSERT INTO identity_key_changes (user_id, served_key, seen_at_ms) \
                         VALUES (?1, ?2, 1)",
                        rusqlite::params![me.as_bytes().as_slice(), key],
                    )
                    .unwrap();
            }
            if let Some(pinned) = &pinned {
                kept::pin_devices(transaction, &[(bob_user, bob_device, pinned.clone())], 1)?;
            }
            for key in &changes {
                kept::record_device_change(transaction, bob_user, bob_device, key, 1)?;
            }
            Trust::read(transaction, &keys, me)
        })
        .await
        .unwrap()
}

/// Review of plan v2, Im1 and Cr1: a package certified under a key recorded
/// for its user (pending or kept) is a changed identity, left out of a
/// claim without an alarm; under a key never seen, a forgery that fails the
/// claim; this account's own recorded keys are never offered, so that a
/// leaf of its own certified by one is a forgery (`Leaf`).
#[tokio::test]
async fn a_package_under_a_changed_identity_is_left_out() {
    let (k, f) = (root(), root());
    let alice = Device::new(1, &root());
    let bob = Device::new(2, &k);
    let forged = Device::new(2, &f);
    let bytes = forged.package_bytes().await;

    let recorded = trust(&alice, &bob, &k, vec![identity_of(&f)], None, vec![]).await;
    let checked = key_package::validate_claimed(&bytes, forged.leaf(), &recorded);
    assert!(matches!(
        checked,
        Err(key_package::KeyPackageError::Leaf(
            LeafError::ChangedIdentity(_)
        ))
    ));
    assert!(claimed_package(checked, &recorded).unwrap().is_none());
    assert!(
        recorded
            .recorded_identity_keys(alice.user_id.as_bytes())
            .is_empty()
    );
    // Kept, the key stays recorded: still a changed identity, never `Leaf`.
    alice
        .store
        .execute_for_tests("UPDATE identity_key_changes SET kept_at_ms = 1")
        .await
        .unwrap();
    let kept_key = trust(&alice, &bob, &k, vec![], None, vec![]).await;
    assert!(matches!(
        key_package::validate_claimed(&bytes, forged.leaf(), &kept_key),
        Err(key_package::KeyPackageError::Leaf(
            LeafError::ChangedIdentity(_)
        ))
    ));

    // Another device of Alice's, which never recorded F.
    let elsewhere = Device::new(1, &root());
    let unknown = trust(&elsewhere, &bob, &k, vec![], None, vec![]).await;
    let checked = key_package::validate_claimed(&bytes, forged.leaf(), &unknown);
    assert!(matches!(
        checked,
        Err(key_package::KeyPackageError::Leaf(LeafError::Untrusted(_)))
    ));
    assert!(matches!(
        claimed_package(checked, &unknown),
        Err(ClientError::UntrustedKeyMaterial)
    ));
}

/// Task 11 (P, Im1): a device seen before with another key is a changed
/// device: an alarm about it unless that key was recorded for it (then
/// left out of a claim); its pinned key passes.
#[tokio::test]
async fn a_device_seen_before_keeps_its_key() {
    let k = root();
    let alice = Device::new(1, &root());
    let bob = Device::new(2, &k);
    let replaced = Device::new(2, &k);
    let bytes = replaced.package_bytes().await;
    let pinned = Some(bob.signature_key());

    let fresh = trust(&alice, &bob, &k, vec![], pinned.clone(), vec![]).await;
    let checked = key_package::validate_claimed(&bytes, replaced.leaf(), &fresh);
    match claimed_package(checked, &fresh) {
        Err(ClientError::DeviceKeyChanged { user, device, key }) => {
            assert_eq!((user, device), (bob.user_id, bob.device_id));
            assert_eq!(key.to_vec(), replaced.signature_key());
        }
        other => panic!("{other:?}"),
    }
    let known = trust(
        &alice,
        &bob,
        &k,
        vec![],
        pinned,
        vec![replaced.signature_key()],
    )
    .await;
    let checked = key_package::validate_claimed(&bytes, replaced.leaf(), &known);
    assert!(claimed_package(checked, &known).unwrap().is_none());
    let own = bob.package_bytes().await;
    assert!(
        key_package::validate_claimed(&own, bob.leaf(), &known).is_ok(),
        "the pinned key passes"
    );
}

/// Task 11 (Im1, Cr1): the classification of an alarm.
#[test]
fn alarms_are_classified_by_what_they_are_about() {
    let (bob, device) = ([2_u8; 16], [3_u8; 16]);
    let of = |leaf| Found::of(&Alarm::Leaf(leaf));
    assert_eq!(
        of(LeafError::ChangedIdentity(bob)),
        Found {
            cause: AlarmCause::IdentityChanged,
            user: Some(Uuid::from_bytes(bob)),
            changed: None,
        }
    );
    assert_eq!(
        of(LeafError::PinnedKeyChanged {
            user: bob,
            device,
            key: [4; 32],
        }),
        Found {
            cause: AlarmCause::DeviceChanged,
            user: Some(Uuid::from_bytes(bob)),
            changed: Some((Uuid::from_bytes(device), [4; 32])),
        }
    );
    assert_eq!(of(LeafError::Untrusted(bob)).cause, AlarmCause::Leaf);
}

/// Review of plan v2, Im2: on the path of MLS, the alarm is raised every
/// time; the device's other key is recorded once.
#[tokio::test]
async fn a_changed_device_alarms_every_time_recorded_once() {
    let alice = Device::new(1, &root());
    let (bob, device) = (Uuid::from_u128(2), Uuid::from_u128(3));
    let found = Found {
        cause: AlarmCause::DeviceChanged,
        user: Some(bob),
        changed: Some((device, [4; 32])),
    };
    for _ in 0..2 {
        let trigger = alice
            .store
            .transaction(move |transaction| found.trigger(transaction, NOW_MS, None))
            .await
            .unwrap();
        assert_eq!(
            trigger,
            Trigger::Alarm {
                cause: AlarmCause::DeviceChanged,
                device: Some(device),
                user: Some(bob),
            }
        );
    }
    assert_eq!(
        count(&alice, "SELECT count(*) FROM device_key_changes").await,
        1
    );
}

/// Issue #13 (m4): a KeyPackage of a later client is left out of a claim,
/// without an alarm and without waiting for an update; in a group, never an
/// alarm; the loss date of a conversation waiting for an update.
#[tokio::test]
async fn a_package_of_a_later_client_is_left_out() {
    let k = root();
    let alice = Device::new(1, &root());
    let bob = Device::new(2, &k);
    let later = Device::with_certificate(2, 9, &k, Some(2));
    let bytes = later.package_bytes().await;
    let roster = trust(&alice, &bob, &k, vec![], None, vec![]).await;
    let checked = key_package::validate_claimed(&bytes, later.leaf(), &roster);
    assert!(matches!(
        checked,
        Err(key_package::KeyPackageError::Leaf(LeafError::NewerVersion(
            _
        )))
    ));
    assert!(claimed_package(checked, &roster).unwrap().is_none());
    assert!(matches!(
        classify(MlsError::Alarm(Alarm::Leaf(LeafError::NewerVersion(
            [2; 16]
        )))),
        MlsOutcome::ClientOutdated
    ));
    let outdated = kept::Outdated {
        since_ms: 50,
        from_ms: Some(10),
    };
    assert_eq!(messages_lost_from(Some(outdated), Some(30)), Some(40));
    assert_eq!(messages_lost_from(Some(outdated), None), None);
    let unknown = kept::Outdated {
        since_ms: 50,
        from_ms: None,
    };
    assert_eq!(messages_lost_from(Some(unknown), Some(30)), None);
}

/// Mid-way review of task 11, minor 1: a later client's package certified
/// under a key recorded for its user is a changed identity (left out of a
/// claim), never a forgery: its signature verified first.
#[tokio::test]
async fn a_later_package_under_a_changed_identity_is_left_out() {
    let (k, f) = (root(), root());
    let alice = Device::new(1, &root());
    let bob = Device::new(2, &k);
    let later = Device::with_certificate(2, 9, &f, Some(2));
    let bytes = later.package_bytes().await;
    let recorded = trust(&alice, &bob, &k, vec![identity_of(&f)], None, vec![]).await;
    let checked = key_package::validate_claimed(&bytes, later.leaf(), &recorded);
    assert!(
        matches!(
            checked,
            Err(key_package::KeyPackageError::Leaf(
                LeafError::ChangedIdentity(_)
            ))
        ),
        "{checked:?}"
    );
    assert!(claimed_package(checked, &recorded).unwrap().is_none());
}

/// Task 11 (m3; mid-way review, test 6): the alarm of the account is lifted
/// by the user only once the instance serves the pinned key again; while it
/// serves another, refused, nothing changes; the pinned key never replaced.
#[tokio::test]
async fn the_alarm_of_the_account_waits_for_the_pinned_key_served() {
    let alice = Device::new(1, &root());
    let me = alice.user_id;
    let (k, f) = (identity_of(&root()), identity_of(&root()));
    served(&alice, vec![(me, k.clone())], vec![me], NOW_MS).await;
    served(&alice, vec![(me, f.clone())], vec![me], NOW_MS + 1).await;
    let store = &alice.store;
    let lift = |at: u64| async move {
        store
            .transaction(move |transaction| kept::lift_own_alarm(transaction, me, at))
            .await
            .unwrap()
    };
    assert!(!lift(NOW_MS + 2).await, "refused while F is served");
    let open = "SELECT count(*) FROM alarms WHERE cause = 7 AND lifted = 0";
    assert_eq!(count(&alice, open).await, 1);
    served(&alice, vec![(me, k.clone())], vec![me], NOW_MS + 3).await;
    assert!(lift(NOW_MS + 4).await);
    assert_eq!(count(&alice, open).await, 0);
    let pinned = alice
        .store
        .transaction(move |transaction| kept::pinned_identity_keys(transaction, &[me]))
        .await
        .unwrap();
    assert_eq!(pinned, [(me, k)], "never pinned again");
}

/// Task 11 (V, D5, I7; review of plan v2, Cr1): where this device stands
/// with a user's key: not verified, then verified once marked; a change
/// waiting comes first; pinned again after a reset of the store, until
/// verified.
#[tokio::test]
async fn where_this_device_stands_with_a_user_s_key() {
    let alice = Device::new(1, &root());
    let bob = Uuid::from_u128(2);
    let (k, f) = (identity_of(&root()), identity_of(&root()));
    served(&alice, vec![(bob, k.clone())], vec![bob], NOW_MS).await;
    let level = || async {
        alice
            .store
            .transaction(move |transaction| {
                let trust = kept::user_trust(transaction, bob)?.unwrap();
                let reset_at = kept::store_reset_at(transaction)?;
                Ok::<_, LocalStoreError>(super::live::trust_level(&trust, reset_at))
            })
            .await
            .unwrap()
    };
    assert_eq!(level().await, TrustLevel::Unverified);
    let store = &alice.store;
    let mark = |user: Uuid| async move {
        store
            .transaction(move |transaction| kept::mark_verified(transaction, user, NOW_MS + 1))
            .await
            .unwrap()
    };
    assert!(mark(bob).await);
    assert!(!mark(Uuid::from_u128(9)).await, "no key pinned");
    assert_eq!(level().await, TrustLevel::Verified);
    served(&alice, vec![(bob, f)], vec![bob], NOW_MS + 2).await;
    assert_eq!(level().await, TrustLevel::KeyChanged);
    served(&alice, vec![(bob, k)], vec![bob], NOW_MS + 3).await;
    assert_eq!(level().await, TrustLevel::Verified);
    // A store reset after the pin (here, at the pin's time).
    alice
        .store
        .transaction(|transaction| kept::mark_store_reset(transaction, NOW_MS))
        .await
        .unwrap();
    assert_eq!(level().await, TrustLevel::Verified, "verified since");
    alice
        .store
        .execute_for_tests("UPDATE identity_keys SET verified_key = NULL, verified_at_ms = NULL")
        .await
        .unwrap();
    assert_eq!(level().await, TrustLevel::Repinned);
}
