// SPDX-License-Identifier: AGPL-3.0-or-later

//! Trust between users against the real server (ADR 0019, task 11,
//! section 7): safety numbers, the decisions of trust, a changed identity
//! key kept until the instance serves the pinned one again (Im6), and the
//! alarm of the account.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "tests panic on failure"
)]

use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use tavern_client_core::{
    AlarmKind, ClientError, ConversationState, Erasure, FaultCommit, MemoryStore, SyncEvent,
    TrustLevel, TrustRefusal,
};
use tavern_e2e_tests::messaging::{
    Person, Running, befriend, dm, joined_dm, person, settled, sign_in, start, until,
};
use tavern_e2e_tests::{OwnDatabase, Server};
use uuid::Uuid;

const LIMIT: Duration = Duration::from_secs(120);

fn hex_of(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// An identity key of no account.
fn another_key() -> Vec<u8> {
    tavern_crypto::identity::AccountRootSecret::generate()
        .identity_key()
        .unwrap()
        .public()
        .to_bytes()
        .to_vec()
}

/// The identity key the instance serves for `user`.
async fn served(server: &Server, user: Uuid) -> Vec<u8> {
    sqlx::query_scalar("SELECT identity_key FROM users WHERE id = $1")
        .bind(user)
        .fetch_one(&server.state.db)
        .await
        .unwrap()
}

/// Makes the instance serve `key` as `user`'s identity key.
async fn serve(server: &Server, user: Uuid, key: &[u8]) {
    sqlx::query("UPDATE users SET identity_key = $2 WHERE id = $1")
        .bind(user)
        .bind(key)
        .execute(&server.state.db)
        .await
        .unwrap();
}

/// The identity key `person`'s device pinned for `user`.
async fn pinned(person: &Person, user: Uuid) -> Vec<u8> {
    person
        .client
        .local_store()
        .blobs_for_tests(&format!(
            "SELECT identity_key FROM identity_keys WHERE user_id = x'{}'",
            hex_of(user.as_bytes())
        ))
        .await
        .unwrap()
        .remove(0)
}

/// How many changes of `user`'s identity key `person`'s device recorded.
async fn changes(person: &Person, user: Uuid) -> usize {
    person
        .client
        .local_store()
        .blobs_for_tests(&format!(
            "SELECT served_key FROM identity_key_changes WHERE user_id = x'{}'",
            hex_of(user.as_bytes())
        ))
        .await
        .unwrap()
        .len()
}

/// The kinds of the alarms of `conversation`, open or lifted.
async fn alarms(running: &Running, conversation: Uuid) -> Vec<(AlarmKind, bool)> {
    running
        .sync
        .alarms(conversation)
        .await
        .unwrap()
        .into_iter()
        .map(|alarm| (alarm.kind, alarm.lifted))
        .collect()
}

/// The open alarms of the account.
async fn account_alarms_open(running: &Running) -> usize {
    running
        .sync
        .account_alarms()
        .await
        .unwrap()
        .iter()
        .filter(|alarm| !alarm.lifted)
        .count()
}

/// How many groups of `generation` the server holds for `conversation`.
async fn groups_at(server: &Server, conversation: Uuid, generation: i64) -> i64 {
    sqlx::query_scalar(
        "SELECT count(*) FROM mls_groups WHERE conversation_id = $1 AND generation = $2",
    )
    .bind(conversation)
    .bind(generation)
    .fetch_one(&server.state.db)
    .await
    .unwrap()
}

/// The outcomes of the creations `running` sent.
fn creations(running: &Running) -> Vec<String> {
    running
        .sync
        .commits_sent()
        .into_iter()
        .filter(|sent| sent.kind == FaultCommit::Creation)
        .map(|sent| sent.outcome)
        .collect()
}

/// Starts the engine of `person`, connected; its KeyPackages not waited
/// for (the instance refuses them while it serves another key for its
/// user: it checks them under the key it serves).
async fn start_connected(person: &Person) -> Running {
    let (sync, mut events) = person.client.start_sync().await.unwrap();
    let log: Arc<Mutex<Vec<SyncEvent>>> = Arc::default();
    let kept = Arc::clone(&log);
    tokio::spawn(async move {
        while let Some(event) = events.recv().await {
            kept.lock()
                .unwrap_or_else(PoisonError::into_inner)
                .push(event);
        }
    });
    let running = Running { sync, log };
    until("connected", LIMIT, || async { running.connections() > 0 }).await;
    running
}

/// A second device of `person`'s user, on a computer of its own.
async fn second_device(server: &Server, person: &Person) -> Person {
    let store = Arc::new(MemoryStore::default());
    let computer = server.computer(&store, None);
    let client = sign_in(&computer, &person.handle).await;
    Person {
        client,
        handle: person.handle.clone(),
        store,
        computer,
    }
}

/// Section 7, e2e 1: the safety number of two users is the same on every
/// device of each; the mark of a verification is this device's own.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL"]
async fn the_same_safety_number_on_every_device() {
    let server = Server::spawn().await;
    let (alice, bob, alice_sync, bob_sync, conversation) = joined_dm(&server).await;
    let alice_2 = second_device(&server, &alice).await;
    let alice_2_sync = start(&alice_2).await;
    alice_2_sync
        .reaches(conversation, ConversationState::Joined)
        .await;
    settled(&alice_2_sync, &bob_sync, conversation).await;

    let first = alice_sync.sync.trust(bob.user_id()).await.unwrap();
    let second = alice_2_sync.sync.trust(bob.user_id()).await.unwrap();
    let theirs = bob_sync.sync.trust(alice.user_id()).await.unwrap();
    assert_eq!(first.safety_number.len(), 60);
    assert_eq!(first.safety_number, second.safety_number);
    assert_eq!(first.safety_number, theirs.safety_number);
    assert_eq!(first.qr_payload, second.qr_payload);
    assert_eq!(first.level, TrustLevel::Unverified);

    // The numbers compared and found the same, on Alice's first device.
    alice_sync.sync.mark_verified(bob.user_id()).await.unwrap();
    assert_eq!(
        alice_sync.sync.trust(bob.user_id()).await.unwrap().level,
        TrustLevel::Verified
    );
    assert_eq!(
        alice_2_sync.sync.trust(bob.user_id()).await.unwrap().level,
        TrustLevel::Unverified,
        "the mark of this device only"
    );
    // A user with no key pinned here: nothing to compare.
    let carol = person(&server, "ca").await;
    assert!(matches!(
        alice_sync.sync.trust(carol.user_id()).await,
        Err(ClientError::TrustRefused(TrustRefusal::NoKeyPinned))
    ));
    alice_sync.stop().await;
    alice_2_sync.stop().await;
    bob_sync.stop().await;
}

/// Section 7, e2e 2 (Im6), on a database of its own: the instance serves
/// another identity key F for Bob. Each of Alice's devices raises
/// `IdentityChanged` and sends nothing; a reconnection adds nothing. The
/// plain lifting is refused; Alice keeps the pinned key K: her recreation
/// with K is refused `INVALID_COMMIT` (the server checks leaves under F),
/// made again once, given up, and not made again while F is served. K
/// served again: at the next connection the recreation goes, is accepted,
/// Bob joins by its Welcome and messages go on. Alice's second device,
/// still in its alarm, keeps the pinned key too and joins the group
/// recreated.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL"]
async fn a_changed_key_kept_out_until_the_pinned_one_is_served_again() {
    let own = OwnDatabase::new().await;
    let mut server = Server::spawn_on(&own.0).await;
    let (alice, bob, alice_sync, bob_sync, conversation) = joined_dm(&server).await;
    let alice_2 = second_device(&server, &alice).await;
    let alice_2_sync = start(&alice_2).await;
    alice_2_sync
        .reaches(conversation, ConversationState::Joined)
        .await;
    settled(&alice_2_sync, &bob_sync, conversation).await;
    alice_sync.stop().await;
    alice_2_sync.stop().await;
    let trusted = served(&server, bob.user_id()).await;
    assert_eq!(pinned(&alice, bob.user_id()).await, trusted);
    serve(&server, bob.user_id(), &another_key()).await;

    // Each device: the alarm, nothing sent.
    for device in [&alice, &alice_2] {
        let running = start(device).await;
        running
            .reaches(conversation, ConversationState::BrokenByAlarm)
            .await;
        assert_eq!(
            alarms(&running, conversation).await,
            [(AlarmKind::IdentityChanged, false)]
        );
        running.sync.send_text(conversation, "held").await.unwrap();
        tokio::time::sleep(Duration::from_secs(3)).await;
        assert!(running.sync.messages_sent().is_empty(), "nothing sent");
        assert!(running.sync.commits_sent().is_empty(), "nothing committed");
        running.stop().await;
        assert_eq!(changes(device, bob.user_id()).await, 1);
        assert_eq!(pinned(device, bob.user_id()).await, trusted);
    }
    // A reconnection adds no line.
    let alice_sync = start(&alice).await;
    alice_sync
        .reaches(conversation, ConversationState::BrokenByAlarm)
        .await;
    tokio::time::sleep(Duration::from_secs(3)).await;
    assert_eq!(changes(&alice, bob.user_id()).await, 1);
    assert_eq!(alarms(&alice_sync, conversation).await.len(), 1);

    // The plain lifting refused; the pinned key kept.
    assert!(matches!(
        alice_sync.sync.lift_alarm(conversation).await,
        Err(ClientError::TrustRefused(TrustRefusal::KeepThePinnedKey))
    ));
    alice_sync
        .sync
        .keep_pinned_key(conversation, bob.user_id(), AlarmKind::IdentityChanged)
        .await
        .unwrap();
    until("the recreation given up", LIMIT, || async {
        alice_sync
            .sync
            .conversation(conversation)
            .await
            .unwrap()
            .is_some_and(|view| view.creation_failed)
    })
    .await;
    assert_eq!(
        creations(&alice_sync),
        ["InvalidCommit", "InvalidCommit"],
        "refused under F, made again once"
    );
    assert_eq!(groups_at(&server, conversation, 1).await, 0);
    assert_eq!(
        alarms(&alice_sync, conversation).await,
        [(AlarmKind::IdentityChanged, true)],
        "no new alarm"
    );
    // Not made again while F is served, at a new connection either.
    alice_sync.stop().await;
    let alice_sync = start(&alice).await;
    tokio::time::sleep(Duration::from_secs(10)).await;
    assert!(
        creations(&alice_sync).is_empty(),
        "given up while F is served"
    );
    alice_sync.stop().await;

    // An hour later, as far as the instance goes: its limits of claims per
    // pair (3 an hour, spent by the creation and the two recreations) are
    // in memory, set back by a restart.
    bob_sync.stop().await;
    server.shut_down().await;
    assert!(matches!(
        server.restart_on(&own.0).await,
        tavern_server::restore::Start::Unchanged
    ));
    // K served again: the recreation goes at the next connection.
    serve(&server, bob.user_id(), &trusted).await;
    let alice_sync = start(&alice).await;
    until("recreated", LIMIT, || async {
        groups_at(&server, conversation, 1).await == 1
    })
    .await;
    alice_sync
        .reaches(conversation, ConversationState::Joined)
        .await;
    assert_eq!(creations(&alice_sync), ["accepted"]);
    let bob_sync = start(&bob).await;
    bob_sync
        .reaches(conversation, ConversationState::Joined)
        .await;
    settled(&alice_sync, &bob_sync, conversation).await;
    assert_eq!(pinned(&alice, bob.user_id()).await, trusted);
    assert_eq!(alarms(&alice_sync, conversation).await.len(), 1);

    // The second device, still in its alarm, keeps the pinned key: the
    // group was recreated meanwhile, it joins it.
    let alice_2_sync = start(&alice_2).await;
    alice_2_sync
        .reaches(conversation, ConversationState::BrokenByAlarm)
        .await;
    alice_2_sync
        .sync
        .keep_pinned_key(conversation, bob.user_id(), AlarmKind::IdentityChanged)
        .await
        .unwrap();
    alice_2_sync
        .reaches(conversation, ConversationState::Joined)
        .await;
    settled(&alice_2_sync, &bob_sync, conversation).await;
    assert!(creations(&alice_2_sync).is_empty(), "joined, not recreated");
    assert_eq!(groups_at(&server, conversation, 1).await, 1);
    alice_sync.stop().await;
    alice_2_sync.stop().await;
    bob_sync.stop().await;
}

/// Section 7, e2e 3: a plain alarm (`Policy`, as a message that broke the
/// rules leaves it) lifted: the local group deleted, outside, the list
/// read; the group is still there, so Alice joins it again and messages go
/// on. (The alarm is planted in her store: the server refuses what would
/// raise it.)
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL"]
async fn a_plain_alarm_lifted_joins_the_group_again() {
    let server = Server::spawn().await;
    let (alice, bob, alice_sync, bob_sync, conversation) = joined_dm(&server).await;
    alice_sync.stop().await;
    alice
        .client
        .local_store()
        .execute_for_tests(&format!(
            "UPDATE conversations SET state = 11, broken_cause = 1 \
             WHERE conversation_id = x'{conversation}'; \
             INSERT INTO alarms (conversation_id, cause, user_id, at_ms, lifted) \
             VALUES (x'{conversation}', 2, x'{bob}', 0, 0);",
            conversation = hex_of(conversation.as_bytes()),
            bob = hex_of(bob.user_id().as_bytes()),
        ))
        .await
        .unwrap();
    let alice_sync = start(&alice).await;
    alice_sync
        .reaches(conversation, ConversationState::BrokenByAlarm)
        .await;
    let lifted = alice_sync.sync.lift_alarm(conversation).await.unwrap();
    assert_eq!(lifted.len(), 1);
    assert_eq!(lifted[0].kind, AlarmKind::Policy);
    alice_sync
        .reaches(conversation, ConversationState::Joined)
        .await;
    settled(&alice_sync, &bob_sync, conversation).await;
    assert_eq!(
        alarms(&alice_sync, conversation).await,
        [(AlarmKind::Policy, true)]
    );
    // Nothing open: lifting again is refused.
    assert!(matches!(
        alice_sync.sync.lift_alarm(conversation).await,
        Err(ClientError::TrustRefused(TrustRefusal::NoSuchAlarm))
    ));
    assert_eq!(
        groups_at(&server, conversation, 1).await,
        0,
        "joined, not recreated"
    );
    alice_sync.stop().await;
    bob_sync.stop().await;
}

/// Section 7, e2e 4 (and m2): the instance serves another identity key F
/// for Bob himself. His device starts (its certificate checked under the
/// pinned key K, never under the key served); the alarm of the account is
/// raised once his own key is read, nothing pinned again; his DM goes on.
/// Lifting it is refused while F is served, permitted once K is (compared
/// again at each connection).
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL"]
async fn the_account_s_own_key_served_differently() {
    let mut server = Server::spawn().await;
    let (_alice, bob, alice_sync, bob_sync, conversation) = joined_dm(&server).await;
    let carol = person(&server, "ca").await;
    befriend(&bob, &carol).await;
    let carol_sync = start(&carol).await;
    alice_sync.stop().await;
    bob_sync.stop().await;
    let own = served(&server, bob.user_id()).await;
    assert_eq!(pinned(&bob, bob.user_id()).await, own);
    serve(&server, bob.user_id(), &another_key()).await;

    // The engine starts: its certificate verifies under the pinned key.
    let bob_sync = start_connected(&bob).await;
    // A roster with Bob himself in it (at the pass, or his DM with Carol
    // created) reads the key served: the alarm of the account.
    let with_carol = dm(&bob_sync, &carol).await;
    until("the alarm of the account", LIMIT, || async {
        account_alarms_open(&bob_sync).await == 1
    })
    .await;
    assert_eq!(pinned(&bob, bob.user_id()).await, own, "never pinned again");
    assert!(matches!(
        bob_sync.sync.lift_account_alarm().await,
        Err(ClientError::TrustRefused(
            TrustRefusal::KeyServedDifferently
        ))
    ));
    // His conversations are not broken by it: his DM with Alice goes on.
    assert_ne!(
        bob_sync.state(conversation).await,
        Some(ConversationState::BrokenByAlarm)
    );
    assert_ne!(
        bob_sync.state(with_carol).await,
        Some(ConversationState::BrokenByAlarm)
    );
    bob_sync
        .sync
        .send_text(conversation, "still here")
        .await
        .unwrap();
    until("his message accepted", LIMIT, || async {
        bob_sync
            .sync
            .messages_sent()
            .iter()
            .any(|sent| sent.outcome.starts_with("accepted"))
    })
    .await;

    // K served again: read again at the lifting itself (final review of
    // task 11), without a new connection.
    serve(&server, bob.user_id(), &own).await;
    bob_sync.sync.lift_account_alarm().await.unwrap();
    assert_eq!(account_alarms_open(&bob_sync).await, 0);
    assert_eq!(pinned(&bob, bob.user_id()).await, own);
    assert_eq!(own_served_key(&bob).await, own, "the key read recorded");

    // Another key read at a lifting is recorded, and raises the alarm
    // again: the lifting is refused.
    serve(&server, bob.user_id(), &another_key()).await;
    assert!(matches!(
        bob_sync.sync.lift_account_alarm().await,
        Err(ClientError::TrustRefused(
            TrustRefusal::KeyServedDifferently
        ))
    ));
    assert_eq!(account_alarms_open(&bob_sync).await, 1, "raised again");
    assert_ne!(own_served_key(&bob).await, own);

    // Offline: refused as such, never as a key served differently; the
    // alarm stays.
    serve(&server, bob.user_id(), &own).await;
    carol_sync.stop().await;
    server.shut_down().await;
    assert!(matches!(
        bob_sync.sync.lift_account_alarm().await,
        Err(ClientError::TrustRefused(TrustRefusal::InstanceUnreachable))
    ));
    assert_eq!(account_alarms_open(&bob_sync).await, 1);
    bob_sync.stop().await;
}

/// The identity key the instance served last for `person`'s own account,
/// as its device recorded it.
async fn own_served_key(person: &Person) -> Vec<u8> {
    person
        .client
        .local_store()
        .blobs_for_tests(&format!(
            "SELECT served_key FROM identity_keys WHERE user_id = x'{}'",
            hex_of(person.user_id().as_bytes())
        ))
        .await
        .unwrap()
        .remove(0)
}

/// Section 7 (S): at the unlock of the root secret the account's own key
/// is compared with the key pinned before (here another one, as a store
/// from before schema 10 whose pin came from a lying `me` would have): the
/// alarm of the account, the pinned key never replaced, and the engine
/// still starts.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL"]
async fn the_unlock_compares_the_account_s_key_with_the_pinned_one() {
    let server = Server::spawn().await;
    let bob = person(&server, "bo").await;
    let own = served(&server, bob.user_id()).await;
    assert_eq!(pinned(&bob, bob.user_id()).await, own);
    // Started once: its certificate kept, as a store that was used.
    start(&bob).await.stop().await;
    let wrong = another_key();
    pin_own_key(&bob, &wrong).await;
    let Person {
        client,
        handle,
        store,
        computer,
    } = bob;
    client.logout().await.unwrap();
    let client = sign_in(&computer, &handle).await;
    let bob = Person {
        client,
        handle,
        store,
        computer,
    };
    assert_eq!(pinned(&bob, bob.user_id()).await, wrong, "never replaced");
    let bob_sync = start(&bob).await;
    let alarms = bob_sync.sync.account_alarms().await.unwrap();
    assert_eq!(alarms.len(), 1, "one alarm, raised at the unlock");
    assert_eq!(alarms[0].kind, AlarmKind::OwnIdentityChanged);
    assert!(!alarms[0].lifted);
    assert!(matches!(
        bob_sync.sync.lift_account_alarm().await,
        Err(ClientError::TrustRefused(
            TrustRefusal::KeyServedDifferently
        ))
    ));
    bob_sync.stop().await;
}

/// Writes `key` as the identity key `person`'s device pinned for its own
/// account, as a store from before schema 10 whose pin came from a lying
/// `me` would hold it (the trigger lifted for the test only).
async fn pin_own_key(person: &Person, key: &[u8]) {
    person
        .client
        .local_store()
        .execute_for_tests(&format!(
            "DROP TRIGGER identity_keys_never_replaced; \
             UPDATE identity_keys SET identity_key = x'{}' WHERE user_id = x'{}'; \
             CREATE TRIGGER identity_keys_never_replaced \
             BEFORE UPDATE OF user_id, identity_key, pinned_at_ms ON identity_keys \
             BEGIN SELECT RAISE(ABORT, 'a pinned key is never replaced'); END;",
            hex_of(key),
            hex_of(person.user_id().as_bytes())
        ))
        .await
        .unwrap();
}

/// This device's certificate as the instance serves it.
async fn served_certificate(server: &Server, device: Uuid) -> Vec<u8> {
    sqlx::query_scalar("SELECT certificate FROM devices WHERE id = $1")
        .bind(device)
        .fetch_one(&server.state.db)
        .await
        .unwrap()
}

/// Makes the instance serve `certificate` for `device`.
async fn serve_certificate(server: &Server, device: Uuid, certificate: &[u8]) {
    sqlx::query("UPDATE devices SET certificate = $2 WHERE id = $1")
        .bind(device)
        .bind(certificate)
        .execute(&server.state.db)
        .await
        .unwrap();
}

/// Final review of task 11, important: a store never started (no
/// certificate kept) whose pin of its own key is wrong is no dead end. The
/// unlock of the root secret knows the account's key: the engine refuses
/// to start with its own error, a certificate forged by the instance
/// keeping the error of untrusted keys; and the device can be erased
/// without an engine, the next sign-in enrolling a new one that starts.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL"]
async fn a_wrong_pin_of_the_own_key_before_any_start_is_erased() {
    let server = Server::spawn().await;
    let bob = person(&server, "bo").await;
    let own = served(&server, bob.user_id()).await;
    pin_own_key(&bob, &another_key()).await;
    let Person {
        client,
        handle,
        store,
        computer,
    } = bob;
    let device = client.device_id();
    client.logout().await.unwrap();
    let client = sign_in(&computer, &handle).await;
    assert_eq!(client.device_id(), device, "the same device");
    assert_eq!(
        client
            .local_store()
            .blobs_for_tests("SELECT certificate FROM device_certificate")
            .await
            .unwrap_or_default(),
        Vec::<Vec<u8>>::new(),
        "never started: no certificate kept"
    );

    // A certificate forged by the instance (verifying under neither key).
    let certificate = served_certificate(&server, device).await;
    let mut forged = certificate.clone();
    if let Some(last) = forged.last_mut() {
        *last ^= 1;
    }
    serve_certificate(&server, device, &forged).await;
    assert!(matches!(
        client.start_sync().await.err(),
        Some(ClientError::UntrustedKeyMaterial)
    ));

    // The real one: the pin is wrong, said as such.
    serve_certificate(&server, device, &certificate).await;
    assert!(matches!(
        client.start_sync().await.err(),
        Some(ClientError::OwnKeyPinWrong)
    ));

    // Erased without an engine: revoked, its record and its store gone.
    assert_eq!(client.erase_device().await.unwrap(), Erasure::Done);
    assert!(
        computer
            .known_accounts()
            .unwrap()
            .accounts
            .iter()
            .all(|account| account.handle != handle),
        "its record is gone"
    );
    let revoked: bool =
        sqlx::query_scalar("SELECT revoked_at IS NOT NULL FROM devices WHERE id = $1")
            .bind(device)
            .fetch_one(&server.state.db)
            .await
            .unwrap();
    assert!(revoked, "revoked on the instance");

    // The next sign-in enrols a new device, its pin the account's key.
    let client = sign_in(&computer, &handle).await;
    assert_ne!(client.device_id(), device);
    let bob = Person {
        client,
        handle,
        store,
        computer,
    };
    assert_eq!(pinned(&bob, bob.user_id()).await, own);
    let bob_sync = start(&bob).await;
    assert_eq!(account_alarms_open(&bob_sync).await, 0);
    bob_sync.stop().await;
}
