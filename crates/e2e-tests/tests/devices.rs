// SPDX-License-Identifier: AGPL-3.0-or-later

//! Device identity and sign-out, end to end (ADR 0017): a computer keeps one
//! device per account, signing out keeps it and its local store key, and
//! only an explicit erasure gives it up.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "tests panic on failure"
)]

use std::path::PathBuf;

use tavern_client_core::local::{DATABASE_FILE, StoreInfo, UNREADABLE_FILE};
use tavern_client_core::store::DeletionFault;
use tavern_client_core::{
    Client, ClientError, Erasure, InstanceClient, LoginStep, NewAccount, SessionEnd, SignedIn,
};
use tavern_e2e_tests::{PASSWORD, Server, random_handle};
use uuid::Uuid;

const NEW_PASSWORD: &str = "a-second-quite-long-passphrase-58";

struct Account {
    handle: String,
    recovery_key: String,
}

async fn register(server: &Server, computer: &InstanceClient, prefix: &str) -> Account {
    let invite = server.host_invite(false).await;
    let registered = computer
        .register(NewAccount {
            invite_code: &invite,
            handle: &random_handle(prefix),
            display_name: "Device Test",
            password: PASSWORD,
        })
        .await
        .unwrap();
    Account {
        handle: registered.handle.as_str().to_owned(),
        recovery_key: registered.recovery_key.display().to_string(),
    }
}

async fn sign_in(computer: &InstanceClient, handle: &str, password: &str) -> SignedIn {
    match computer.login(handle, password).await.unwrap() {
        LoginStep::Done(signed_in) => *signed_in,
        LoginStep::TotpRequired(_) => panic!("unexpected TOTP step"),
    }
}

fn store_key(client: &Client) -> [u8; 32] {
    *client.local_store_key().expose()
}

/// The directory of the client's local store.
fn store_dir(client: &Client) -> PathBuf {
    client.local_store().path().parent().unwrap().to_owned()
}

async fn store_info(client: &Client) -> StoreInfo {
    client.local_store().info().await.unwrap()
}

async fn active_devices(server: &Server, user_id: Uuid) -> i64 {
    sqlx::query_scalar("SELECT count(*) FROM devices WHERE user_id = $1 AND revoked_at IS NULL")
        .bind(user_id)
        .fetch_one(&server.state.db)
        .await
        .unwrap()
}

/// Requirements 1 and 4: signing out and back in finds the same device and
/// the same store key, and while signed out the computer holds neither the
/// store key nor the session token.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL"]
async fn signing_out_and_back_in_finds_the_same_device_and_store() {
    let server = Server::spawn().await;
    let (computer, store) = server.new_computer_with_store();
    let account = register(&server, &computer, "back").await;

    let first = sign_in(&computer, &account.handle, PASSWORD).await;
    assert!(first.new_device && !first.store_reset);
    let (device_id, key) = (first.client.device_id(), store_key(&first.client));
    let user_id = first.client.user_id();
    // The store is open, bound to this account and device.
    let created = store_info(&first.client).await;
    assert_eq!(
        (created.binding.user_id, created.binding.device_id),
        (user_id, device_id)
    );
    let local = first.client.local_store().clone();
    let path = local.path().to_owned();
    // Its directory names neither the instance nor the account.
    let name = path
        .parent()
        .unwrap()
        .file_name()
        .unwrap()
        .to_string_lossy();
    assert!(!name.contains(&user_id.to_string()) && !name.contains("127.0.0.1"));

    first.client.logout().await.unwrap();
    // Closed: its key is no longer in memory; its file stays.
    assert!(!local.is_open());
    assert!(path.exists());
    // Signed out: nothing on the computer opens the store or the session.
    let kept = store.all_bytes();
    assert!(!kept.is_empty());
    assert!(
        !kept.windows(32).any(|window| window == key),
        "the store key must not stay on the computer"
    );
    let as_text = String::from_utf8_lossy(&kept).into_owned();
    assert!(!as_text.contains("\"session_token\":\"") && !as_text.contains("\"store_key\":\""));
    assert!(computer.resume().await.unwrap().is_none());

    let again = sign_in(&computer, &account.handle, PASSWORD).await;
    assert!(!again.new_device && !again.store_reset);
    assert_eq!(again.client.device_id(), device_id);
    assert_eq!(store_key(&again.client), key);
    assert_eq!(active_devices(&server, user_id).await, 1);
    // The same store, not a new one.
    assert_eq!(again.client.local_store().path(), path);
    assert_eq!(store_info(&again.client).await, created);

    // Signed in, the computer resumes on its own, with the same key.
    let resumed = computer.resume().await.unwrap().expect("still signed in");
    assert!(!resumed.store_reset);
    assert_eq!(store_key(&resumed.client), key);
    assert_eq!(store_info(&resumed.client).await, created);
}

/// Requirement 2: several accounts in one profile each keep their device.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL"]
async fn accounts_alternating_in_one_profile_keep_their_devices() {
    let server = Server::spawn().await;
    let computer = server.new_computer();
    let alice = register(&server, &computer, "alt_a").await;
    let bob = register(&server, &computer, "alt_b").await;

    let a1 = sign_in(&computer, &alice.handle, PASSWORD).await;
    let (a_device, a_key, a_user) = (
        a1.client.device_id(),
        store_key(&a1.client),
        a1.client.user_id(),
    );
    let a_store = store_info(&a1.client).await;
    a1.client.logout().await.unwrap();
    let b1 = sign_in(&computer, &bob.handle, PASSWORD).await;
    let (b_device, b_user) = (b1.client.device_id(), b1.client.user_id());
    let b_dir = store_dir(&b1.client);
    b1.client.logout().await.unwrap();

    for _ in 0..3 {
        let a = sign_in(&computer, &alice.handle, PASSWORD).await;
        assert!(!a.new_device && !a.store_reset);
        assert_eq!(a.client.device_id(), a_device);
        assert_eq!(store_key(&a.client), a_key);
        assert_eq!(store_info(&a.client).await, a_store);
        assert_ne!(store_dir(&a.client), b_dir, "one store per account");
        a.client.logout().await.unwrap();
        let b = sign_in(&computer, &bob.handle, PASSWORD).await;
        assert!(!b.new_device && !b.store_reset);
        assert_eq!(b.client.device_id(), b_device);
        b.client.logout().await.unwrap();
    }
    assert_eq!(active_devices(&server, a_user).await, 1);
    assert_eq!(active_devices(&server, b_user).await, 1);

    let known = computer.known_accounts().unwrap();
    let handles: Vec<&str> = known.accounts.iter().map(|a| a.handle.as_str()).collect();
    assert_eq!(handles, [alice.handle.as_str(), bob.handle.as_str()]);
    assert_eq!(known.last, Some(b_user));
    assert_eq!(
        computer.remembered_handle().unwrap().as_deref(),
        Some(bob.handle.as_str())
    );
    // Another profile on the same computer knows none of them.
    let (_, store) = server.new_computer_with_store();
    assert!(
        server
            .computer(&store, Some("second"))
            .known_accounts()
            .unwrap()
            .accounts
            .is_empty()
    );
}

/// Requirement 3: erasing revokes the device, destroys the server's part of
/// the store key and forgets the account on this computer.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL"]
async fn erasing_a_device_revokes_it_and_leaves_nothing() {
    let server = Server::spawn().await;
    let (computer, store) = server.new_computer_with_store();
    let account = register(&server, &computer, "erase").await;
    let first = sign_in(&computer, &account.handle, PASSWORD).await;
    let (device_id, key, user_id) = (
        first.client.device_id(),
        store_key(&first.client),
        first.client.user_id(),
    );
    let local = first.client.local_store().clone();
    let directory = store_dir(&first.client);

    // Not by the way of the other devices, which tells nothing of its data.
    assert!(matches!(
        first.client.revoke_device(device_id).await,
        Err(ClientError::OwnDevice)
    ));
    assert_eq!(first.client.erase_device().await.unwrap(), Erasure::Done);

    assert!(!local.is_open());
    assert!(!directory.exists(), "the local store is deleted");
    let share: Option<Vec<u8>> = sqlx::query_scalar(
        "SELECT local_store_share FROM devices WHERE id = $1 AND revoked_at IS NOT NULL",
    )
    .bind(device_id)
    .fetch_one(&server.state.db)
    .await
    .unwrap();
    assert_eq!(share, None, "the server's part is destroyed");
    assert!(computer.known_accounts().unwrap().accounts.is_empty());
    assert!(computer.remembered_handle().unwrap().is_none());
    let left = String::from_utf8_lossy(&store.all_bytes()).into_owned();
    assert!(!left.contains(&device_id.to_string()));

    // The next sign-in is a new device, with a new store.
    let next = sign_in(&computer, &account.handle, PASSWORD).await;
    assert!(next.new_device && !next.store_reset);
    assert_ne!(next.client.device_id(), device_id);
    assert_ne!(store_key(&next.client), key);
    assert_eq!(
        store_info(&next.client).await.binding.device_id,
        next.client.device_id()
    );
    assert_eq!(active_devices(&server, user_id).await, 1);
}

/// The store of a signed-out device opens again after the password was
/// changed on another device, and after a recovery: both keep the account
/// root secret.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL"]
async fn a_signed_out_store_survives_a_password_change_and_a_recovery() {
    let server = Server::spawn().await;
    let laptop = server.new_computer();
    let desktop = server.new_computer();
    let account = register(&server, &laptop, "keep").await;

    let on_laptop = sign_in(&laptop, &account.handle, PASSWORD).await.client;
    let (laptop_device, laptop_key) = (on_laptop.device_id(), store_key(&on_laptop));
    on_laptop.logout().await.unwrap();

    // Password changed on the desktop.
    let on_desktop = sign_in(&desktop, &account.handle, PASSWORD).await.client;
    let reauth = on_desktop.reauthenticate(PASSWORD, None).await.unwrap();
    on_desktop
        .change_password(reauth, NEW_PASSWORD)
        .await
        .unwrap();

    let back = sign_in(&laptop, &account.handle, NEW_PASSWORD).await;
    assert!(!back.new_device && !back.store_reset);
    assert_eq!(back.client.device_id(), laptop_device);
    assert_eq!(store_key(&back.client), laptop_key);
    back.client.logout().await.unwrap();

    // Recovery with the recovery key, from a computer never used before.
    server
        .new_computer()
        .recover(&account.handle, &account.recovery_key, PASSWORD)
        .await
        .unwrap();
    let back = sign_in(&laptop, &account.handle, PASSWORD).await;
    assert!(!back.new_device && !back.store_reset);
    assert_eq!(store_key(&back.client), laptop_key);
}

/// If the instance lost its part (an old backup restored), the device signs
/// in but its store cannot be opened: the client says so and starts a new
/// one, which then survives sign-out as usual.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL"]
async fn a_lost_server_part_resets_the_store_and_says_so() {
    let server = Server::spawn().await;
    let computer = server.new_computer();
    let account = register(&server, &computer, "lost").await;
    let first = sign_in(&computer, &account.handle, PASSWORD).await.client;
    let (device_id, key) = (first.device_id(), store_key(&first));
    let old_store = std::fs::read(first.local_store().path()).unwrap();
    first.logout().await.unwrap();

    sqlx::query("UPDATE devices SET local_store_share = NULL WHERE id = $1")
        .bind(device_id)
        .execute(&server.state.db)
        .await
        .unwrap();

    let back = sign_in(&computer, &account.handle, PASSWORD).await;
    assert!(!back.new_device, "still the same device");
    assert!(back.store_reset);
    assert_eq!(back.client.device_id(), device_id);
    let new_key = store_key(&back.client);
    assert_ne!(new_key, key);
    // A new store replaced the old one, which no key can open any more.
    let new_store = store_info(&back.client).await;
    assert_ne!(
        std::fs::read(back.client.local_store().path()).unwrap(),
        old_store
    );
    assert!(!store_dir(&back.client).join(UNREADABLE_FILE).exists());
    back.client.logout().await.unwrap();

    let again = sign_in(&computer, &account.handle, PASSWORD).await;
    assert!(!again.store_reset);
    assert_eq!(store_key(&again.client), new_key);
    assert_eq!(store_info(&again.client).await, new_store);
}

/// A store that no longer opens (damaged file) is set aside, and the client
/// says that the local history starts again; so does a store that vanished.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL"]
async fn a_damaged_or_missing_store_is_replaced_and_reported() {
    let server = Server::spawn().await;
    let computer = server.new_computer();
    let account = register(&server, &computer, "damaged").await;
    let first = sign_in(&computer, &account.handle, PASSWORD).await.client;
    let (device_id, key) = (first.device_id(), store_key(&first));
    let directory = store_dir(&first);
    first.logout().await.unwrap();

    let database = directory.join(DATABASE_FILE);
    let mut damaged = std::fs::read(&database).unwrap();
    damaged[200] ^= 0x01;
    std::fs::write(&database, &damaged).unwrap();

    let back = sign_in(&computer, &account.handle, PASSWORD).await;
    assert!(back.store_reset && !back.new_device);
    assert_eq!(back.client.device_id(), device_id);
    assert_eq!(store_key(&back.client), key, "the key itself was fine");
    assert_eq!(
        std::fs::read(directory.join(UNREADABLE_FILE)).unwrap(),
        damaged
    );
    back.client.logout().await.unwrap();

    let again = sign_in(&computer, &account.handle, PASSWORD).await;
    assert!(!again.store_reset);
    again.client.logout().await.unwrap();

    std::fs::remove_dir_all(&directory).unwrap();
    let after = sign_in(&computer, &account.handle, PASSWORD).await;
    assert!(after.store_reset, "the history is gone: say so");
    assert!(after.client.local_store().path().exists());
}

/// A revoked device is told so at sign-in and forgets the account.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL"]
async fn a_device_revoked_while_signed_out_is_forgotten_at_sign_in() {
    let server = Server::spawn().await;
    let laptop = server.new_computer();
    let account = register(&server, &laptop, "gone").await;
    let on_laptop = sign_in(&laptop, &account.handle, PASSWORD).await.client;
    let laptop_device = on_laptop.device_id();
    let laptop_store = store_dir(&on_laptop);
    on_laptop.logout().await.unwrap();

    let on_desktop = sign_in(&server.new_computer(), &account.handle, PASSWORD)
        .await
        .client;
    on_desktop.revoke_device(laptop_device).await.unwrap();

    let error = laptop.login(&account.handle, PASSWORD).await.unwrap_err();
    assert!(
        matches!(error, ClientError::DeviceRevoked(Erasure::Done)),
        "{error:?}"
    );
    assert!(laptop.known_accounts().unwrap().accounts.is_empty());
    // Its store can never be opened again: it is deleted.
    assert!(!laptop_store.exists());
    let next = sign_in(&laptop, &account.handle, PASSWORD).await;
    assert!(next.new_device && !next.store_reset);
}

/// Manual check of task 12: a device revoked while its application is
/// closed, signed in (its session kept, its engine stopped as when the
/// window closes), learns of it at the next start: its keys and local store
/// are erased, the reason is known, and the next sign-in enrols this
/// computer as a new device.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL"]
async fn a_device_revoked_while_closed_is_erased_at_the_next_start() {
    let server = Server::spawn().await;
    let laptop = server.new_computer();
    let account = register(&server, &laptop, "closed").await;
    let on_laptop = sign_in(&laptop, &account.handle, PASSWORD).await.client;
    let laptop_device = on_laptop.device_id();
    let laptop_store = store_dir(&on_laptop);
    // It ran, then its window closed: the engine stops, the session stays.
    let (sync, mut events) = on_laptop.start_sync().await.unwrap();
    assert!(matches!(
        tavern_e2e_tests::next_event(&mut events).await,
        tavern_client_core::GatewayEvent::Connected { .. }
    ));
    sync.stop().await;
    drop(on_laptop);

    let on_desktop = sign_in(&server.new_computer(), &account.handle, PASSWORD)
        .await
        .client;
    on_desktop.revoke_device(laptop_device).await.unwrap();

    // The next start.
    let error = laptop.resume().await.unwrap_err();
    assert!(
        matches!(error, ClientError::DeviceRevoked(Erasure::Done)),
        "{error:?}"
    );
    assert!(laptop.known_accounts().unwrap().accounts.is_empty());
    assert!(!laptop_store.exists(), "its local store is erased");
    assert!(laptop.resume().await.unwrap().is_none());
    let next = sign_in(&laptop, &account.handle, PASSWORD).await;
    assert!(next.new_device && !next.store_reset);
    assert_ne!(next.client.device_id(), laptop_device);
}

/// Manual check of task 12: a window that learns from the REST API that its
/// session ended, before the gateway told why, asks why: a revoked device
/// erases its keys and its local store instead of keeping them signed out.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL"]
async fn a_session_ended_by_a_revocation_erases_the_device() {
    let server = Server::spawn().await;
    let laptop = server.new_computer();
    let account = register(&server, &laptop, "ended").await;
    let on_laptop = sign_in(&laptop, &account.handle, PASSWORD).await.client;
    let laptop_device = on_laptop.device_id();
    let laptop_store = store_dir(&on_laptop);
    let on_desktop = sign_in(&server.new_computer(), &account.handle, PASSWORD)
        .await
        .client;
    on_desktop.revoke_device(laptop_device).await.unwrap();
    assert!(matches!(
        on_laptop.devices().await,
        Err(ClientError::SessionEnded)
    ));

    assert_eq!(
        on_laptop.session_ended().await.unwrap(),
        (Some(SessionEnd::Revoked), Some(Erasure::Done))
    );
    assert!(laptop.known_accounts().unwrap().accounts.is_empty());
    assert!(!laptop_store.exists(), "its local store is erased");
    let next = sign_in(&laptop, &account.handle, PASSWORD).await;
    assert!(next.new_device);
}

/// Review of task 12: the erasure of a revoked device that could not delete
/// its local store (a file held open, a permission) is noted and finished
/// at the next start, before anything else.
#[cfg(unix)]
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL"]
async fn an_erasure_that_failed_is_finished_at_the_next_start() {
    use std::os::unix::fs::PermissionsExt;

    let server = Server::spawn().await;
    let laptop = server.new_computer();
    let account = register(&server, &laptop, "erasure").await;
    let on_laptop = sign_in(&laptop, &account.handle, PASSWORD).await.client;
    let laptop_device = on_laptop.device_id();
    let laptop_store = store_dir(&on_laptop);
    let on_desktop = sign_in(&server.new_computer(), &account.handle, PASSWORD)
        .await
        .client;
    on_desktop.revoke_device(laptop_device).await.unwrap();

    // Nothing in the store's directory can be deleted while it learns it.
    let permissions = |mode| std::fs::Permissions::from_mode(mode);
    std::fs::set_permissions(&laptop_store, permissions(0o500)).unwrap();
    let learnt = on_laptop.session_ended().await;
    std::fs::set_permissions(&laptop_store, permissions(0o700)).unwrap();
    assert_eq!(
        learnt.unwrap(),
        (Some(SessionEnd::Revoked), Some(Erasure::Noted))
    );
    assert!(laptop.known_accounts().unwrap().accounts.is_empty());
    assert!(laptop_store.exists(), "the deletion failed");
    drop(on_laptop);

    // The next start finishes it first.
    assert!(laptop.resume().await.unwrap().is_none());
    assert!(!laptop_store.exists(), "its local store is erased");
    let left = erasure_notes(&laptop_store);
    assert!(left.is_empty(), "the note is gone: {left:?}");
}

/// The erasure notes left on a computer, beside the store at `store`.
#[cfg(unix)]
fn erasure_notes(store: &std::path::Path) -> Vec<std::ffi::OsString> {
    std::fs::read_dir(store.parent().unwrap())
        .unwrap()
        .map(|entry| entry.unwrap().file_name())
        .filter(|name| name.to_string_lossy().ends_with(".erase"))
        .collect()
}

/// An erasure that did not finish, then a sign-in in the same run: the
/// computer becomes a new device, which the next start must not erase in
/// place of the revoked one.
#[cfg(unix)]
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL"]
async fn a_device_enrolled_after_an_unfinished_erasure_is_kept() {
    use std::os::unix::fs::PermissionsExt;

    let server = Server::spawn().await;
    let laptop = server.new_computer();
    let account = register(&server, &laptop, "unfinished").await;
    let on_laptop = sign_in(&laptop, &account.handle, PASSWORD).await.client;
    let revoked = on_laptop.device_id();
    let laptop_store = store_dir(&on_laptop);
    let on_desktop = sign_in(&server.new_computer(), &account.handle, PASSWORD)
        .await
        .client;
    on_desktop.revoke_device(revoked).await.unwrap();
    let permissions = |mode| std::fs::Permissions::from_mode(mode);
    std::fs::set_permissions(&laptop_store, permissions(0o500)).unwrap();
    let learnt = on_laptop.session_ended().await;
    std::fs::set_permissions(&laptop_store, permissions(0o700)).unwrap();
    assert_eq!(
        learnt.unwrap(),
        (Some(SessionEnd::Revoked), Some(Erasure::Noted))
    );
    assert_eq!(erasure_notes(&laptop_store).len(), 1, "it did not finish");
    drop(on_laptop);

    // Without a restart.
    let again = sign_in(&laptop, &account.handle, PASSWORD).await;
    assert!(again.new_device);
    let enrolled = again.client.device_id();
    assert_ne!(enrolled, revoked);
    assert!(erasure_notes(&laptop_store).is_empty(), "finished first");
    drop(again);

    // The next start resumes the new device.
    let resumed = laptop.resume().await.unwrap().expect("still signed in");
    assert_eq!(resumed.client.device_id(), enrolled);
}

/// The credential store keeps the record of a revoked device although it
/// says it deleted it: the refusal is not repeated for ever. While the
/// record stays, a sign-in says that it cannot be deleted, not that the
/// device was revoked once more; once it goes, a sign-in enrols anew.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL"]
async fn a_record_the_credential_store_keeps_is_not_a_device() {
    let server = Server::spawn().await;
    let (laptop, store) = server.new_computer_with_store();
    let account = register(&server, &laptop, "stubborn").await;
    let on_laptop = sign_in(&laptop, &account.handle, PASSWORD).await.client;
    let revoked = on_laptop.device_id();
    on_laptop.logout().await.unwrap();
    let on_desktop = sign_in(&server.new_computer(), &account.handle, PASSWORD)
        .await
        .client;
    on_desktop.revoke_device(revoked).await.unwrap();

    store.fail_deletions(DeletionFault::Ignored, u32::MAX);
    let refused = laptop.login(&account.handle, PASSWORD).await;
    assert!(
        matches!(refused, Err(ClientError::DeviceRevoked(Erasure::Noted))),
        "{refused:?}"
    );
    let stays = laptop.login(&account.handle, PASSWORD).await;
    assert!(matches!(stays, Err(ClientError::Store(_))), "{stays:?}");

    store.fail_deletions(DeletionFault::Ignored, 0);
    let again = sign_in(&laptop, &account.handle, PASSWORD).await;
    assert!(again.new_device);
    assert_ne!(again.client.device_id(), revoked);
}

/// A window told that its device was revoked never says its data is gone
/// while a part of it stays, whether it learns it at its start or during
/// its session (at a sign-in: the test above).
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL"]
async fn an_erasure_only_noted_is_told_as_such() {
    let server = Server::spawn().await;
    for fault in [DeletionFault::Refused, DeletionFault::Ignored] {
        let (laptop, store) = server.new_computer_with_store();
        let account = register(&server, &laptop, "noted").await;
        let on_laptop = sign_in(&laptop, &account.handle, PASSWORD).await.client;
        let on_desktop = sign_in(&server.new_computer(), &account.handle, PASSWORD)
            .await
            .client;
        on_desktop
            .revoke_device(on_laptop.device_id())
            .await
            .unwrap();

        // During the session.
        store.fail_deletions(fault, u32::MAX);
        let reason = on_laptop.end_reason().await;
        assert_eq!(reason, Some(SessionEnd::Revoked));
        let told = on_laptop.settle_end(reason).await.unwrap();
        assert_eq!(told, Some(Erasure::Noted), "{fault:?}: session");
        drop(on_laptop);

        // At the next starts: tried again each time, then done.
        let start = laptop.resume().await;
        assert!(
            matches!(start, Err(ClientError::DeviceRevoked(Erasure::Noted))),
            "{fault:?}: start"
        );
        store.fail_deletions(fault, 0);
        assert!(laptop.resume().await.unwrap().is_none());
        assert!(laptop.known_accounts().unwrap().accounts.is_empty());
    }
}

/// "Sign out and erase this device" while nothing can be deleted nor noted
/// beside the store: revoked, told as unfinished, and finished at the next
/// start, which asks the instance nothing for it.
#[cfg(unix)]
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL"]
async fn a_device_erased_without_a_note_is_finished_at_the_next_start() {
    use std::os::unix::fs::PermissionsExt;

    let server = Server::spawn().await;
    let (laptop, store) = server.new_computer_with_store();
    let account = register(&server, &laptop, "unnoted").await;
    let on_laptop = sign_in(&laptop, &account.handle, PASSWORD).await.client;
    let laptop_store = store_dir(&on_laptop);
    let accounts = laptop_store.parent().unwrap().to_owned();
    let user = on_laptop.user_id();

    let permissions = |mode| std::fs::Permissions::from_mode(mode);
    store.fail_deletions(DeletionFault::Refused, u32::MAX);
    std::fs::set_permissions(&laptop_store, permissions(0o500)).unwrap();
    std::fs::set_permissions(&accounts, permissions(0o500)).unwrap();
    let told = on_laptop.erase_device().await;
    std::fs::set_permissions(&accounts, permissions(0o700)).unwrap();
    std::fs::set_permissions(&laptop_store, permissions(0o700)).unwrap();
    assert_eq!(told.unwrap(), Erasure::Noted);
    assert_eq!(active_devices(&server, user).await, 0, "revoked");
    assert!(erasure_notes(&laptop_store).is_empty(), "no note there");
    assert!(laptop_store.exists());

    store.fail_deletions(DeletionFault::Refused, 0);
    laptop.finish_erasures().await;
    assert!(!laptop_store.exists(), "its local store is erased");
    assert!(laptop.known_accounts().unwrap().accounts.is_empty());
    assert!(sign_in(&laptop, &account.handle, PASSWORD).await.new_device);
}

/// The end of a session takes a while to be told (the gateway is asked
/// why), and the user signs in again meanwhile: what the old session's end
/// does then never touches the new one, whatever the reason.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL"]
async fn the_end_of_an_old_session_never_touches_a_later_sign_in() {
    let server = Server::spawn().await;
    let laptop = server.new_computer();
    let account = register(&server, &laptop, "lateend").await;

    // The same device signed in again: its session is kept.
    let old = sign_in(&laptop, &account.handle, PASSWORD).await.client;
    let reason = old.end_reason().await;
    assert_eq!(reason, None);
    let later = sign_in(&laptop, &account.handle, PASSWORD).await.client;
    old.settle_end(reason).await.unwrap();
    drop(later);
    let later = laptop.resume().await.unwrap().expect("still signed in");
    assert_eq!(later.client.device_id(), old.device_id());

    // Revoked, then enrolled anew: the new device is not erased.
    let old = later.client;
    let on_desktop = sign_in(&server.new_computer(), &account.handle, PASSWORD)
        .await
        .client;
    on_desktop.revoke_device(old.device_id()).await.unwrap();
    let reason = old.end_reason().await;
    assert_eq!(reason, Some(SessionEnd::Revoked));
    let refused = laptop.login(&account.handle, PASSWORD).await;
    assert!(matches!(
        refused,
        Err(ClientError::DeviceRevoked(Erasure::Done))
    ));
    let enrolled = sign_in(&laptop, &account.handle, PASSWORD).await;
    assert!(enrolled.new_device);
    let new_store = store_dir(&enrolled.client);
    old.settle_end(reason).await.unwrap();
    assert!(new_store.exists());
    let device = enrolled.client.device_id();
    drop(enrolled);
    let resumed = laptop.resume().await.unwrap().expect("still signed in");
    assert_eq!(resumed.client.device_id(), device);
}
