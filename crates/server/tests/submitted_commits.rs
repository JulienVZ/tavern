// SPDX-License-Identifier: AGPL-3.0-or-later

//! Gateway minor 9 (ADR 0019, task 10b): `SubmitCommit` is idempotent (the
//! same commit bytes sent again by the same device get the original
//! acknowledgement, whatever the commit, for twice the retention); the
//! retention is announced in `Ready`; a Welcome names the commit that added
//! its device.
//!
//! ```sh
//! TAVERN_TEST_DATABASE_URL=postgres://... cargo test -p tavern-server -- --ignored
//! ```

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "tests panic on failure"
)]

mod common;

use common::TestApp;
use common::dm::*;
use tavern_crypto::mls::{Commit, Incoming};
use tavern_protocol::gateway::v1 as proto;
use tavern_protocol::gateway::v1::server_frame::Payload as ServerPayload;
use tavern_server::{purge, removals};
use uuid::Uuid;

/// Submits `commit` once, then the same bytes again: both answers.
async fn twice(
    member: &mut Member,
    dm: &Dm,
    epoch: u64,
    commit: Commit,
    external: bool,
) -> (ServerPayload, ServerPayload) {
    let id = member.submit(dm, epoch, commit.clone(), external).await;
    let first = member.answer(id).await;
    let id = member.submit(dm, epoch, commit, external).await;
    (first, member.answer(id).await)
}

/// The sequence after the group's first commit, number 1: no device needs
/// that one (each starts after it), so the purge, which other tests run on
/// the same database at any time, may have deleted it.
async fn after_creation(app: &TestApp, conversation: Uuid) -> Vec<(i64, i16)> {
    sequence(app, conversation)
        .await
        .into_iter()
        .filter(|(seq, _)| *seq > 1)
        .collect()
}

fn ack(payload: &ServerPayload) -> proto::CommitAck {
    *commit_ack(payload)
}

/// Each kind of commit sent again, its answer lost: a group's creation, a
/// member's commit, an external commit that joins, and an external commit
/// that resyncs a device. Each gets its original acknowledgement, and the
/// sequence holds it once; without the record, the creation would be
/// `already_created` and the others `STALE_EPOCH`.
#[tokio::test]
#[ignore = "needs PostgreSQL, see the module documentation"]
async fn every_commit_sent_again_gets_its_original_acknowledgement() {
    let app = TestApp::spawn_unlimited().await;
    let (alice, a1) = app.account_with_device("sc", false).await;
    let bob = app.register("sc", false).await;
    let dm = dm_between(&app, (&alice, &a1), &bob).await;
    let b1 = app.enrol(&bob).await;
    upload(&app, &b1, 3).await;
    let claimed = claim(&app, &a1, &bob, &dm.keys).await;
    let mut a1 = Member::connect(&app, a1).await;
    let mut b1 = Member::connect(&app, b1).await;

    // The creation.
    let creation = a1.create(&dm, &claimed);
    let (first, again) = twice(&mut a1, &dm, 0, creation, false).await;
    assert_eq!(ack(&first), ack(&again));
    a1.merge();
    b1.join(&dm).await;

    // A member's commit.
    let update = a1.self_update(&dm);
    let (first, again) = twice(&mut a1, &dm, 1, update, false).await;
    assert_eq!(ack(&first), ack(&again));
    a1.merge();
    let ServerPayload::CommitEvent(_) = b1.event().await else {
        panic!("expected Alice's update");
    };

    // An external commit that joins: Alice's second device.
    let mut a2 = Member::connect(&app, app.enrol(&alice).await).await;
    let (epoch, join) = a2.external_commit(&dm).await;
    let (first, again) = twice(&mut a2, &dm, epoch, join, true).await;
    assert_eq!(ack(&first), ack(&again));
    a2.merge();

    // An external commit that resyncs Bob's device, as the same device.
    let (epoch, resync) = b1.external_commit(&dm).await;
    let (first, again) = twice(&mut b1, &dm, epoch, resync, true).await;
    assert_eq!(ack(&first), ack(&again));

    assert_eq!(
        after_creation(&app, dm.conversation).await,
        [(2, 2), (3, 2), (4, 2)],
        "each commit once"
    );
}

/// The record lasts twice the retention; once purged, the same bytes are
/// judged as any commit: a past epoch's.
#[tokio::test]
#[ignore = "needs PostgreSQL, see the module documentation"]
async fn a_commit_sent_again_after_its_record_is_purged_is_stale() {
    let app = TestApp::spawn_unlimited().await;
    let (_, mut alice1, _, _bob1, dm) = group_of_two(&app).await;
    let update = alice1.self_update(&dm);
    let id = alice1.submit(&dm, 1, update.clone(), false).await;
    let accepted = ack(&alice1.answer(id).await);
    alice1.merge();
    let expires: f64 = sqlx::query_scalar(
        "SELECT extract(epoch FROM expires_at - accepted_at)::float8 / 86400 \
         FROM submitted_commits WHERE seq = $1 AND conversation_id = $2",
    )
    .bind(i64::try_from(accepted.seq).unwrap())
    .bind(dm.conversation)
    .fetch_one(&app.state.db)
    .await
    .unwrap();
    let twice_the_retention = f64::from(2 * app.state.settings.message_retention_days);
    assert!((expires - twice_the_retention).abs() < 0.01, "{expires}");

    sqlx::query("UPDATE submitted_commits SET expires_at = now() WHERE conversation_id = $1")
        .bind(dm.conversation)
        .execute(&app.state.db)
        .await
        .unwrap();
    assert!(purge::purge(&app.state.db).await.unwrap().submitted_commits >= 1);
    let id = alice1.submit(&dm, 1, update, false).await;
    assert_eq!(code(&alice1.answer(id).await), proto::ErrorCode::StaleEpoch);
}

/// `Ready` announces the retention, which the client never sends past.
#[tokio::test]
#[ignore = "needs PostgreSQL, see the module documentation"]
async fn ready_announces_the_retention() {
    let app = TestApp::spawn_configured(|settings| settings.message_retention_days = 10).await;
    let (_, device) = app.account_with_device("sc", false).await;
    let (_, ready) = common::ws::connect(&app, &device).await;
    assert_eq!(ready.protocol_minor, tavern_protocol::GATEWAY_MINOR_VERSION);
    assert_eq!(ready.limits.unwrap().message_retention_days, 10);
}

/// An external commit that resyncs a device the server is removing removes
/// its earlier leaf: the removal pending for that leaf is settled, no
/// removal is asked for its new leaf, and the group takes commits again
/// without `REMOVAL_PENDING`.
#[tokio::test]
#[ignore = "needs PostgreSQL, see the module documentation"]
async fn a_resync_settles_the_removal_of_its_earlier_leaf() {
    let app = TestApp::spawn_unlimited().await;
    let (_, mut alice1, _, mut bob1, dm) = group_of_two(&app).await;
    make_due(&app, dm.conversation, bob1.device.device_id).await;
    assert!(
        removals::remove_from(&app.state, dm.conversation, bob1.device.device_id)
            .await
            .unwrap()
    );
    assert_eq!(pending_removals(&app, dm.conversation).await.len(), 1);

    let ack = bob1.join_externally(&dm).await;
    commit_ack(&ack);
    bob1.merge();
    assert!(pending_removals(&app, dm.conversation).await.is_empty());
    assert_eq!(
        after_creation(&app, dm.conversation).await,
        [(2, 3), (3, 2)],
        "no removal asked for the new leaf"
    );
    removals::sweep(&app.state).await.unwrap();
    assert!(pending_removals(&app, dm.conversation).await.is_empty());

    // Alice's device reads the proposal and the resync, then commits.
    let ServerPayload::ProposalEvent(proposal) = alice1.event().await else {
        panic!("expected the server's removal");
    };
    assert!(matches!(
        alice1.process(&dm, &proposal.message.unwrap().mls_message),
        Incoming::Proposal
    ));
    let ServerPayload::CommitEvent(resync) = alice1.event().await else {
        panic!("expected Bob's resync");
    };
    assert!(matches!(
        alice1.process(&dm, &resync.message.unwrap().mls_message),
        Incoming::Commit { .. }
    ));
    let update = alice1.self_update(&dm);
    let id = alice1.submit(&dm, 2, update, false).await;
    commit_ack(&alice1.answer(id).await);
}

/// A Welcome carries the sequence number of the commit that added its
/// device, live and sent again at the next connection alike. A device that
/// writes it as its cursor reads the sequence right after it: no gap, and
/// nothing it cannot process.
#[tokio::test]
#[ignore = "needs PostgreSQL, see the module documentation"]
async fn a_welcome_names_the_commit_that_added_its_device() {
    let app = TestApp::spawn_unlimited().await;
    let (alice, a1) = app.account_with_device("sc", false).await;
    let bob = app.register("sc", false).await;
    let dm = dm_between(&app, (&alice, &a1), &bob).await;
    let b1 = app.enrol(&bob).await;
    let b2 = app.enrol(&bob).await;
    upload(&app, &b1, 3).await;
    upload(&app, &b2, 3).await;
    let claimed = claim(&app, &a1, &bob, &dm.keys).await;
    assert_eq!(claimed.len(), 2);
    let mut a1 = Member::connect(&app, a1).await;
    let mut b1 = Member::connect(&app, b1).await;

    let creation = a1.create(&dm, &claimed);
    let id = a1.submit(&dm, 0, creation, false).await;
    let created = ack(&a1.answer(id).await);
    a1.merge();
    // Live, then sent again at the connection of a device that was away.
    assert_eq!(b1.join(&dm).await, created.seq);
    let mut b2 = Member::connect(&app, b2).await;
    assert_eq!(b2.join(&dm).await, created.seq);

    let text = a1.encrypt(b"after the creation");
    let id = a1.send_message(&dm, Uuid::new_v4(), text).await;
    let ServerPayload::SendMessageAck(sent) = a1.answer(id).await else {
        panic!("expected the message's acknowledgement");
    };
    for bob in [&mut b1, &mut b2] {
        let batch = bob.fetch(&dm, created.seq, 0).await;
        let first = batch.messages.first().unwrap();
        assert_eq!(first.seq, created.seq + 1, "no gap after the cursor");
        assert_eq!(first.seq, sent.seq);
        match bob.process(&dm, &first.mls_message) {
            Incoming::Application { content, .. } => {
                assert_eq!(content.expose(), b"after the creation");
            }
            other => panic!("{other:?}"),
        }
    }
}

/// Review of a19dd6d..a8b802d, minor 2: the record is looked for only once
/// the device may still act. A device revoked after its commit was
/// accepted sends it again: `UNAUTHENTICATED`, never the original
/// acknowledgement. (The gateway closes such a connection before a request
/// reaches delivery; this check, in the commit's transaction, covers a
/// revocation between the two.)
#[tokio::test]
#[ignore = "needs PostgreSQL, see the module documentation"]
async fn a_revoked_device_learns_nothing_from_its_commit_sent_again() {
    let app = TestApp::spawn_unlimited().await;
    let (alice, mut alice1, _, _bob1, dm) = group_of_two(&app).await;
    let update = alice1.self_update(&dm);
    let id = alice1.submit(&dm, 1, update.clone(), false).await;
    commit_ack(&alice1.answer(id).await);
    sqlx::query("UPDATE devices SET revoked_at = now() WHERE id = $1")
        .bind(alice1.device.device_id)
        .execute(&app.state.db)
        .await
        .unwrap();
    let session = tavern_server::session::Session {
        user_id: alice.user_id,
        device_id: alice1.device.device_id,
        is_admin: false,
    };
    let request = proto::SubmitCommit {
        conversation_id: dm.conversation.as_bytes().to_vec(),
        epoch: 1,
        mls_commit: update.commit,
        mls_welcome: update.welcome.unwrap_or_default(),
        mls_group_info: update.group_info,
        external: false,
    };
    let refused = tavern_server::delivery::submit_commit(&app.state, &session, request)
        .await
        .unwrap_err();
    assert_eq!(refused.code, proto::ErrorCode::Unauthenticated);
}

/// Review of a19dd6d..a8b802d, minor 5: migration 0019 gives each Welcome
/// stored before it the number of the commit that added its device, from
/// `conversation_devices`, and drops one whose device has no row there.
#[tokio::test]
#[ignore = "needs PostgreSQL, see the module documentation"]
async fn migration_0019_fills_the_welcomes_stored_before_it() {
    let url = common::fresh_database().await;
    let app = TestApp::spawn_on(&url, |_| {}).await;
    let (alice, a1) = app.account_with_device("mg", false).await;
    let bob = app.register("mg", false).await;
    let dm = dm_between(&app, (&alice, &a1), &bob).await;
    let b1 = app.enrol(&bob).await;
    let b2 = app.enrol(&bob).await;
    upload(&app, &b1, 3).await;
    let claimed = claim(&app, &a1, &bob, &dm.keys).await;
    let mut a1 = Member::connect(&app, a1).await;
    let creation = a1.create(&dm, &claimed);
    let id = a1.submit(&dm, 0, creation, false).await;
    let created = ack(&a1.answer(id).await);
    // A Welcome of a device the group never had (as a forged row would).
    sqlx::query(
        "INSERT INTO welcomes (conversation_id, recipient_device_id, payload, expires_at, \
             joined_seq) \
         SELECT conversation_id, $1, payload, expires_at, joined_seq FROM welcomes \
         WHERE recipient_device_id = $2",
    )
    .bind(b2.device_id)
    .bind(b1.device_id)
    .execute(&app.state.db)
    .await
    .unwrap();
    // Back to the schema before 0019, then 0019 itself.
    sqlx::raw_sql(
        "ALTER TABLE welcomes DROP CONSTRAINT welcomes_joined_seq_check; \
         ALTER TABLE welcomes DROP COLUMN joined_seq;",
    )
    .execute(&app.state.db)
    .await
    .unwrap();
    sqlx::raw_sql(include_str!("../migrations/0019_welcome_joined_seq.sql"))
        .execute(&app.state.db)
        .await
        .unwrap();
    let welcomes: Vec<(Uuid, i64)> =
        sqlx::query_as("SELECT recipient_device_id, joined_seq FROM welcomes ORDER BY created_at")
            .fetch_all(&app.state.db)
            .await
            .unwrap();
    assert_eq!(
        welcomes,
        [(b1.device_id, i64::try_from(created.seq).unwrap())]
    );
    app.state.db.close().await;
    common::drop_database(&url).await;
}
