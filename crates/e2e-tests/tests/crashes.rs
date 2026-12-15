// SPDX-License-Identifier: AGPL-3.0-or-later

//! The crash points of the sync engine (ADR 0019, task 10b, section "Crash
//! points"), against the real server: one test per row of the table. The
//! engine stops just after a durable write and before its effect
//! (`test-faults`), then another starts on the same store; the row of the
//! member's commit accepted and not merged is also a real `kill -9` of a
//! child process.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "tests panic on failure"
)]

use std::io::{BufRead as _, Write as _};
use std::sync::Arc;
use std::time::Duration;

use tavern_client_core::local::ProfileLock;
use tavern_client_core::{
    AlarmKind, ConversationState, CrashPoint, FaultCommit, InstanceClient, InstanceUrl,
    MemoryStore, MessageContent, SyncEngine,
};
use tavern_e2e_tests::Server;
use tavern_e2e_tests::messaging::{
    Person, Running, befriend, dm, person, sign_in, start, start_with, until,
};
use tavern_server::removals;
use uuid::Uuid;

const LIMIT: Duration = Duration::from_secs(120);

/// Alice and Bob, friends, both running.
async fn friends(server: &Server) -> (Person, Person, Running, Running) {
    let (alice, bob) = (person(server, "al").await, person(server, "bo").await);
    befriend(&alice, &bob).await;
    let (alice_sync, bob_sync) = (start(&alice).await, start(&bob).await);
    (alice, bob, alice_sync, bob_sync)
}

/// Their DM, created by Bob, joined by both, every commit merged.
async fn joined(server: &Server) -> (Person, Person, Running, Running, Uuid) {
    let (alice, bob, alice_sync, bob_sync) = friends(server).await;
    let conversation = dm(&bob_sync, &alice).await;
    alice_sync
        .reaches(conversation, ConversationState::Joined)
        .await;
    settled(&alice_sync, &bob_sync, conversation).await;
    (alice, bob, alice_sync, bob_sync, conversation)
}

/// Waits until each reads the other: every commit in flight merged.
async fn settled(alice: &Running, bob: &Running, conversation: Uuid) {
    let (ping, pong) = (
        format!("ping-{}", Uuid::new_v4()),
        format!("pong-{}", Uuid::new_v4()),
    );
    alice.sync.send_text(conversation, &ping).await.unwrap();
    bob.reads(conversation, &ping).await;
    bob.sync.send_text(conversation, &pong).await.unwrap();
    alice.reads(conversation, &pong).await;
}

/// Waits for the crash, then stops what is left of the engine and starts
/// another on the same store.
async fn crash_and_restart(person: &Person, running: Running) -> Running {
    tokio::time::timeout(LIMIT, running.sync.crashed())
        .await
        .expect("the engine got to its crash point");
    running.stop().await;
    start(person).await
}

fn count(texts: &[String], text: &str) -> usize {
    texts.iter().filter(|kept| *kept == text).count()
}

async fn outbox_empty(running: &Running, conversation: Uuid) -> bool {
    running
        .sync
        .conversation(conversation)
        .await
        .unwrap()
        .is_some_and(|view| view.outgoing.is_empty())
}

/// Row 1: a batch read, its cursor written, `AckMessages` never sent:
/// read again from the instance's acknowledgement, nothing twice.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL"]
async fn row_1_a_batch_read_and_not_acknowledged() {
    let server = Server::spawn().await;
    let (alice, _bob, alice_sync, bob_sync, conversation) = joined(&server).await;
    alice_sync.sync.crash_at(CrashPoint::BatchRead);
    bob_sync.sync.send_text(conversation, "one").await.unwrap();
    let alice_sync = crash_and_restart(&alice, alice_sync).await;
    alice_sync.reads(conversation, "one").await;
    settled(&alice_sync, &bob_sync, conversation).await;
    assert_eq!(count(&alice_sync.texts(conversation).await, "one"), 1);
    alice_sync.stop().await;
    bob_sync.stop().await;
}

/// Row 2: a Welcome written in the inbox, `AckWelcome` never sent: given
/// again, recognised, acknowledged, joined once.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL"]
async fn row_2_a_welcome_kept_and_not_acknowledged() {
    let server = Server::spawn().await;
    let (alice, _bob, alice_sync, bob_sync) = friends(&server).await;
    alice_sync.sync.crash_at(CrashPoint::WelcomeKept);
    let conversation = dm(&bob_sync, &alice).await;
    let alice_sync = crash_and_restart(&alice, alice_sync).await;
    alice_sync
        .reaches(conversation, ConversationState::Joined)
        .await;
    settled(&alice_sync, &bob_sync, conversation).await;
    // Acknowledged at the lowest priority, after the join: once.
    until("the Welcome acknowledged", LIMIT, || async {
        sqlx::query_scalar::<_, i64>(
            "SELECT count(*) FROM welcomes WHERE recipient_device_id = $1 AND acked_at IS NULL",
        )
        .bind(alice.device_id())
        .fetch_one(&server.state.db)
        .await
        .unwrap()
            == 0
    })
    .await;
    alice_sync.stop().await;
    bob_sync.stop().await;
}

/// Row 3: joined by a Welcome, the leaf's update not built: due at the
/// restart, made once.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL"]
async fn row_3_joined_by_a_welcome_before_the_update() {
    let server = Server::spawn().await;
    let (alice, _bob, alice_sync, bob_sync) = friends(&server).await;
    alice_sync.sync.crash_at(CrashPoint::WelcomeJoined);
    let conversation = dm(&bob_sync, &alice).await;
    let alice_sync = crash_and_restart(&alice, alice_sync).await;
    settled(&alice_sync, &bob_sync, conversation).await;
    let updates: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM messages WHERE conversation_id = $1 AND kind = 2 \
         AND sender_device_id = $2",
    )
    .bind(conversation)
    .bind(alice.device_id())
    .fetch_one(&server.state.db)
    .await
    .unwrap();
    assert_eq!(updates, 1, "her leaf updated once");
    alice_sync.stop().await;
    bob_sync.stop().await;
}

/// Rows 4 and 5: a message encrypted and kept, not sent; or accepted, its
/// acknowledgement not written: the same bytes and id sent at the restart,
/// read once by the peer, shown once.
async fn a_message_crashed_at(point: CrashPoint) {
    let server = Server::spawn().await;
    let (alice, _bob, alice_sync, bob_sync, conversation) = joined(&server).await;
    alice_sync.sync.crash_at(point);
    alice_sync
        .sync
        .send_text(conversation, "just once")
        .await
        .unwrap();
    let alice_sync = crash_and_restart(&alice, alice_sync).await;
    bob_sync.reads(conversation, "just once").await;
    until("sent", LIMIT, || async {
        outbox_empty(&alice_sync, conversation).await
    })
    .await;
    settled(&alice_sync, &bob_sync, conversation).await;
    assert_eq!(count(&bob_sync.texts(conversation).await, "just once"), 1);
    assert_eq!(count(&alice_sync.texts(conversation).await, "just once"), 1);
    alice_sync.stop().await;
    bob_sync.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL"]
async fn row_4_a_message_kept_and_not_sent() {
    a_message_crashed_at(CrashPoint::MessageKept).await;
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL"]
async fn row_5_a_message_accepted_and_not_written() {
    a_message_crashed_at(CrashPoint::MessageAccepted).await;
}

/// Rows 6 and 7: the group's first commit kept and not sent, or accepted
/// and not merged: sent again, the original acknowledgement given, merged;
/// one group, never a resync.
async fn a_creation_crashed_at(point: CrashPoint) {
    let server = Server::spawn().await;
    let (alice, bob, alice_sync, bob_sync) = friends(&server).await;
    alice_sync.sync.crash_at(point);
    let conversation = dm(&alice_sync, &bob).await;
    let alice_sync = crash_and_restart(&alice, alice_sync).await;
    alice_sync
        .reaches(conversation, ConversationState::Joined)
        .await;
    bob_sync
        .reaches(conversation, ConversationState::Joined)
        .await;
    settled(&alice_sync, &bob_sync, conversation).await;
    let creations: Vec<String> = alice_sync
        .sync
        .commits_sent()
        .into_iter()
        .filter(|sent| sent.kind == FaultCommit::Creation)
        .map(|sent| sent.outcome)
        .collect();
    assert_eq!(creations, ["accepted"]);
    assert!(
        alice_sync
            .sync
            .commits_sent()
            .iter()
            .all(|sent| sent.kind != FaultCommit::Resync)
    );
    let groups: i64 =
        sqlx::query_scalar("SELECT count(*) FROM mls_groups WHERE conversation_id = $1")
            .bind(conversation)
            .fetch_one(&server.state.db)
            .await
            .unwrap();
    assert_eq!(groups, 1);
    alice_sync.stop().await;
    bob_sync.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL"]
async fn row_6_a_creation_kept_and_not_sent() {
    a_creation_crashed_at(CrashPoint::CommitKept(FaultCommit::Creation)).await;
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL"]
async fn row_7_a_creation_accepted_and_not_merged() {
    a_creation_crashed_at(CrashPoint::CommitAccepted(FaultCommit::Creation)).await;
}

/// Rows 8 and 9: the creator's leaf update (a member's commit) kept and not
/// sent, or accepted and its acknowledgement lost: at the restart the
/// sequence is read first; the commit is sent again (the original
/// acknowledgement, or the real refusal), or found in the sequence by its
/// hash and merged there, never sent again.
async fn an_update_crashed_at(point: CrashPoint) -> Vec<tavern_client_core::CommitSent> {
    let server = Server::spawn().await;
    let (alice, bob, alice_sync, bob_sync) = friends(&server).await;
    alice_sync.sync.crash_at(point);
    let conversation = dm(&alice_sync, &bob).await;
    let alice_sync = crash_and_restart(&alice, alice_sync).await;
    bob_sync
        .reaches(conversation, ConversationState::Joined)
        .await;
    settled(&alice_sync, &bob_sync, conversation).await;
    let sent = alice_sync.sync.commits_sent();
    assert!(sent.iter().all(|commit| commit.kind != FaultCommit::Resync));
    let updates: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM messages WHERE conversation_id = $1 AND kind = 2 \
         AND sender_device_id = $2 AND seq > 1",
    )
    .bind(conversation)
    .bind(alice.device_id())
    .fetch_one(&server.state.db)
    .await
    .unwrap();
    assert_eq!(updates, 1, "her update stored once");
    alice_sync.stop().await;
    bob_sync.stop().await;
    sent
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL"]
async fn row_8_a_member_s_commit_kept_and_not_sent() {
    let sent = an_update_crashed_at(CrashPoint::CommitKept(FaultCommit::Member)).await;
    assert!(
        sent.iter()
            .any(|commit| commit.kind == FaultCommit::Member && commit.outcome == "accepted"),
        "{sent:?}"
    );
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL"]
async fn row_9_a_member_s_commit_accepted_its_answer_lost() {
    let sent = an_update_crashed_at(CrashPoint::CommitAccepted(FaultCommit::Member)).await;
    assert!(
        sent.iter().all(|commit| commit.kind != FaultCommit::Member),
        "found in the sequence, never sent again: {sent:?}"
    );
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

/// Row 11: an external commit to join (a new device of Bob's), kept and not
/// sent: sent again, the original acknowledgement or the real refusal; one
/// leaf, no report.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL"]
async fn row_11_a_join_kept_and_not_sent() {
    let server = Server::spawn().await;
    let (alice, bob, alice_sync, bob_sync, conversation) = joined(&server).await;
    let laptop = second_device(&server, &bob).await;
    let laptop_sync = start_with(&laptop, |sync: &SyncEngine| {
        sync.crash_at(CrashPoint::CommitKept(FaultCommit::Join));
    })
    .await;
    let laptop_sync = crash_and_restart(&laptop, laptop_sync).await;
    laptop_sync
        .reaches(conversation, ConversationState::Joined)
        .await;
    settled(&alice_sync, &laptop_sync, conversation).await;
    let leaves: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM conversation_devices \
         WHERE conversation_id = $1 AND device_id = $2 AND left_seq IS NULL",
    )
    .bind(conversation)
    .bind(laptop.device_id())
    .fetch_one(&server.state.db)
    .await
    .unwrap();
    assert_eq!(leaves, 1);
    assert!(
        laptop_sync
            .sync
            .commits_sent()
            .iter()
            .all(|commit| commit.kind == FaultCommit::Join || commit.kind == FaultCommit::Member)
    );
    let _ = alice;
    for running in [laptop_sync, alice_sync, bob_sync] {
        running.stop().await;
    }
}

/// The store of `person` lost: signed out, its file deleted, signed in
/// again (the same device, no state of its groups).
async fn reset_store(person: Person) -> Person {
    let path = person.client.local_store().path().to_owned();
    person.client.forget_session().unwrap();
    for suffix in ["", "-wal", "-shm"] {
        let file = std::path::PathBuf::from(format!("{}{suffix}", path.display()));
        if file.exists() {
            std::fs::remove_file(file).unwrap();
        }
    }
    let client = sign_in(&person.computer, &person.handle).await;
    Person { client, ..person }
}

/// Row 12: an external commit of resync accepted and not merged: sent
/// again, the original acknowledgement, merged; one leaf of the device, the
/// earlier one's removal settled.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL"]
async fn row_12_a_resync_accepted_and_not_merged() {
    let server = Server::spawn().await;
    let (alice, _bob, alice_sync, bob_sync, conversation) = joined(&server).await;
    alice_sync.stop().await;
    let alice = reset_store(alice).await;
    let alice_sync = start_with(&alice, |sync: &SyncEngine| {
        sync.crash_at(CrashPoint::CommitAccepted(FaultCommit::Resync));
    })
    .await;
    let alice_sync = crash_and_restart(&alice, alice_sync).await;
    alice_sync
        .reaches(conversation, ConversationState::Joined)
        .await;
    settled(&alice_sync, &bob_sync, conversation).await;
    let resyncs: Vec<String> = alice_sync
        .sync
        .commits_sent()
        .into_iter()
        .filter(|sent| sent.kind == FaultCommit::Resync)
        .map(|sent| sent.outcome)
        .collect();
    assert_eq!(resyncs, ["accepted"], "sent again, the original answer");
    let pending: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM pending_removals WHERE conversation_id = $1 AND device_id = $2",
    )
    .bind(conversation)
    .bind(alice.device_id())
    .fetch_one(&server.state.db)
    .await
    .unwrap();
    assert_eq!(pending, 0, "no removal of hers left pending");
    alice_sync.stop().await;
    bob_sync.stop().await;
}

/// Row 13: a report marked to send, `ReportUnjoinable` never sent: sent at
/// the restart, once; the instance removes the device's leaf and it joins
/// again when told.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL"]
async fn row_13_a_report_marked_and_not_sent() {
    let server = Server::spawn().await;
    let (alice, _bob, alice_sync, bob_sync, conversation) = joined(&server).await;
    alice_sync.stop().await;
    let alice = reset_store(alice).await;
    let alice_sync = start_with(&alice, |sync: &SyncEngine| {
        sync.corrupt_next_external_commit();
        sync.crash_at(CrashPoint::ReportMarked);
    })
    .await;
    let alice_sync = crash_and_restart(&alice, alice_sync).await;
    alice_sync
        .reaches(conversation, ConversationState::Joined)
        .await;
    let proposals: i64 =
        sqlx::query_scalar("SELECT count(*) FROM messages WHERE conversation_id = $1 AND kind = 3")
            .bind(conversation)
            .fetch_one(&server.state.db)
            .await
            .unwrap();
    assert_eq!(proposals, 1, "one report, one removal of her earlier leaf");
    settled(&alice_sync, &bob_sync, conversation).await;
    alice_sync.stop().await;
    bob_sync.stop().await;
}

// --- Row 10: a real `kill -9` -------------------------------------------------

/// The environment variable that makes [`child`] play its part.
const CHILD: &str = "TAVERN_E2E_CRASH_CHILD";

/// What the child needs: where the server is, where Alice's computer keeps
/// its data, and its secrets, one `key=hex` per line.
fn child_config(addr: std::net::SocketAddr, data: &std::path::Path, store: &MemoryStore) -> String {
    let mut config = format!("{addr}\n{}\n", data.display());
    for (key, value) in store.entries() {
        let hex: String = value.iter().map(|byte| format!("{byte:02x}")).collect();
        config.push_str(&format!("{key}={hex}\n"));
    }
    config
}

fn parse_config(config: &str) -> (String, std::path::PathBuf, Vec<(String, Vec<u8>)>) {
    let mut lines = config.lines();
    let addr = lines.next().unwrap().to_owned();
    let data = std::path::PathBuf::from(lines.next().unwrap());
    let entries = lines
        .filter(|line| !line.is_empty())
        .map(|line| {
            let (key, hex) = line.split_once('=').unwrap();
            let bytes = (0..hex.len())
                .step_by(2)
                .map(|at| u8::from_str_radix(&hex[at..at + 2], 16).unwrap())
                .collect();
            (key.to_owned(), bytes)
        })
        .collect();
    (addr, data, entries)
}

/// The child process's part (nothing without [`CHILD`]): Alice signed in
/// again from her secrets, joins by her Welcome, builds her update and
/// waits before sending it; told to go on, she sends it, and stops at once
/// when it is accepted, before writing its number. The parent then kills
/// the process.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL"]
async fn child() {
    let Ok(path) = std::env::var(CHILD) else {
        return;
    };
    let (addr, data, entries) = parse_config(&std::fs::read_to_string(path).unwrap());
    let store = Arc::new(MemoryStore::from_entries(entries));
    let url = InstanceUrl::parse(&format!("http://{addr}")).unwrap();
    let lock = Arc::new(ProfileLock::acquire(&data, None).unwrap());
    let computer = InstanceClient::new(url, store, lock).unwrap();
    let client = computer.resume().await.unwrap().unwrap().client;
    let (sync, mut events) = client.start_sync().await.unwrap();
    sync.pause_at(CrashPoint::CommitKept(FaultCommit::Member));
    tokio::spawn(async move { while events.recv().await.is_some() {} });
    tokio::time::timeout(LIMIT, sync.crashed()).await.unwrap();
    writeln!(std::io::stdout(), "CHILD PAUSED").unwrap();
    std::io::stdout().flush().unwrap();
    let mut go = String::new();
    tokio::task::spawn_blocking(move || std::io::stdin().read_line(&mut go))
        .await
        .unwrap()
        .unwrap();
    sync.crash_at(CrashPoint::CommitAccepted(FaultCommit::Member));
    sync.resume();
    tokio::time::timeout(LIMIT, async {
        while sync.crashed().await != CrashPoint::CommitAccepted(FaultCommit::Member) {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();
    writeln!(std::io::stdout(), "CHILD CRASHED").unwrap();
    std::io::stdout().flush().unwrap();
    // Killed here.
    std::future::pending::<()>().await;
}

/// Row 10, a real `kill -9`: Alice's update (a member's commit) built at
/// epoch e, Bob's message sequenced (n - 1) at that epoch, then her commit
/// accepted (n), and the process killed before it wrote the number. At the
/// restart she reads Bob's message, then her own commit, found by its hash,
/// and merges it there: n - 1 read, then n merged; nothing sent twice.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL"]
async fn row_10_killed_after_a_member_s_commit_accepted() {
    let server = Server::spawn().await;
    let (alice, _bob, alice_sync, bob_sync) = friends(&server).await;
    // Alice away: Bob creates the DM and updates his leaf.
    alice_sync.stop().await;
    let conversation = dm(&bob_sync, &alice).await;
    until("Bob's update", LIMIT, || async {
        bob_sync
            .sync
            .commits_sent()
            .iter()
            .any(|sent| sent.kind == FaultCommit::Member && sent.outcome == "accepted")
    })
    .await;
    // Alice's computer handed to the child process.
    let data = server.local_data(&alice.store);
    let config = child_config(server.addr, &data, &alice.store);
    let handle = alice.handle.clone();
    let device = alice.device_id();
    let entries = alice.store.entries();
    server.release(&alice.store, None);
    drop(alice);
    let config_file = tempfile::NamedTempFile::new().unwrap();
    std::fs::write(config_file.path(), config).unwrap();
    let mut child = std::process::Command::new(std::env::current_exe().unwrap())
        .args([
            "--ignored",
            "--exact",
            "child",
            "--nocapture",
            "--test-threads=1",
        ])
        .env(CHILD, config_file.path())
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    let mut lines = std::io::BufReader::new(child.stdout.take().unwrap()).lines();
    let mut stdin = child.stdin.take().unwrap();
    let next = move |lines: &mut std::io::Lines<std::io::BufReader<std::process::ChildStdout>>,
                     marker: &'static str| {
        for line in lines.by_ref() {
            if line.unwrap().contains(marker) {
                return;
            }
        }
        panic!("the child ended before {marker}");
    };
    let mut lines = tokio::task::spawn_blocking(move || {
        next(&mut lines, "CHILD PAUSED");
        lines
    })
    .await
    .unwrap();
    // Her update kept, not sent: Bob's message comes first (n - 1).
    let last = || async {
        sqlx::query_scalar::<_, i64>("SELECT last_seq FROM conversations WHERE id = $1")
            .bind(conversation)
            .fetch_one(&server.state.db)
            .await
            .unwrap()
    };
    let before = last().await;
    bob_sync
        .sync
        .send_text(conversation, "before her commit")
        .await
        .unwrap();
    until("Bob's message sequenced", LIMIT, || async {
        last().await > before
    })
    .await;
    writeln!(stdin, "GO").unwrap();
    stdin.flush().unwrap();
    tokio::task::spawn_blocking(move || next(&mut lines, "CHILD CRASHED"))
        .await
        .unwrap();
    child.kill().unwrap();
    child.wait().unwrap();
    let commit_seq = last().await;

    // Alice's computer again, here, on what the killed process left.
    let store = Arc::new(MemoryStore::from_entries(entries));
    let computer = server.computer_in(&store, &data);
    let client = computer.resume().await.unwrap().unwrap().client;
    assert_eq!(client.device_id(), device);
    let alice = Person {
        client,
        handle,
        store,
        computer,
    };
    let alice_sync = start(&alice).await;
    alice_sync.reads(conversation, "before her commit").await;
    settled(&alice_sync, &bob_sync, conversation).await;
    assert!(
        alice_sync
            .sync
            .commits_sent()
            .iter()
            .all(|sent| sent.kind != FaultCommit::Member),
        "merged where the sequence has it, never sent again"
    );
    let rows = alice_sync
        .sync
        .messages(conversation, None, 100)
        .await
        .unwrap();
    assert!(rows.iter().all(|row| !matches!(
        row.content,
        tavern_client_core::MessageContent::Gap { .. }
            | tavern_client_core::MessageContent::Unreadable
    )));
    let stored: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM messages WHERE conversation_id = $1 AND kind = 2 \
         AND sender_device_id = $2",
    )
    .bind(conversation)
    .bind(device)
    .fetch_one(&server.state.db)
    .await
    .unwrap();
    assert_eq!(stored, 1, "her update, once, at {commit_seq}");
    alice_sync.stop().await;
    bob_sync.stop().await;
}

// --- Task 10c: a recreation ----------------------------------------------------

/// Makes the group of `conversation` dead on the server: every leaf near
/// the end of its KeyPackage's lifetime, never updated as the server sees
/// it, all removed, none left to commit.
async fn kill_group(server: &Server, conversation: Uuid) {
    sqlx::query(
        "UPDATE conversation_devices SET leaf_expires_at = now() WHERE conversation_id = $1",
    )
    .bind(conversation)
    .execute(&server.state.db)
    .await
    .unwrap();
    removals::check(&server.state, conversation).await.unwrap();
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

/// The generation lines of `conversation` on `running`'s device.
async fn generation_lines(running: &Running, conversation: Uuid) -> usize {
    running
        .sync
        .messages(conversation, None, 10_000)
        .await
        .unwrap()
        .iter()
        .filter(|row| matches!(row.content, MessageContent::Generation { .. }))
        .count()
}

/// After a recreation crashed and Alice's engine started again: her
/// recreation sent again as the same bytes and accepted once (its
/// original acknowledgement when it was accepted before), the generation
/// held, one line; Bob, back, joins by its Welcome; messages go on.
async fn recreated_once(
    server: &Server,
    bob: &Person,
    alice_sync: &Running,
    conversation: Uuid,
) -> Running {
    until("recreated", LIMIT, || async {
        groups_at(server, conversation, 1).await == 1
    })
    .await;
    alice_sync
        .reaches(conversation, ConversationState::Joined)
        .await;
    let creations: Vec<String> = alice_sync
        .sync
        .commits_sent()
        .into_iter()
        .filter(|sent| sent.kind == FaultCommit::Creation)
        .map(|sent| sent.outcome)
        .collect();
    assert_eq!(creations, ["accepted"], "the same bytes, once");
    assert_eq!(generation_lines(alice_sync, conversation).await, 1);
    let bob_sync = start(bob).await;
    bob_sync
        .reaches(conversation, ConversationState::Joined)
        .await;
    settled(alice_sync, &bob_sync, conversation).await;
    assert_eq!(
        groups_at(server, conversation, 1).await,
        1,
        "one recreation"
    );
    bob_sync
}

/// Plan v2 of 10c, section 7: a recreation kept (the old group deleted),
/// not sent. At the restart the same bytes are sent, accepted once; no
/// claim again.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL"]
async fn row_14_a_recreation_kept_and_not_sent() {
    let server = Server::spawn().await;
    let (alice, bob, alice_sync, bob_sync, conversation) = joined(&server).await;
    // Bob away: Alice alone recreates.
    bob_sync.stop().await;
    alice_sync
        .sync
        .crash_at(CrashPoint::CommitKept(FaultCommit::Creation));
    kill_group(&server, conversation).await;
    let alice_sync = crash_and_restart(&alice, alice_sync).await;
    let bob_sync = recreated_once(&server, &bob, &alice_sync, conversation).await;
    alice_sync.stop().await;
    bob_sync.stop().await;
}

/// The environment variable that makes [`child_recreation`] play its part.
const CHILD_RECREATION: &str = "TAVERN_E2E_CRASH_CHILD_RECREATION";

/// The child process's part (nothing without [`CHILD_RECREATION`]): Alice
/// signed in again from her secrets; once connected, she says so; her
/// recreation of the dead group accepted, she stops before writing its
/// acknowledgement. The parent then kills the process.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL"]
async fn child_recreation() {
    let Ok(path) = std::env::var(CHILD_RECREATION) else {
        return;
    };
    let (addr, data, entries) = parse_config(&std::fs::read_to_string(path).unwrap());
    let store = Arc::new(MemoryStore::from_entries(entries));
    let url = InstanceUrl::parse(&format!("http://{addr}")).unwrap();
    let lock = Arc::new(ProfileLock::acquire(&data, None).unwrap());
    let computer = InstanceClient::new(url, store, lock).unwrap();
    let client = computer.resume().await.unwrap().unwrap().client;
    let (sync, mut events) = client.start_sync().await.unwrap();
    sync.crash_at(CrashPoint::CommitAccepted(FaultCommit::Creation));
    tokio::spawn(async move { while events.recv().await.is_some() {} });
    tokio::time::timeout(LIMIT, async {
        while !sync.gateway().is_connected() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();
    writeln!(std::io::stdout(), "CHILD CONNECTED").unwrap();
    std::io::stdout().flush().unwrap();
    tokio::time::timeout(LIMIT, async {
        while sync.crashed().await != CrashPoint::CommitAccepted(FaultCommit::Creation) {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();
    writeln!(std::io::stdout(), "CHILD CRASHED").unwrap();
    std::io::stdout().flush().unwrap();
    // Killed here.
    std::future::pending::<()>().await;
}

/// Plan v2 of 10c, section 7, a real `kill -9`: Alice's recreation of the
/// dead group accepted, the process killed before it wrote the
/// acknowledgement. At the restart the same bytes get the original
/// acknowledgement: merged, one recreation, one line.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL"]
async fn row_15_killed_after_a_recreation_accepted() {
    let server = Server::spawn().await;
    let (alice, bob, alice_sync, bob_sync, conversation) = joined(&server).await;
    bob_sync.stop().await;
    alice_sync.stop().await;
    // Alice's computer handed to the child process.
    let data = server.local_data(&alice.store);
    let config = child_config(server.addr, &data, &alice.store);
    let handle = alice.handle.clone();
    let entries = alice.store.entries();
    server.release(&alice.store, None);
    drop(alice);
    let config_file = tempfile::NamedTempFile::new().unwrap();
    std::fs::write(config_file.path(), config).unwrap();
    let mut child = std::process::Command::new(std::env::current_exe().unwrap())
        .args([
            "--ignored",
            "--exact",
            "child_recreation",
            "--nocapture",
            "--test-threads=1",
        ])
        .env(CHILD_RECREATION, config_file.path())
        .stdout(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    let mut lines = std::io::BufReader::new(child.stdout.take().unwrap()).lines();
    let next = move |lines: &mut std::io::Lines<std::io::BufReader<std::process::ChildStdout>>,
                     marker: &'static str| {
        for line in lines.by_ref() {
            if line.unwrap().contains(marker) {
                return;
            }
        }
        panic!("the child ended before {marker}");
    };
    let mut lines = tokio::task::spawn_blocking(move || {
        next(&mut lines, "CHILD CONNECTED");
        lines
    })
    .await
    .unwrap();
    kill_group(&server, conversation).await;
    tokio::task::spawn_blocking(move || next(&mut lines, "CHILD CRASHED"))
        .await
        .unwrap();
    child.kill().unwrap();
    child.wait().unwrap();
    assert_eq!(groups_at(&server, conversation, 1).await, 1, "accepted");

    // Alice's computer again, here, on what the killed process left.
    let store = Arc::new(MemoryStore::from_entries(entries));
    let computer = server.computer_in(&store, &data);
    let client = computer.resume().await.unwrap().unwrap().client;
    let alice = Person {
        client,
        handle,
        store,
        computer,
    };
    let alice_sync = start(&alice).await;
    let bob_sync = recreated_once(&server, &bob, &alice_sync, conversation).await;
    alice_sync.stop().await;
    bob_sync.stop().await;
}

// --- Task 11: the pinned key kept, a real `kill -9` ---------------------------------

const CHILD_KEEP: &str = "TAVERN_E2E_CRASH_CHILD_KEEP";

/// The child process's part (nothing without [`CHILD_KEEP`]): Alice signed
/// in again from her secrets, her DM in its alarm; she keeps Bob's pinned
/// key, and stops once the decision is written, before reading the list.
/// The parent then kills the process.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL"]
async fn child_keep() {
    let Ok(path) = std::env::var(CHILD_KEEP) else {
        return;
    };
    let config = std::fs::read_to_string(path).unwrap();
    let (ids, config) = config.split_once('\n').unwrap();
    let (conversation, bob) = ids.split_once(',').unwrap();
    let (conversation, bob) = (
        Uuid::parse_str(conversation).unwrap(),
        Uuid::parse_str(bob).unwrap(),
    );
    let (addr, data, entries) = parse_config(config);
    let store = Arc::new(MemoryStore::from_entries(entries));
    let url = InstanceUrl::parse(&format!("http://{addr}")).unwrap();
    let lock = Arc::new(ProfileLock::acquire(&data, None).unwrap());
    let computer = InstanceClient::new(url, store, lock).unwrap();
    let client = computer.resume().await.unwrap().unwrap().client;
    let (sync, mut events) = client.start_sync().await.unwrap();
    tokio::spawn(async move { while events.recv().await.is_some() {} });
    tokio::time::timeout(LIMIT, async {
        while sync
            .conversation(conversation)
            .await
            .unwrap()
            .is_none_or(|view| view.state != ConversationState::BrokenByAlarm)
        {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();
    sync.crash_at(CrashPoint::Decided);
    sync.keep_pinned_key(conversation, bob, AlarmKind::IdentityChanged)
        .await
        .unwrap();
    tokio::time::timeout(LIMIT, async {
        while sync.crashed().await != CrashPoint::Decided {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();
    writeln!(std::io::stdout(), "CHILD CRASHED").unwrap();
    std::io::stdout().flush().unwrap();
    // Killed here.
    std::future::pending::<()>().await;
}

/// Task 11, section 7, a real `kill -9`: the instance serves another key
/// for Bob, Alice's DM in its alarm; she keeps the pinned key, the process
/// killed once the decision is written, before the list is read. Bob's
/// pinned key served again, at the restart the pass makes the recreation
/// with the pinned keys, once; no new alarm; Bob joins, messages go on.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL"]
async fn row_16_killed_after_the_pinned_key_kept() {
    let server = Server::spawn().await;
    let (alice, bob, alice_sync, bob_sync, conversation) = joined(&server).await;
    alice_sync.stop().await;
    let trusted: Vec<u8> = sqlx::query_scalar("SELECT identity_key FROM users WHERE id = $1")
        .bind(bob.user_id())
        .fetch_one(&server.state.db)
        .await
        .unwrap();
    let serve = |key: Vec<u8>| {
        let db = server.state.db.clone();
        let bob = bob.user_id();
        async move {
            sqlx::query("UPDATE users SET identity_key = $2 WHERE id = $1")
                .bind(bob)
                .bind(key)
                .execute(&db)
                .await
                .unwrap();
        }
    };
    serve(
        tavern_crypto::identity::AccountRootSecret::generate()
            .identity_key()
            .unwrap()
            .public()
            .to_bytes()
            .to_vec(),
    )
    .await;
    let alice_sync = start(&alice).await;
    alice_sync
        .reaches(conversation, ConversationState::BrokenByAlarm)
        .await;
    alice_sync.stop().await;
    // Alice's computer handed to the child process.
    let data = server.local_data(&alice.store);
    let config = format!(
        "{conversation},{}\n{}",
        bob.user_id(),
        child_config(server.addr, &data, &alice.store)
    );
    let handle = alice.handle.clone();
    let entries = alice.store.entries();
    server.release(&alice.store, None);
    drop(alice);
    let config_file = tempfile::NamedTempFile::new().unwrap();
    std::fs::write(config_file.path(), config).unwrap();
    let mut child = std::process::Command::new(std::env::current_exe().unwrap())
        .args([
            "--ignored",
            "--exact",
            "child_keep",
            "--nocapture",
            "--test-threads=1",
        ])
        .env(CHILD_KEEP, config_file.path())
        .stdout(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    let mut lines = std::io::BufReader::new(child.stdout.take().unwrap()).lines();
    tokio::task::spawn_blocking(move || {
        for line in lines.by_ref() {
            if line.unwrap().contains("CHILD CRASHED") {
                return;
            }
        }
        panic!("the child ended before CHILD CRASHED");
    })
    .await
    .unwrap();
    child.kill().unwrap();
    child.wait().unwrap();
    assert_eq!(groups_at(&server, conversation, 1).await, 0, "nothing sent");

    // Bob's pinned key served again; Alice's computer again, here.
    serve(trusted).await;
    let store = Arc::new(MemoryStore::from_entries(entries));
    let computer = server.computer_in(&store, &data);
    let client = computer.resume().await.unwrap().unwrap().client;
    let alice = Person {
        client,
        handle,
        store,
        computer,
    };
    let alice_sync = start(&alice).await;
    until("recreated", LIMIT, || async {
        groups_at(&server, conversation, 1).await == 1
    })
    .await;
    alice_sync
        .reaches(conversation, ConversationState::Joined)
        .await;
    settled(&alice_sync, &bob_sync, conversation).await;
    let creations: Vec<String> = alice_sync
        .sync
        .commits_sent()
        .into_iter()
        .filter(|sent| sent.kind == FaultCommit::Creation)
        .map(|sent| sent.outcome)
        .collect();
    assert_eq!(creations, ["accepted"], "once");
    let alarms = alice_sync.sync.alarms(conversation).await.unwrap();
    assert_eq!(alarms.len(), 1, "no new alarm");
    assert!(alarms[0].lifted);
    alice_sync.stop().await;
    bob_sync.stop().await;
}
