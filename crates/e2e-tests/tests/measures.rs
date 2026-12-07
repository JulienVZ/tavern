// SPDX-License-Identifier: AGPL-3.0-or-later

//! The memory of a client at rest with its sync engine running (ADR 0019,
//! task 10b, commit 6b; bounded, authorised by the maintainer): a child
//! process signs in, starts the engine, joins its DM and stays idle; the
//! parent reads its resident memory. The client core only: no window, no
//! webview.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "tests panic on failure"
)]

use std::io::{BufRead as _, Write as _};
use std::sync::Arc;
use std::time::Duration;

use tavern_client_core::local::ProfileLock;
use tavern_client_core::{ConversationState, InstanceClient, InstanceUrl, MemoryStore};
use tavern_e2e_tests::Server;
use tavern_e2e_tests::messaging::{befriend, dm, person, start, until};

/// The environment variable that makes [`idle_child`] play its part.
const CHILD: &str = "TAVERN_E2E_IDLE_CHILD";

/// The child's part (nothing without [`CHILD`]): signed in again from the
/// secrets it is given, its engine started, its DM joined, then idle.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL"]
async fn idle_child() {
    let Ok(path) = std::env::var(CHILD) else {
        return;
    };
    let config = std::fs::read_to_string(path).unwrap();
    let mut lines = config.lines();
    let addr = lines.next().unwrap().to_owned();
    let data = std::path::PathBuf::from(lines.next().unwrap());
    let conversation: uuid::Uuid = lines.next().unwrap().parse().unwrap();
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
    let store = Arc::new(MemoryStore::from_entries(entries));
    let url = InstanceUrl::parse(&format!("http://{addr}")).unwrap();
    let lock = Arc::new(ProfileLock::acquire(&data, None).unwrap());
    let computer = InstanceClient::new(url, store, lock).unwrap();
    let client = computer.resume().await.unwrap().unwrap().client;
    let (sync, mut events) = client.start_sync().await.unwrap();
    tokio::spawn(async move { while events.recv().await.is_some() {} });
    until("joined", Duration::from_secs(120), || async {
        sync.conversation(conversation)
            .await
            .unwrap()
            .is_some_and(|view| view.state == ConversationState::Joined)
    })
    .await;
    writeln!(std::io::stdout(), "CHILD READY").unwrap();
    std::io::stdout().flush().unwrap();
    std::future::pending::<()>().await;
}

/// The resident memory of `pid`, in kilobytes.
fn resident_kb(pid: u32) -> u64 {
    let output = std::process::Command::new("ps")
        .args(["-o", "rss=", "-p", &pid.to_string()])
        .output()
        .unwrap();
    String::from_utf8(output.stdout)
        .unwrap()
        .trim()
        .parse()
        .unwrap()
}

/// Alice's computer handed to a child process, which signs in, starts its
/// engine and waits in its DM: the child, once ready.
async fn idle_alice(
    server: &Server,
    alice: tavern_e2e_tests::messaging::Person,
    conversation: uuid::Uuid,
) -> (std::process::Child, tempfile::NamedTempFile) {
    let data = server.local_data(&alice.store);
    let mut config = format!("{}\n{}\n{conversation}\n", server.addr, data.display());
    for (key, value) in alice.store.entries() {
        let hex: String = value.iter().map(|byte| format!("{byte:02x}")).collect();
        config.push_str(&format!("{key}={hex}\n"));
    }
    server.release(&alice.store, None);
    drop(alice);
    let config_file = tempfile::NamedTempFile::new().unwrap();
    std::fs::write(config_file.path(), config).unwrap();
    let mut child = std::process::Command::new(std::env::current_exe().unwrap())
        .args([
            "--ignored",
            "--exact",
            "idle_child",
            "--nocapture",
            "--test-threads=1",
        ])
        .env(CHILD, config_file.path())
        .stdout(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    let stdout = child.stdout.take().unwrap();
    tokio::task::spawn_blocking(move || {
        for line in std::io::BufReader::new(stdout).lines() {
            if line.unwrap().contains("CHILD READY") {
                return;
            }
        }
        panic!("the child ended before it was ready");
    })
    .await
    .unwrap();
    (child, config_file)
}

/// Final review of 10b, minor 4: the resident memory of the client core
/// while its engine takes a replay of 500 Welcomes (each written, then
/// acknowledged at the pace): its highest.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL"]
async fn the_memory_during_a_replay_of_welcomes() {
    let server = Server::spawn().await;
    let (alice, bob) = (person(&server, "al").await, person(&server, "bo").await);
    befriend(&alice, &bob).await;
    let (alice_sync, bob_sync) = (start(&alice).await, start(&bob).await);
    let conversation = dm(&bob_sync, &alice).await;
    alice_sync
        .reaches(conversation, ConversationState::Joined)
        .await;
    alice_sync.stop().await;
    let device = alice.device_id();
    sqlx::query(
        "WITH made AS ( \
             INSERT INTO conversations (kind) SELECT 'dm' FROM generate_series(1, 500) \
             RETURNING id) \
         INSERT INTO welcomes (conversation_id, recipient_device_id, payload, expires_at, joined_seq) \
         SELECT id, $1, '\\x42424242'::bytea, now() + interval '30 days', 1 FROM made",
    )
    .bind(device)
    .execute(&server.state.db)
    .await
    .unwrap();
    let (mut child, _config) = idle_alice(&server, alice, conversation).await;
    let started = std::time::Instant::now();
    let mut highest = 0;
    loop {
        highest = highest.max(resident_kb(child.id()));
        let left: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM welcomes WHERE recipient_device_id = $1 AND acked_at IS NULL",
        )
        .bind(device)
        .fetch_one(&server.state.db)
        .await
        .unwrap();
        if left == 0 || started.elapsed() > Duration::from_secs(600) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
    child.kill().unwrap();
    child.wait().unwrap();
    writeln!(
        std::io::stdout(),
        "MEASURE replay_of_500_welcomes resident_mb_highest={:.1} in_s={:.0} ({} build)",
        highest as f64 / 1024.0,
        started.elapsed().as_secs_f64(),
        if cfg!(debug_assertions) {
            "debug"
        } else {
            "release"
        }
    )
    .unwrap();
    bob_sync.stop().await;
}

/// A client at rest, its engine connected and its DM joined: its resident
/// memory after a minute idle (the budget of the whole client, window
/// included, is 150 MB at rest).
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL"]
async fn the_memory_at_rest_with_the_engine() {
    let server = Server::spawn().await;
    let (alice, bob) = (person(&server, "al").await, person(&server, "bo").await);
    befriend(&alice, &bob).await;
    let (alice_sync, bob_sync) = (start(&alice).await, start(&bob).await);
    let conversation = dm(&bob_sync, &alice).await;
    alice_sync
        .reaches(conversation, ConversationState::Joined)
        .await;
    alice_sync.stop().await;

    let (mut child, _config) = idle_alice(&server, alice, conversation).await;
    tokio::time::sleep(Duration::from_secs(60)).await;
    let mut samples = Vec::new();
    for _ in 0..10 {
        samples.push(resident_kb(child.id()));
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
    child.kill().unwrap();
    child.wait().unwrap();
    samples.sort_unstable();
    writeln!(
        std::io::stdout(),
        "MEASURE resident_mb median={:.1} max={:.1} (client core and engine, {} build)",
        samples[5] as f64 / 1024.0,
        samples[9] as f64 / 1024.0,
        if cfg!(debug_assertions) {
            "debug"
        } else {
            "release"
        }
    )
    .unwrap();
    bob_sync.stop().await;
}
