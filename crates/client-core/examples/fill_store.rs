// SPDX-License-Identifier: AGPL-3.0-or-later

//! Fills the local store of a test profile with a DM of 5,000 messages, to
//! measure the window's memory with it open (manual check of task 12).
//! Never a real profile: its name must end with `-test`. Nothing is sent
//! to the instance. The profile's window must be closed.
//!
//! ```sh
//! cargo run --package tavern-client-core --features test-faults \
//!   --example fill_store -- http://localhost:8080 ram-test [5000]
//! ```

#![allow(clippy::print_stdout, reason = "a tool run by hand")]

use std::path::PathBuf;

use anyhow::{Context, anyhow, bail};

/// The application's identifier: its keychain entries and data directory.
const IDENTIFIER: &str = "io.github.julienvz.tavern";

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let mut args = std::env::args().skip(1);
    let (Some(instance), Some(profile)) = (args.next(), args.next()) else {
        bail!("usage: fill_store <instance URL> <profile ending with -test> [count]");
    };
    let count = match args.next() {
        Some(count) => count.parse().context("count")?,
        None => 5_000,
    };
    let filled = tavern_client_core::measure::fill_test_profile(
        &local_data()?,
        IDENTIFIER,
        &instance,
        &profile,
        count,
    )
    .await
    .map_err(|error| match error {
        // Its own reasons, not the keychain's.
        tavern_client_core::ClientError::Store(why) => anyhow!(why),
        other => anyhow!(other),
    })?;
    println!(
        "{count} messages written in conversation {} of {}",
        filled.conversation,
        filled.directory.display()
    );
    Ok(())
}

/// Where Tauri keeps the application's local data on this system.
fn local_data() -> anyhow::Result<PathBuf> {
    if let Some(dir) = std::env::var_os("TAVERN_LOCAL_DATA") {
        return Ok(PathBuf::from(dir));
    }
    let home = std::env::var_os("HOME").context("HOME")?;
    if cfg!(target_os = "macos") {
        Ok(PathBuf::from(home)
            .join("Library/Application Support")
            .join(IDENTIFIER))
    } else if cfg!(target_os = "linux") {
        Ok(PathBuf::from(home).join(".local/share").join(IDENTIFIER))
    } else {
        bail!("set TAVERN_LOCAL_DATA to the application's local data directory")
    }
}
