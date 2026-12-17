// SPDX-License-Identifier: AGPL-3.0-or-later

//! Tests and measurements only (feature `test-faults`, never in a build
//! that ships): fills the local store of a test profile with a long DM, to
//! measure the window's memory with it open (manual check of task 12),
//! without sending anything through an instance.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use rusqlite::params;
use uuid::Uuid;

use crate::account::InstanceClient;
use crate::error::ClientError;
use crate::instance::InstanceUrl;
use crate::local::ProfileLock;
use crate::local::sync::{self as kept, Conversation, State};
use crate::store::KeychainStore;

/// Only a profile whose name ends so is ever filled: never a real one.
pub const TEST_PROFILE_SUFFIX: &str = "-test";

/// What was written.
#[derive(Debug)]
pub struct Filled {
    /// The conversation made, read only, outside any group.
    pub conversation: Uuid,
    /// The account's store directory.
    pub directory: PathBuf,
}

/// Fills the store of the account last signed in under `profile` (which
/// must end with [`TEST_PROFILE_SUFFIX`], its window closed) with a DM of
/// `count` messages with the other user of a DM it already has: a local
/// copy, read only and outside any group, so that the engine never reads
/// or sends anything there.
pub async fn fill_test_profile(
    local_data: &Path,
    keychain_service: &str,
    instance: &str,
    profile: &str,
    count: u32,
) -> Result<Filled, ClientError> {
    if !profile.ends_with(TEST_PROFILE_SUFFIX) || profile.len() == TEST_PROFILE_SUFFIX.len() {
        return Err(ClientError::Store(format!(
            "only a test profile is filled (a name ending with {TEST_PROFILE_SUFFIX})"
        )));
    }
    let lock = ProfileLock::acquire(local_data, Some(profile))
        .map_err(|error| ClientError::Store(format!("profile held: {error}")))?;
    let url = InstanceUrl::parse(instance)
        .map_err(|error| ClientError::Store(format!("instance: {error}")))?;
    let client = InstanceClient::new(
        url,
        Arc::new(KeychainStore::new(keychain_service)),
        Arc::new(lock),
    )?;
    let (store, directory, me, device) = client.open_last_store_offline().await?;
    let now_ms = u64::try_from(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |since| since.as_millis()),
    )
    .unwrap_or(u64::MAX);
    let conversation = Uuid::new_v4();
    store
        .transaction(move |transaction| {
            let peer = kept::conversations(transaction)?
                .iter()
                .find_map(|kept| kept::dm_peer(transaction, kept.id).transpose())
                .transpose()?
                .ok_or_else(|| {
                    crate::local::LocalStoreError::Database(
                        "no DM in this store: open one in the window first".to_owned(),
                    )
                })?;
            let mut row = Conversation::new(conversation, State::Outside, now_ms);
            row.read_only = true;
            row.cursor = u64::from(count);
            row.acked_seq = u64::from(count);
            kept::put_conversation(transaction, &row, now_ms)?;
            kept::put_dm_peer(transaction, conversation, peer)?;
            let peer_device = Uuid::new_v4();
            let first_ms = now_ms.saturating_sub(u64::from(count) * 60_000);
            for seq in 1..=u64::from(count) {
                let (user, sender) = if seq % 3 == 0 {
                    (me, device)
                } else {
                    (peer, peer_device)
                };
                let body = format!(
                    "Message {seq} of the measure: some words of an ordinary length, \
                     to fill a line or two of the view."
                );
                transaction
                    .execute(
                        "INSERT INTO messages (conversation_id, seq, sender_device_id, sent_at_ms, \
                             body, kind, sender_user) VALUES (?1, ?2, ?3, ?4, ?5, 1, ?6)",
                        params![
                            conversation.as_bytes().as_slice(),
                            i64::try_from(seq).unwrap_or(i64::MAX),
                            sender.as_bytes().as_slice(),
                            i64::try_from(first_ms + seq * 60_000).unwrap_or(i64::MAX),
                            body.as_bytes(),
                            user.as_bytes().as_slice(),
                        ],
                    )
                    .map_err(|error| crate::local::LocalStoreError::Database(error.to_string()))?;
            }
            Ok::<_, crate::local::LocalStoreError>(())
        })
        .await?;
    store.close();
    Ok(Filled {
        conversation,
        directory,
    })
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, reason = "tests panic on failure")]

    use super::*;

    /// A real profile, or none, is refused before anything is opened: the
    /// profile's lock is never even taken.
    #[tokio::test]
    async fn only_a_test_profile_is_filled() {
        let data = tempfile::tempdir().unwrap();
        for profile in ["", "alice-2", "test", "-test", "ram-test-x"] {
            let refused =
                fill_test_profile(data.path(), "unused", "http://localhost:8080", profile, 1)
                    .await
                    .unwrap_err();
            assert!(
                matches!(&refused, ClientError::Store(why) if why.contains("only a test profile")),
                "{profile}: {refused:?}"
            );
        }
        assert!(!data.path().join("profiles").exists());
    }
}
