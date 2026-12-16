// SPDX-License-Identifier: AGPL-3.0-or-later

//! What the messaging screens read and do through the engine (task 12):
//! a conversation and a window of its rows in one transaction, the list of
//! conversations with their unread counts, the read cursor, and the user's
//! actions on the messages of the outbox, handed to the conversation's actor
//! like any other input.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use tavern_crypto::mls::Provider;
use tavern_crypto::mls::group::Group;
use tokio::sync::oneshot;
use uuid::Uuid;

use super::{Engine, Failure, Input, Instance, Shared, SyncEvent, identity, lock};
use crate::error::MessageRefusal;
use crate::local::LocalStoreError;
use crate::local::mls::SqlStorage;
use crate::local::sync::{
    self as kept, AlarmCause, Conversation, MessageRow, OutboxEntry, OutboxFailure, OutboxStatus,
    Page, State, UserName,
};

/// The largest text a message holds, in UTF-8 bytes: what the padding of
/// its content takes (ADR 0019, section 8).
pub(crate) const MAX_TEXT_BYTES: usize = tavern_crypto::mls::padding::MAX_CONTENT;

/// Whether `text` fits in a message, counted in UTF-8 bytes.
pub(crate) fn text_fits(text: &str) -> bool {
    text.len() <= MAX_TEXT_BYTES
}

/// A conversation as this device keeps it, read in one transaction with
/// what its screen shows beside it.
#[derive(Debug, Clone)]
pub(crate) struct Kept {
    pub(crate) conversation: Conversation,
    pub(crate) outbox: Vec<OutboxEntry>,
    pub(crate) continued_by: Option<Uuid>,
    /// The kinds of its open alarms: those only keeping the pinned key lifts
    /// first (review of plan v2 with the mockups, minor 1).
    pub(crate) open_alarms: Vec<(AlarmCause, Option<Uuid>)>,
    /// Its messages the user has not read on this device.
    pub(crate) unread: u64,
    /// For a DM, the other user, and their name if the friend list ever
    /// showed it.
    pub(crate) peer: Option<Uuid>,
    pub(crate) peer_name: Option<UserName>,
    /// In `Joined`: how many devices each participant has in the group held.
    pub(crate) member_devices: Option<Vec<(Uuid, u32)>>,
    /// Its last row, for the list.
    pub(crate) last: Option<MessageRow>,
    /// The rows asked for.
    pub(crate) rows: Vec<MessageRow>,
}

/// Which rows of a conversation a window reads.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Window {
    pub(crate) page: Page,
    pub(crate) limit: u32,
}

/// What the user does to a message of the outbox (task 12, minor 3).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum OutboxAction {
    /// Sends again a message that failed: its id and first send kept, its
    /// transient failures counted from zero.
    Retry,
    /// Deletes a message that failed, or is past the retention.
    Discard,
}

/// A user's action on an outbox entry, handed to the actor of its
/// conversation, and the way back of its answer.
pub(crate) struct OutboxAsk {
    pub(crate) local_id: i64,
    pub(crate) action: OutboxAction,
    answer: Mutex<Option<oneshot::Sender<Result<(), MessageRefusal>>>>,
}

impl std::fmt::Debug for OutboxAsk {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("OutboxAsk")
            .field("local_id", &self.local_id)
            .field("action", &self.action)
            .finish_non_exhaustive()
    }
}

/// Whether a reading loads the group to count each member's devices.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Devices {
    /// Not needed (the list): no group is loaded.
    Skipped,
    /// Counted in `Joined`, for these participants (the user and the DM's
    /// other user when not known).
    Read(Option<Vec<Uuid>>),
}

/// Reads `conversation` and what its screen shows, in one transaction
/// (task 12, minor 2): its state, its outbox and the rows of `window`, so
/// that a message delivered meanwhile is never shown twice nor missing.
pub(crate) fn read_kept(
    transaction: &rusqlite::Transaction<'_>,
    conversation: Uuid,
    me: Uuid,
    devices: Devices,
    window: Option<Window>,
) -> Result<Option<Kept>, LocalStoreError> {
    let Some(found) = kept::conversation(transaction, conversation)? else {
        return Ok(None);
    };
    let mut open_alarms = kept::open_alarms(transaction, conversation)?;
    // Stable: the order kept otherwise.
    open_alarms.sort_by_key(|(cause, _)| !cause.kept_only());
    let peer = kept::dm_peer(transaction, conversation)?;
    let peer_name = match peer {
        Some(peer) => kept::user_name(transaction, peer)?,
        None => None,
    };
    let member_devices = match devices {
        Devices::Read(participants) if found.state == State::Joined => {
            let participants =
                participants.unwrap_or_else(|| std::iter::once(me).chain(peer).collect());
            member_devices(transaction, &found, &participants)
        }
        _ => None,
    };
    let rows = match window {
        Some(window) => kept::messages(transaction, conversation, window.page, window.limit)?,
        None => Vec::new(),
    };
    Ok(Some(Kept {
        outbox: kept::outbox(transaction, conversation)?,
        continued_by: kept::continued_by(transaction, conversation)?,
        open_alarms,
        unread: kept::unread(transaction, conversation, me)?,
        peer,
        peer_name,
        member_devices,
        last: kept::last_activity(transaction, conversation)?,
        rows,
        conversation: found,
    }))
}

/// A conversation of the list, with the unread messages and the last row
/// of the DMs it continues.
#[derive(Debug, Clone)]
pub(crate) struct Listed {
    pub(crate) kept: Kept,
    pub(crate) unread: u64,
    pub(crate) last: Option<MessageRow>,
}

/// The conversations to list among `all`: a DM continued after a restore is
/// not listed, the end of its chain of continuations is, with the unread
/// messages of all of them and the latest of their last rows while it has
/// none of its own.
pub(crate) fn listed(all: Vec<Kept>) -> Vec<Listed> {
    let continued: HashMap<Uuid, Uuid> = all
        .iter()
        .filter_map(|kept| Some((kept.conversation.id, kept.continued_by?)))
        .collect();
    // The end of each chain, as far as it is kept (never a loop: a
    // conversation continues one earlier DM at most, and is continued once).
    let end = |mut id: Uuid| {
        for _ in 0..=continued.len() {
            match continued.get(&id) {
                Some(next) => id = *next,
                None => break,
            }
        }
        id
    };
    let mut earlier: HashMap<Uuid, (u64, Option<MessageRow>)> = HashMap::new();
    let mut listed = Vec::new();
    for kept in all {
        if kept.continued_by.is_some() {
            let entry = earlier.entry(end(kept.conversation.id)).or_default();
            entry.0 += kept.unread;
            if entry.1.as_ref().map(|row| row.sent_at_ms)
                < kept.last.as_ref().map(|row| row.sent_at_ms)
            {
                entry.1.clone_from(&kept.last);
            }
        } else {
            listed.push(kept);
        }
    }
    listed
        .into_iter()
        .map(|kept| {
            let (unread_before, last_before) =
                earlier.remove(&kept.conversation.id).unwrap_or_default();
            Listed {
                unread: kept.unread + unread_before,
                last: kept.last.clone().or(last_before),
                kept,
            }
        })
        .collect()
}

/// Where a message of the outbox stands for the screens: one waiting is
/// being sent only while its conversation sends.
pub(crate) fn outgoing_status(
    status: OutboxStatus,
    conversation: &Conversation,
) -> super::OutgoingStatus {
    use super::OutgoingStatus as Shown;
    match status {
        OutboxStatus::Waiting if conversation.state == State::Joined && !conversation.read_only => {
            Shown::Sending
        }
        OutboxStatus::Waiting => Shown::Waiting,
        OutboxStatus::Failed => Shown::Failed,
        OutboxStatus::Expired => Shown::Expired,
    }
}

/// How many devices each of `participants` has in the group this device
/// holds for `conversation`; `None` when it cannot be read (no group, a
/// state OpenMLS cannot load).
fn member_devices(
    transaction: &rusqlite::Transaction<'_>,
    conversation: &Conversation,
    participants: &[Uuid],
) -> Option<Vec<(Uuid, u32)>> {
    let provider = Provider::new(SqlStorage::new(transaction));
    let group = Group::load(&provider, identity(conversation)).ok()??;
    let mut counts: HashMap<Uuid, u32> = participants.iter().map(|user| (*user, 0)).collect();
    for leaf in group.devices() {
        if let Some(count) = counts.get_mut(&Uuid::from_bytes(leaf.user_id)) {
            *count += 1;
        }
    }
    Some(
        participants
            .iter()
            .map(|user| (*user, counts.get(user).copied().unwrap_or(0)))
            .collect(),
    )
}

impl<I: Instance> Engine<I> {
    /// The participants of `conversation` from the last list, if read.
    fn participants(&self, conversation: Uuid) -> Option<Vec<Uuid>> {
        lock(&self.shared.members)
            .get(&conversation)
            .map(|members| {
                members
                    .0
                    .iter()
                    .map(|user| Uuid::from_bytes(*user))
                    .collect()
            })
    }

    /// `conversation` and the rows of `window`, in one transaction.
    pub(crate) async fn kept(
        &self,
        conversation: Uuid,
        window: Option<Window>,
    ) -> Result<Option<Kept>, Failure> {
        let me = self.shared.instance.user();
        let participants = self.participants(conversation);
        Ok(self
            .shared
            .store
            .transaction(move |transaction| {
                read_kept(
                    transaction,
                    conversation,
                    me,
                    Devices::Read(participants),
                    window,
                )
            })
            .await?)
    }

    /// The conversation as this device keeps it, its outbox, and the DM
    /// that continues it after a restore, if one does (for the tests).
    #[cfg(test)]
    pub(crate) async fn conversation(
        &self,
        conversation: Uuid,
    ) -> Result<Option<(Conversation, Vec<OutboxEntry>, Option<Uuid>)>, Failure> {
        Ok(self
            .kept(conversation, None)
            .await?
            .map(|kept| (kept.conversation, kept.outbox, kept.continued_by)))
    }

    /// Every conversation this device keeps, each with its last row and its
    /// unread messages, in one transaction.
    pub(crate) async fn all_kept(&self) -> Result<Vec<Kept>, Failure> {
        let me = self.shared.instance.user();
        // The list shows no devices: no group is loaded (mid-way review,
        // minor 5), each reading of it follows every conversation event.
        Ok(self
            .shared
            .store
            .transaction(move |transaction| {
                let mut all = Vec::new();
                for conversation in kept::conversations(transaction)? {
                    if let Some(found) =
                        read_kept(transaction, conversation.id, me, Devices::Skipped, None)?
                    {
                        all.push(found);
                    }
                }
                Ok::<_, LocalStoreError>(all)
            })
            .await?)
    }

    /// The user read `conversation` up to `seq` on this device: its read
    /// cursor moves there, never back nor past its last row; the screens
    /// are told when it moved.
    pub(crate) async fn mark_read(&self, conversation: Uuid, seq: u64) -> Result<(), Failure> {
        let moved = self
            .shared
            .store
            .transaction(move |transaction| kept::mark_read(transaction, conversation, seq))
            .await?;
        if moved {
            self.shared.tell(SyncEvent::Conversation(conversation));
        }
        Ok(())
    }

    /// The user's `action` on the outbox entry `local_id` of
    /// `conversation`, done by its actor (task 12, minor 3), in turn with
    /// what sends the outbox.
    pub(crate) async fn outbox_action(
        &self,
        conversation: Uuid,
        local_id: i64,
        action: OutboxAction,
    ) -> Result<Result<(), MessageRefusal>, Failure> {
        let (answer, answered) = oneshot::channel();
        self.shared.send(
            conversation,
            Input::Outbox(Arc::new(OutboxAsk {
                local_id,
                action,
                answer: Mutex::new(Some(answer)),
            })),
        );
        // The engine stopped before the actor answered.
        answered.await.map_err(|_| Failure::Moved)
    }

    /// The screens are told that the alarm of the account changed.
    pub(crate) fn account_changed(&self) {
        self.shared.tell(SyncEvent::Account);
    }
}

/// Does the user's `ask` on an outbox entry of `id`, in the actor of `id`.
pub(super) async fn outbox_action<I: Instance>(
    shared: &Arc<Shared<I>>,
    id: Uuid,
    ask: &OutboxAsk,
) -> Result<(), Failure> {
    let (local_id, action) = (ask.local_id, ask.action);
    let outcome = shared
        .store
        .transaction(move |transaction| {
            let Some(mut entry) =
                kept::outbox_entry(transaction, local_id)?.filter(|entry| entry.conversation == id)
            else {
                return Ok(Err(MessageRefusal::NoSuchMessage));
            };
            Ok::<_, LocalStoreError>(match (action, entry.status) {
                (OutboxAction::Retry, OutboxStatus::Expired) => Err(MessageRefusal::Expired),
                (OutboxAction::Retry, OutboxStatus::Failed)
                    if entry.failure == Some(OutboxFailure::RefusedPermanently) =>
                {
                    Err(MessageRefusal::RefusedPermanently)
                }
                (OutboxAction::Retry, OutboxStatus::Failed) => {
                    // The same id and first send: the instance keeps one,
                    // and nothing past the retention goes again.
                    entry.status = OutboxStatus::Waiting;
                    entry.failures = 0;
                    entry.next_attempt_at_ms = None;
                    entry.failure = None;
                    kept::update_outbox(transaction, &entry)?;
                    Ok(())
                }
                (OutboxAction::Retry, OutboxStatus::Waiting) => Ok(()),
                (OutboxAction::Discard, OutboxStatus::Failed | OutboxStatus::Expired) => {
                    kept::delete_outbox(transaction, local_id)?;
                    Ok(())
                }
                (OutboxAction::Discard, OutboxStatus::Waiting) => Err(MessageRefusal::NotFailed),
            })
        })
        .await?;
    if outcome.is_ok() {
        if action == OutboxAction::Retry {
            shared.send(id, Input::Flush);
        }
        shared.tell(SyncEvent::Conversation(id));
    }
    if let Some(answer) = lock(&ask.answer).take() {
        let _ = answer.send(outcome);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{MAX_TEXT_BYTES, text_fits};

    /// The limit counts UTF-8 bytes, not characters.
    #[test]
    fn a_text_fits_by_its_bytes() {
        assert_eq!(MAX_TEXT_BYTES, 64 * 1024 - 4);
        assert!(text_fits(&"a".repeat(MAX_TEXT_BYTES)));
        assert!(!text_fits(&"a".repeat(MAX_TEXT_BYTES + 1)));
        // "é" is two bytes: half as many fit.
        assert!(text_fits(&"é".repeat(MAX_TEXT_BYTES / 2)));
        assert!(!text_fits(&format!("{}a", "é".repeat(MAX_TEXT_BYTES / 2))));
    }
}
