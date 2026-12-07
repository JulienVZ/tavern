// SPDX-License-Identifier: AGPL-3.0-or-later

//! Ordered reading of a conversation's sequence (ADR 0019, task 10b,
//! invariants 1 to 3): one batch is one transaction, which processes the
//! numbers `cursor + 1`, `cursor + 2`... in order, writes their text, and
//! moves the cursor. Reading stops before anything that changes the
//! conversation's state (a gap, a commit this device cannot process, its
//! own removal, an alarm), with what precedes it kept.

use tavern_crypto::mls::{ExpectedGroup, Group, Incoming, Provider, Roster};
use tavern_protocol::gateway::v1 as proto;
use uuid::Uuid;

use super::state::Trigger;
use super::{Failure, MlsOutcome, classify};
use crate::local::mls::SqlStorage;
use crate::local::sync::{
    self, Conversation, PendingCommit, State, deliver_outbox, outbox_by_ciphertext,
    store_unreadable,
};
use crate::local::{StoredText, store_text};

/// What a batch did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Read {
    /// The cursor after the batch.
    pub(crate) cursor: u64,
    /// Why reading stopped before the end of the batch, if it did.
    pub(crate) stop: Option<Trigger>,
    /// Messages written (texts and unreadable ones).
    pub(crate) written: usize,
    /// The pending commit was merged (its number reached, or its own commit
    /// found in the sequence): it is dropped.
    pub(crate) merged_pending: bool,
    /// Another device's commit took the epoch of the pending commit: it is
    /// abandoned, and built again once the sequence is read.
    pub(crate) superseded_pending: bool,
    /// The server asked to remove another leaf: a member's commit carries
    /// it, after a random delay (I10).
    pub(crate) removal_proposed: bool,
}

/// Who is reading, and the group it expects.
pub(crate) struct Reader<'a, R: Roster> {
    /// This device.
    pub(crate) device: Uuid,
    pub(crate) expected: ExpectedGroup<'a>,
    pub(crate) roster: &'a R,
    pub(crate) now_ms: u64,
}

fn sender(message: &proto::StoredMessage) -> Option<Uuid> {
    Uuid::from_slice(&message.sender_device_id).ok()
}

/// Processes `messages` (sorted by number) in the caller's transaction:
/// those at or below the cursor are skipped, a number above `cursor + 1`
/// is a gap. Writes the cursor reached.
pub(crate) fn read_batch<R: Roster>(
    transaction: &rusqlite::Transaction<'_>,
    reader: &Reader<'_, R>,
    conversation: &Conversation,
    pending: Option<&PendingCommit>,
    messages: &[proto::StoredMessage],
) -> Result<Read, Failure> {
    let provider = Provider::new(SqlStorage::new(transaction));
    let id = conversation.id;
    let mut read = Read {
        cursor: conversation.cursor,
        stop: None,
        written: 0,
        merged_pending: false,
        superseded_pending: false,
        removal_proposed: false,
    };
    // A device being removed reads up to its removal, no further.
    let limit = match conversation.state {
        State::BeingRemoved { proposal } => Some(proposal),
        _ => None,
    };
    let mut group = None;
    for message in messages {
        if message.seq <= read.cursor {
            continue;
        }
        if limit.is_some_and(|limit| read.cursor >= limit) {
            break;
        }
        if message.seq > read.cursor + 1 {
            // Written at once; widened once the resync is accepted.
            sync::store_gap(
                transaction,
                id,
                read.cursor + 1,
                message.seq - 1,
                reader.now_ms,
            )?;
            read.stop = Some(Trigger::Gap);
            break;
        }
        if group.is_none() {
            group = match Group::load(&provider, reader.expected.identity) {
                Ok(loaded) => loaded,
                Err(error) => match classify(error) {
                    MlsOutcome::Local(failure) => return Err(failure),
                    // A state it cannot use: as if it held none.
                    _ => None,
                },
            };
        }
        let Some(current) = group.as_mut() else {
            read.stop = Some(Trigger::NoState);
            break;
        };
        // The instance sequences a message only for the group's current
        // epoch: another epoch here means this device's state is not the
        // group's (review of v2, b).
        if message.epoch != current.epoch() {
            read.stop = Some(Trigger::OutOfSync);
            break;
        }
        let own = sender(message) == Some(reader.device);
        let kind = proto::MessageKind::try_from(message.kind).unwrap_or_default();
        match kind {
            proto::MessageKind::Application if own => {
                // Its own message: not processed (its key is spent), matched
                // to its outbox entry when its acknowledgement was lost.
                if let Some(entry) = outbox_by_ciphertext(transaction, id, &message.mls_message)? {
                    deliver_outbox(
                        transaction,
                        entry.id,
                        message.seq,
                        reader.device,
                        message.server_time_ms,
                    )?;
                }
            }
            proto::MessageKind::Application => {
                match current.process(&provider, &message.mls_message, reader.roster) {
                    Ok(Incoming::Application { content, .. }) => store_text(
                        transaction,
                        &StoredText {
                            conversation: id,
                            seq: message.seq,
                            sender_device: sender(message),
                            sent_at_ms: message.server_time_ms,
                            body: content.expose(),
                        },
                    )?,
                    Ok(_) => {}
                    Err(error) => match classify(error) {
                        MlsOutcome::Local(failure) => return Err(failure),
                        MlsOutcome::Alarm(cause, user) => {
                            read.stop = Some(alarm(cause, user, message, group.as_ref()));
                            break;
                        }
                        MlsOutcome::OutOfSync => {
                            read.stop = Some(Trigger::OutOfSync);
                            break;
                        }
                        // Cannot be decrypted, tampered with, malformed, or
                        // refused by OpenMLS for any other reason: shown as
                        // such, and the batch goes on.
                        MlsOutcome::Expired | MlsOutcome::Refused => store_unreadable(
                            transaction,
                            id,
                            message.seq,
                            sender(message),
                            message.server_time_ms,
                        )?,
                    },
                }
                read.written += 1;
            }
            proto::MessageKind::Commit if own => {
                // Its own commit: the pending one, by its hash (the
                // acknowledgement may have been lost), merged here.
                let hash = tavern_crypto::token::hash(&message.mls_message);
                let ours = pending.is_some_and(|pending| pending.commit_hash == hash);
                if !ours {
                    read.stop = Some(Trigger::OutOfSync);
                    break;
                }
                match current.process(&provider, &message.mls_message, reader.roster) {
                    Ok(Incoming::OwnCommit) => read.merged_pending = true,
                    Ok(_) => {
                        read.stop = Some(Trigger::OutOfSync);
                        break;
                    }
                    Err(error) => {
                        read.stop = Some(refused_handshake(error, message, group.as_ref())?);
                        break;
                    }
                }
            }
            proto::MessageKind::Commit => {
                let pending_epoch = pending
                    .filter(|pending| pending.seq.is_none())
                    .map(|pending| pending.epoch);
                if pending_epoch == Some(current.epoch()) {
                    // Another device's commit took the pending commit's
                    // epoch: OpenMLS's pending state goes with it.
                    if let Err(error) = current.discard_pending_commit(&provider) {
                        read.stop = Some(refused_handshake(error, message, group.as_ref())?);
                        break;
                    }
                    read.superseded_pending = true;
                }
                match current.process(&provider, &message.mls_message, reader.roster) {
                    Ok(Incoming::Commit { self_removed, .. }) => {
                        if self_removed {
                            read.cursor = message.seq;
                            read.stop = Some(Trigger::RemovalReached);
                            break;
                        }
                    }
                    Ok(_) => {}
                    // A commit the instance accepted that this device cannot
                    // process: what precedes it is kept, and it resyncs (or
                    // raises the alarm).
                    Err(error) => {
                        read.stop = Some(refused_handshake(error, message, group.as_ref())?);
                        break;
                    }
                }
            }
            proto::MessageKind::Proposal => {
                match current.process(&provider, &message.mls_message, reader.roster) {
                    Ok(Incoming::Proposal) => {
                        if current.being_removed() && limit.is_none() {
                            read.cursor = message.seq;
                            read.stop = Some(Trigger::SelfRemoval { seq: message.seq });
                            break;
                        }
                        read.removal_proposed = true;
                    }
                    Ok(_) => {}
                    Err(error) => {
                        read.stop = Some(refused_handshake(error, message, group.as_ref())?);
                        break;
                    }
                }
            }
            proto::MessageKind::Unspecified => {
                read.stop = Some(Trigger::OutOfSync);
                break;
            }
        }
        read.cursor = message.seq;
    }
    if let Some(limit) = limit
        && read.cursor >= limit
        && read.stop.is_none()
    {
        read.stop = Some(Trigger::RemovalReached);
    }
    if !sync::advance_cursor(
        transaction,
        id,
        conversation.cursor,
        read.cursor,
        reader.now_ms,
    )? && read.cursor != conversation.cursor
    {
        // Another step moved it meanwhile: nothing of this batch is kept.
        return Err(Failure::Moved);
    }
    Ok(read)
}

/// The alarm raised by `message`: about the user of the leaf it names,
/// else about its sender's user as the group holds it.
fn alarm(
    cause: crate::local::sync::AlarmCause,
    user: Option<Uuid>,
    message: &proto::StoredMessage,
    group: Option<&Group>,
) -> Trigger {
    let device = sender(message);
    let user = user.or_else(|| {
        let device = device?;
        group?
            .devices()
            .into_iter()
            .find(|leaf| leaf.device_id == *device.as_bytes())
            .map(|leaf| Uuid::from_bytes(leaf.user_id))
    });
    Trigger::Alarm {
        cause,
        device,
        user,
    }
}

/// What a handshake message (a commit, a proposal) refused by OpenMLS
/// stops the batch with: an alarm, or `OutOfSync` for any other refusal; a
/// local failure is the step's.
fn refused_handshake(
    error: tavern_crypto::mls::MlsError,
    message: &proto::StoredMessage,
    group: Option<&Group>,
) -> Result<Trigger, Failure> {
    match classify(error) {
        MlsOutcome::Local(failure) => Err(failure),
        MlsOutcome::Alarm(cause, user) => Ok(alarm(cause, user, message, group)),
        MlsOutcome::OutOfSync | MlsOutcome::Expired | MlsOutcome::Refused => Ok(Trigger::OutOfSync),
    }
}

#[cfg(test)]
#[path = "read_tests.rs"]
mod tests;
