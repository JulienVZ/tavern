// SPDX-License-Identifier: AGPL-3.0-or-later

//! Ordered reading of a conversation's sequence (ADR 0019, task 10b,
//! invariants 1 to 3): one batch is one transaction, which processes the
//! numbers `cursor + 1`, `cursor + 2`... in order, writes their text, and
//! moves the cursor. Reading stops before anything that changes the
//! conversation's state (a gap, a commit this device cannot process, its
//! own removal, an alarm), with what precedes it kept.
//!
//! The old group's sequence, read to its end before a recreation or before
//! a later generation is entered (task 10c, review of its plan, B), is read
//! in neutral mode: only the cursor moves; what would stop a batch (a gap,
//! a commit it cannot process, a removal) is passed over, a message it
//! cannot read written as such; an alarm still stops it. A message of a
//! later generation of the conversation, of any kind, ends it, before any
//! gap is written.

use tavern_crypto::mls::{ExpectedGroup, Group, Incoming, Provider, Roster, message_group};
use tavern_protocol::gateway::v1 as proto;
use uuid::Uuid;

use super::state::Trigger;
use super::{Failure, Found, MlsOutcome, classify};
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
    /// In neutral mode, a message of a later generation of the conversation
    /// was found: the old sequence ends before it.
    pub(crate) ended: bool,
    /// Messages of this device found in the sequence, their
    /// acknowledgement lost: sent (decision 3 of task 10c counts them).
    pub(crate) delivered: u32,
}

/// Who is reading, and the group it expects.
pub(crate) struct Reader<'a, R: Roster> {
    /// This device.
    pub(crate) device: Uuid,
    /// This account: the sender of its own messages (task 12).
    pub(crate) user: Uuid,
    pub(crate) expected: ExpectedGroup<'a>,
    pub(crate) roster: &'a R,
    pub(crate) now_ms: u64,
    /// Reading the old group's sequence to its end (task 10c, B).
    pub(crate) neutral: bool,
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
        ended: false,
        delivered: 0,
    };
    // A device being removed reads up to its removal, no further (the old
    // sequence is read to its end).
    let limit = match conversation.state {
        State::BeingRemoved { proposal } if !reader.neutral => Some(proposal),
        _ => None,
    };
    let mut group = None;
    'messages: for message in messages {
        let kind = proto::MessageKind::try_from(message.kind).unwrap_or_default();
        // Stops the batch at this message; in neutral mode passes over it
        // instead (an alarm excepted), written as unreadable if it is a
        // message, the cursor past it.
        macro_rules! stop {
            ($trigger:expr) => {{
                let trigger = $trigger;
                // An alarm, or a certificate of a later client (issue #13),
                // stops even the old sequence: nothing is passed over.
                if reader.neutral
                    && !matches!(
                        trigger,
                        Trigger::Alarm { .. } | Trigger::ClientOutdated { .. }
                    )
                {
                    if kind == proto::MessageKind::Application {
                        store_unreadable(
                            transaction,
                            id,
                            message.seq,
                            sender(message),
                            message.server_time_ms,
                        )?;
                        read.written += 1;
                    }
                    read.cursor = message.seq;
                    continue 'messages;
                }
                read.stop = Some(trigger);
                break 'messages;
            }};
        }
        if message.seq <= read.cursor {
            continue;
        }
        if limit.is_some_and(|limit| read.cursor >= limit) {
            break;
        }
        // A message of a later generation of this conversation, of any
        // kind, before any gap: its recreation, or what follows it (a device
        // the recreation added is served from after its number, review of
        // 361a116..463d1e0, K1); never a message this device fails to
        // process, nor a gap; the end of the old sequence.
        if let Ok(of) = message_group(&message.mls_message)
            && of.conversation_id == *id.as_bytes()
            && u64::from(of.generation) > u64::from(reader.expected.identity.generation)
        {
            if reader.neutral {
                read.ended = true;
            } else {
                read.stop = Some(Trigger::LaterGeneration);
            }
            break;
        }
        if message.seq > read.cursor + 1 {
            // Written at once; widened once the resync is accepted. Between
            // two numbers seen, in neutral mode too, which reads on.
            sync::store_gap(
                transaction,
                id,
                read.cursor + 1,
                message.seq - 1,
                reader.now_ms,
            )?;
            if !reader.neutral {
                read.stop = Some(Trigger::Gap);
                break;
            }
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
            stop!(Trigger::NoState);
        };
        // The instance sequences a message only for the group's current
        // epoch: another epoch here means this device's state is not the
        // group's (review of v2, b).
        if message.epoch != current.epoch() {
            stop!(Trigger::OutOfSync);
        }
        let own = sender(message) == Some(reader.device);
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
                        reader.user,
                        message.server_time_ms,
                    )?;
                    read.delivered += 1;
                }
            }
            proto::MessageKind::Application => {
                match current.process(&provider, &message.mls_message, reader.roster) {
                    Ok(Incoming::Application {
                        content,
                        sender: verified,
                    }) => store_text(
                        transaction,
                        &StoredText {
                            conversation: id,
                            seq: message.seq,
                            sender_device: sender(message),
                            sender_user: verified.map(|leaf| Uuid::from_bytes(leaf.user_id)),
                            sent_at_ms: message.server_time_ms,
                            body: content.expose(),
                        },
                    )?,
                    Ok(_) => {}
                    Err(error) => match classify(error) {
                        MlsOutcome::Local(failure) => return Err(failure),
                        MlsOutcome::Alarm(found) => {
                            stop!(alarm(
                                transaction,
                                reader.now_ms,
                                found,
                                message,
                                group.as_ref()
                            )?);
                        }
                        MlsOutcome::OutOfSync => stop!(Trigger::OutOfSync),
                        MlsOutcome::ClientOutdated => stop!(outdated(message)),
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
                    stop!(Trigger::OutOfSync);
                }
                match current.process(&provider, &message.mls_message, reader.roster) {
                    Ok(Incoming::OwnCommit) => read.merged_pending = true,
                    Ok(_) => stop!(Trigger::OutOfSync),
                    Err(error) => stop!(refused_handshake(
                        transaction,
                        reader.now_ms,
                        error,
                        message,
                        group.as_ref()
                    )?),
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
                        stop!(refused_handshake(
                            transaction,
                            reader.now_ms,
                            error,
                            message,
                            group.as_ref()
                        )?);
                    }
                    read.superseded_pending = true;
                }
                match current.process(&provider, &message.mls_message, reader.roster) {
                    Ok(Incoming::Commit { self_removed, .. }) => {
                        if self_removed {
                            read.cursor = message.seq;
                            stop!(Trigger::RemovalReached);
                        }
                    }
                    Ok(_) => {}
                    // A commit the instance accepted that this device cannot
                    // process: what precedes it is kept, and it resyncs (or
                    // raises the alarm).
                    Err(error) => stop!(refused_handshake(
                        transaction,
                        reader.now_ms,
                        error,
                        message,
                        group.as_ref()
                    )?),
                }
            }
            proto::MessageKind::Proposal => {
                match current.process(&provider, &message.mls_message, reader.roster) {
                    Ok(Incoming::Proposal) => {
                        if current.being_removed() && limit.is_none() {
                            read.cursor = message.seq;
                            stop!(Trigger::SelfRemoval { seq: message.seq });
                        }
                        // In neutral mode, no commit follows from it.
                        if !reader.neutral {
                            read.removal_proposed = true;
                        }
                    }
                    Ok(_) => {}
                    Err(error) => stop!(refused_handshake(
                        transaction,
                        reader.now_ms,
                        error,
                        message,
                        group.as_ref()
                    )?),
                }
            }
            proto::MessageKind::Unspecified => stop!(Trigger::OutOfSync),
        }
        read.cursor = message.seq;
    }
    if let Some(limit) = limit
        && read.cursor >= limit
        && read.stop.is_none()
    {
        read.stop = Some(Trigger::RemovalReached);
    }
    // The devices its commits added, pinned in the batch's transaction
    // (task 11, invariant 10).
    if let Some(group) = group.as_ref() {
        super::pin_group_devices(transaction, group, reader.now_ms)?;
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
/// else about its sender's user as the group holds it; another key of a
/// device recorded in the batch's transaction (task 11).
fn alarm(
    transaction: &rusqlite::Transaction<'_>,
    now_ms: u64,
    mut found: Found,
    message: &proto::StoredMessage,
    group: Option<&Group>,
) -> Result<Trigger, Failure> {
    let device = sender(message);
    found.user = found.user.or_else(|| {
        let device = device?;
        group?
            .devices()
            .into_iter()
            .find(|leaf| leaf.device_id == *device.as_bytes())
            .map(|leaf| Uuid::from_bytes(leaf.user_id))
    });
    Ok(found.trigger(transaction, now_ms, device)?)
}

/// A message holding a certificate of a later client (issue #13): the
/// conversation waits for an update, from the time it was sent.
fn outdated(message: &proto::StoredMessage) -> Trigger {
    Trigger::ClientOutdated {
        from_ms: Some(message.server_time_ms),
    }
}

/// What a handshake message (a commit, a proposal) refused by OpenMLS
/// stops the batch with: an alarm, or `OutOfSync` for any other refusal; a
/// local failure is the step's.
fn refused_handshake(
    transaction: &rusqlite::Transaction<'_>,
    now_ms: u64,
    error: tavern_crypto::mls::MlsError,
    message: &proto::StoredMessage,
    group: Option<&Group>,
) -> Result<Trigger, Failure> {
    match classify(error) {
        MlsOutcome::Local(failure) => Err(failure),
        MlsOutcome::Alarm(found) => alarm(transaction, now_ms, found, message, group),
        MlsOutcome::ClientOutdated => Ok(outdated(message)),
        MlsOutcome::OutOfSync | MlsOutcome::Expired | MlsOutcome::Refused => Ok(Trigger::OutOfSync),
    }
}

#[cfg(test)]
#[path = "read_tests.rs"]
mod tests;
