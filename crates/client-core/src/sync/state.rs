// SPDX-License-Identifier: AGPL-3.0-or-later

//! The transition table of a conversation (ADR 0019, task 10b): a pure
//! function from a conversation, what happened, and what the engine knows
//! of the instance, to the next state and what to do. The actor writes the
//! new state in the transaction of the MLS operation that caused it, then
//! does the actions.

use crate::local::sync::{BrokenCause, CommitKind, Conversation, Report, State};

/// A day, in milliseconds.
pub(crate) const DAY_MS: u64 = 24 * 60 * 60 * 1000;
/// A conversation without a group, created this long ago, is created by
/// any device of its users at a pass of `Connected`.
pub(crate) const CREATION_DELAY_MS: u64 = 10 * 60 * 1000;
// (Counted from when this device first saw the conversation: the list gives
// no creation time.)
/// External commits tried at one epoch before waiting for another.
pub(crate) const TRIES_PER_EPOCH: u32 = 3;

/// What the engine knows of the instance and of the conversation's
/// history, beyond the conversation's row.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Context {
    /// The gateway minor version of the instance.
    pub(crate) minor: u32,
    pub(crate) now_ms: u64,
    /// Resyncs caused by `OutOfSync` in the last 24 hours, and in the last
    /// 30 days, before this one.
    pub(crate) resyncs_day: u32,
    pub(crate) resyncs_month: u32,
}

/// A conversation as `GET /v1/conversations` lists it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Listed {
    /// Its group's generation and epoch, `None` while it has none.
    pub(crate) group: Option<(u64, u64)>,
    /// Whether this device is in the group, and not being removed.
    pub(crate) joined: bool,
    pub(crate) read_only: bool,
    pub(crate) needs_recreation: bool,
}

/// The outcome of a request whose answer matters to the state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Answer {
    /// Accepted: a commit's number and new epoch, or `Ack`.
    Accepted { seq: u64 },
    /// Refused, with `RATE_LIMITED`'s wait.
    Refused { code: Refusal, retry_after_ms: u32 },
    /// Never sent (`NotSent`): the instance knows nothing of it.
    NotSent,
    /// Sent without an answer (`TimedOut`, `Disconnected`): the outcome is
    /// unknown.
    Unknown,
}

/// The refusals the table tells apart.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Refusal {
    StaleEpoch,
    InvalidCommit,
    RemovalPending,
    NotAMember,
    NotFriends,
    Blocked,
    RateLimited,
    GroupRecreationRequired,
    /// Anything else (`INTERNAL`, `UNAVAILABLE`...): transient.
    Other,
}

/// What happened to a conversation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Trigger {
    /// `RecreateConversation`, or `needs_recreation: true` in the list.
    Recreate,
    /// A commit or a Welcome breaks the rules (`MlsError::is_alarm`).
    Alarm,
    /// The conversation as the list shows it.
    Listed(Listed),
    /// This device reserved the conversation (`POST /v1/conversations`).
    Reserved,
    /// A Welcome of the conversation's current generation is in the inbox.
    Welcome,
    /// The Welcome was processed: joined, its cursor `joined_seq`.
    WelcomeJoined { joined_seq: u64 },
    /// The Welcome could not be processed.
    WelcomeFailed,
    /// The barrier of a pass came back without a Welcome.
    BarrierPassed,
    /// The answer to the pending commit.
    CommitAnswered(Answer),
    /// An external commit that OpenMLS refused to build: `Expired` (a leaf
    /// of the group outlived its KeyPackage).
    JoinExpired,
    /// Reading found a commit this device cannot process (`OutOfSync`), an
    /// application message of another epoch than its own, or its own
    /// commit with another hash than its pending one.
    OutOfSync,
    /// Reading found a gap: the first number received above `cursor + 1`.
    Gap,
    /// This device is a member but holds no state of the group (a store
    /// reset, a lost write): it resyncs, not counted in the bounds.
    NoState,
    /// Reading found the server's `Remove` of this device, numbered `seq`.
    SelfRemoval { seq: u64 },
    /// The cursor reached the number of a pending removal of this device.
    RemovalReached,
    /// A request was refused `NOT_A_MEMBER`: the instance lets this device
    /// read up to its removal.
    NotAMember,
    /// `JoinConversation`.
    JoinConversation,
    /// The answer to `ReportUnjoinable`.
    Reported(Answer),
    /// The time of a report to send again has come.
    ReportDue,
}

/// What the actor does after writing the new state, in this order.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Action {
    /// Claims KeyPackages, builds the group's first commit and keeps it.
    Create,
    /// Deletes the local state of the group (`Group::delete`).
    DeleteGroup,
    /// Drops the pending commit.
    DropPendingCommit,
    /// Merges the pending commit (a creation or an external commit,
    /// accepted), the cursor set to its number.
    MergePendingCommit { seq: u64 },
    /// Sends the pending commit again, as the same bytes.
    ResendPendingCommit,
    /// Builds the commit again: reads the sequence first.
    RebuildPendingCommit,
    /// Joins by the Welcome in the inbox.
    JoinByWelcome,
    /// Builds an external commit and keeps it (the earlier local state of
    /// the group deleted in the same transaction).
    ExternalCommit(CommitKind),
    /// Records a resync caused by `OutOfSync`.
    RecordResync,
    /// Writes the numbers between the cursor and the resync's commit as a
    /// gap, once the resync is accepted.
    WriteResyncGap,
    /// Sends `ReportUnjoinable`.
    SendReport,
    /// The leaf's update is due (the first pass after a join or creation).
    UpdateDue,
    /// Reads the sequence from the cursor.
    Read,
    /// Pauses the outbox (a state refusal).
    PauseOutbox,
}

/// The next state, and what to do.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Step {
    pub(crate) conversation: Conversation,
    pub(crate) actions: Vec<Action>,
}

impl Step {
    fn stay(conversation: &Conversation) -> Self {
        Self {
            conversation: conversation.clone(),
            actions: Vec::new(),
        }
    }

    fn to(conversation: &Conversation, state: State, actions: &[Action]) -> Self {
        let mut next = conversation.clone();
        next.state = state;
        Self {
            conversation: next,
            actions: actions.to_vec(),
        }
    }
}

/// The epoch of the group the list shows, if any.
fn listed_epoch(listed: &Listed) -> Option<u64> {
    listed.group.map(|(_, epoch)| epoch)
}

/// The state that follows the end of an external commit's turn, or of a
/// removal: joining again unless the conversation is read-only.
fn join_or_outside(conversation: &Conversation) -> State {
    if conversation.read_only {
        State::Outside
    } else {
        State::Joining
    }
}

/// The next state of `conversation` (and its pending commit's kind, if it
/// has one) after `trigger`.
pub(crate) fn step(
    conversation: &Conversation,
    pending: Option<CommitKind>,
    context: Context,
    trigger: Trigger,
) -> Step {
    use Action::*;
    let state = conversation.state;
    // Global transitions, before any other.
    match trigger {
        Trigger::Recreate => {
            if matches!(state, State::NeedsRecreation) {
                return Step::stay(conversation);
            }
            let mut actions = Vec::new();
            if pending.is_some() {
                actions.push(DropPendingCommit);
            }
            return Step::to(conversation, State::NeedsRecreation, &actions);
        }
        Trigger::Alarm => {
            let actions: &[Action] = if pending.is_some() {
                &[DropPendingCommit]
            } else {
                &[]
            };
            return Step::to(conversation, State::Broken(BrokenCause::Alarm), actions);
        }
        Trigger::Listed(Listed {
            needs_recreation: true,
            ..
        })
        | Trigger::CommitAnswered(Answer::Refused {
            code: Refusal::GroupRecreationRequired,
            ..
        }) => {
            return step(conversation, pending, context, Trigger::Recreate);
        }
        _ => {}
    }
    // The read-only flag follows the list in every state; it changes
    // nothing else by itself.
    let mut conversation = conversation.clone();
    if let Trigger::Listed(listed) = trigger {
        conversation.read_only = listed.read_only;
    }
    let conversation = &conversation;
    match (state, trigger) {
        // A broken conversation, or one to recreate, waits for tasks 10c
        // and 11.
        (State::Broken(_) | State::NeedsRecreation, _) => Step::stay(conversation),

        // --- No group ---
        (State::NoGroup, Trigger::Reserved) if !conversation.read_only && context.minor >= 9 => {
            Step::to(conversation, State::Creating, &[Create])
        }
        (State::NoGroup, Trigger::Listed(listed)) => match listed.group {
            None if !conversation.read_only
                && context.minor >= 9
                && context.now_ms
                    >= conversation.created_at_ms.saturating_add(CREATION_DELAY_MS) =>
            {
                Step::to(conversation, State::Creating, &[Create])
            }
            None => Step::stay(conversation),
            Some((generation, _)) => {
                let mut next = conversation.clone();
                next.generation = generation;
                if listed.joined {
                    Step::to(&next, State::AwaitingWelcome, &[])
                } else {
                    // Outside the group, the device joins by itself at once.
                    next.state = State::Outside;
                    step(&next, pending, context, trigger)
                }
            }
        },
        (State::NoGroup, Trigger::Welcome) => Step::to(conversation, state, &[JoinByWelcome]),

        // --- Creating ---
        (State::Creating, Trigger::CommitAnswered(Answer::Accepted { seq })) => Step::to(
            conversation,
            State::Joined,
            &[MergePendingCommit { seq }, UpdateDue],
        ),
        (State::Creating, Trigger::CommitAnswered(Answer::Unknown | Answer::NotSent))
        | (
            State::Creating,
            Trigger::CommitAnswered(Answer::Refused {
                code: Refusal::RateLimited | Refusal::Other,
                ..
            }),
        ) => Step::to(conversation, state, &[ResendPendingCommit]),
        (
            State::Creating,
            Trigger::CommitAnswered(Answer::Refused {
                code: Refusal::StaleEpoch,
                ..
            }),
        ) => Step::to(
            conversation,
            State::AwaitingWelcome,
            &[DropPendingCommit, DeleteGroup],
        ),
        (
            State::Creating,
            Trigger::CommitAnswered(Answer::Refused {
                code: Refusal::InvalidCommit,
                ..
            }),
        ) => {
            let mut next = conversation.clone();
            next.creations_refused = next.creations_refused.saturating_add(1);
            if next.creations_refused >= 2 {
                Step::to(
                    &next,
                    State::Broken(BrokenCause::CreationRefused),
                    &[DropPendingCommit, DeleteGroup],
                )
            } else {
                Step::to(
                    &next,
                    State::Creating,
                    &[DropPendingCommit, DeleteGroup, Create],
                )
            }
        }
        (
            State::Creating,
            Trigger::CommitAnswered(Answer::Refused {
                code: Refusal::NotFriends | Refusal::Blocked,
                ..
            }),
        ) => {
            let mut next = conversation.clone();
            next.read_only = true;
            Step::to(&next, State::NoGroup, &[DropPendingCommit, DeleteGroup])
        }
        // A Welcome while creating waits in the inbox for the creation's
        // answer (review of v2, d).
        (State::Creating, Trigger::Welcome) => Step::stay(conversation),

        // --- Awaiting a Welcome ---
        (State::AwaitingWelcome | State::Outside | State::Unjoinable, Trigger::Welcome) => {
            Step::to(conversation, state, &[JoinByWelcome])
        }
        (
            State::NoGroup | State::AwaitingWelcome | State::Outside | State::Unjoinable,
            Trigger::WelcomeJoined { joined_seq },
        ) => {
            let mut next = conversation.clone();
            next.cursor = joined_seq;
            next.acked_seq = next.acked_seq.min(joined_seq);
            next.tries = None;
            next.failed_epoch = None;
            next.report = Report::None;
            next.report_sends = 0;
            Step::to(&next, State::Joined, &[UpdateDue, Read])
        }
        // Outside the group, the device joins by itself at once.
        (State::AwaitingWelcome, Trigger::Listed(listed)) if !listed.joined => {
            let mut outside = conversation.clone();
            outside.state = State::Outside;
            step(&outside, pending, context, trigger)
        }
        (State::NoGroup | State::AwaitingWelcome, Trigger::WelcomeFailed)
        | (State::AwaitingWelcome, Trigger::BarrierPassed) => Step::to(
            conversation,
            State::Resyncing,
            &[ExternalCommit(CommitKind::Resync)],
        ),

        // --- Joined ---
        (State::Joined, Trigger::OutOfSync) => out_of_sync(conversation, pending, context),
        (State::Joined, Trigger::Gap | Trigger::NoState) => {
            let mut actions = Vec::new();
            if pending.is_some() {
                actions.push(DropPendingCommit);
            }
            actions.push(ExternalCommit(CommitKind::Resync));
            Step::to(conversation, State::Resyncing, &actions)
        }
        (State::Joined, Trigger::SelfRemoval { seq }) => {
            let actions: &[Action] = if pending.is_some() {
                &[DropPendingCommit, PauseOutbox, Read]
            } else {
                &[PauseOutbox, Read]
            };
            Step::to(conversation, State::BeingRemoved { proposal: seq }, actions)
        }
        (State::Joined, Trigger::NotAMember) => {
            // The instance lets it read up to its removal: read, the
            // proposal then makes it `BeingRemoved`.
            Step::to(conversation, state, &[PauseOutbox, Read])
        }
        (State::Joined, Trigger::CommitAnswered(Answer::Accepted { .. })) => {
            // A member's commit merges when the cursor reaches its number
            // (invariant 4), which the actor records; nothing else changes.
            Step::stay(conversation)
        }
        (State::Joined, Trigger::CommitAnswered(Answer::Unknown | Answer::NotSent))
        | (
            State::Joined,
            Trigger::CommitAnswered(Answer::Refused {
                code: Refusal::RateLimited | Refusal::Other,
                ..
            }),
        ) => Step::to(conversation, state, &[ResendPendingCommit]),
        (
            State::Joined,
            Trigger::CommitAnswered(Answer::Refused {
                code: Refusal::StaleEpoch | Refusal::RemovalPending,
                ..
            }),
        ) => Step::to(
            conversation,
            state,
            &[DropPendingCommit, Read, RebuildPendingCommit],
        ),
        (
            State::Joined,
            Trigger::CommitAnswered(Answer::Refused {
                code: Refusal::NotAMember,
                ..
            }),
        ) => Step::to(conversation, state, &[DropPendingCommit, PauseOutbox, Read]),
        (
            State::Joined,
            Trigger::CommitAnswered(Answer::Refused {
                code: Refusal::InvalidCommit,
                ..
            }),
        ) => {
            // Its own commit invalid: its state no longer matches the
            // group's.
            let mut step = out_of_sync(conversation, pending, context);
            if pending.is_some() && !step.actions.contains(&DropPendingCommit) {
                step.actions.insert(0, DropPendingCommit);
            }
            step
        }
        (
            State::Joined,
            Trigger::CommitAnswered(Answer::Refused {
                code: Refusal::NotFriends | Refusal::Blocked,
                ..
            }),
        ) => {
            let mut next = conversation.clone();
            next.read_only = true;
            Step::to(&next, state, &[DropPendingCommit, PauseOutbox])
        }

        // --- Being removed ---
        (State::BeingRemoved { .. } | State::Joined, Trigger::RemovalReached) => {
            let next = join_or_outside(conversation);
            let actions: &[Action] = if next == State::Joining {
                &[ExternalCommit(CommitKind::Join)]
            } else {
                &[]
            };
            Step::to(conversation, next, actions)
        }

        // --- Resyncing and joining ---
        (State::Resyncing | State::Joining, Trigger::CommitAnswered(Answer::Accepted { seq })) => {
            let mut next = conversation.clone();
            next.tries = None;
            next.failed_epoch = None;
            next.report = Report::None;
            next.report_sends = 0;
            // A leaf from an external commit: no update due.
            let actions: &[Action] = if state == State::Resyncing {
                &[WriteResyncGap, MergePendingCommit { seq }, Read]
            } else {
                &[MergePendingCommit { seq }, Read]
            };
            Step::to(&next, State::Joined, actions)
        }
        (
            State::Resyncing | State::Joining,
            Trigger::CommitAnswered(Answer::Unknown | Answer::NotSent),
        ) => Step::to(conversation, state, &[ResendPendingCommit]),
        (
            State::Resyncing | State::Joining,
            Trigger::CommitAnswered(Answer::Refused {
                code: Refusal::StaleEpoch | Refusal::RateLimited | Refusal::Other,
                ..
            }),
        ) => {
            let kind = if state == State::Resyncing {
                CommitKind::Resync
            } else {
                CommitKind::Join
            };
            let mut next = conversation.clone();
            // The epoch at which it failed is the one it was built for: the
            // actor passes it as the conversation's `tries` epoch.
            let (epoch, tries) = next.tries.unwrap_or((0, 0));
            let tries = tries.saturating_add(1);
            next.tries = Some((epoch, tries));
            if tries >= TRIES_PER_EPOCH {
                next.failed_epoch = Some(epoch);
                Step {
                    conversation: next,
                    actions: vec![DropPendingCommit],
                }
            } else {
                Step {
                    conversation: next,
                    actions: vec![DropPendingCommit, ExternalCommit(kind)],
                }
            }
        }
        (
            State::Resyncing | State::Joining,
            Trigger::CommitAnswered(Answer::Refused {
                code: Refusal::InvalidCommit,
                ..
            })
            | Trigger::JoinExpired,
        ) => unjoinable(conversation, context),
        (
            State::Resyncing | State::Joining,
            Trigger::CommitAnswered(Answer::Refused {
                code: Refusal::NotFriends | Refusal::Blocked,
                ..
            }),
        ) => {
            let mut next = conversation.clone();
            next.read_only = true;
            Step::to(&next, State::Outside, &[DropPendingCommit, DeleteGroup])
        }
        // Waiting for another epoch after its tries (review of v2, minor):
        // the list at another epoch, or `JoinConversation`, tries again.
        (State::Resyncing | State::Joining, Trigger::Listed(listed))
            if pending.is_none()
                && conversation.failed_epoch.is_some()
                && listed_epoch(&listed) != conversation.failed_epoch =>
        {
            let kind = if state == State::Resyncing {
                CommitKind::Resync
            } else {
                CommitKind::Join
            };
            let mut next = conversation.clone();
            next.failed_epoch = None;
            next.tries = None;
            Step::to(&next, state, &[ExternalCommit(kind)])
        }
        (State::Resyncing | State::Joining, Trigger::JoinConversation)
            if pending.is_none() && conversation.failed_epoch.is_some() =>
        {
            let kind = if state == State::Resyncing {
                CommitKind::Resync
            } else {
                CommitKind::Join
            };
            let mut next = conversation.clone();
            next.failed_epoch = None;
            next.tries = None;
            Step::to(&next, state, &[ExternalCommit(kind)])
        }
        // A Welcome of the current generation while an external commit is
        // pending waits for its outcome (the inbox rules); without one, it
        // joins.
        (State::Resyncing | State::Joining, Trigger::Welcome) if pending.is_none() => {
            Step::to(conversation, state, &[JoinByWelcome])
        }
        (State::Resyncing | State::Joining, Trigger::WelcomeJoined { joined_seq }) => {
            let mut next = conversation.clone();
            next.cursor = joined_seq;
            next.acked_seq = next.acked_seq.min(joined_seq);
            next.tries = None;
            next.failed_epoch = None;
            Step::to(&next, State::Joined, &[UpdateDue, Read])
        }

        // --- Outside ---
        (State::Outside, Trigger::Listed(listed)) => {
            let epoch = listed_epoch(&listed);
            if !conversation.read_only
                && context.minor >= 9
                && epoch.is_some()
                && epoch != conversation.failed_epoch
            {
                let mut next = conversation.clone();
                if let Some((generation, _)) = listed.group {
                    next.generation = generation;
                }
                Step::to(&next, State::Joining, &[ExternalCommit(CommitKind::Join)])
            } else {
                Step::stay(conversation)
            }
        }
        (State::Outside, Trigger::JoinConversation)
            if !conversation.read_only && context.minor >= 9 =>
        {
            let mut next = conversation.clone();
            next.failed_epoch = None;
            Step::to(&next, State::Joining, &[ExternalCommit(CommitKind::Join)])
        }

        // --- Unjoinable ---
        (State::Unjoinable, Trigger::Reported(Answer::Accepted { .. })) => {
            let mut next = conversation.clone();
            next.report = Report::Done;
            Step::stay(&next)
        }
        (
            State::Unjoinable,
            Trigger::Reported(Answer::Refused {
                code: Refusal::RateLimited,
                retry_after_ms,
            }),
        ) => {
            let mut next = conversation.clone();
            next.report = if next.report_sends < 2 {
                Report::RetryAt(context.now_ms.saturating_add(u64::from(retry_after_ms)))
            } else {
                Report::Done
            };
            Step::stay(&next)
        }
        (State::Unjoinable, Trigger::Reported(Answer::Refused { .. })) => {
            let mut next = conversation.clone();
            next.report = Report::Done;
            Step::stay(&next)
        }
        (State::Unjoinable, Trigger::Reported(Answer::NotSent)) => {
            // Never sent: not spent.
            let mut next = conversation.clone();
            next.report_sends = next.report_sends.saturating_sub(1);
            next.report = Report::ToSend;
            Step::stay(&next)
        }
        (State::Unjoinable, Trigger::Reported(Answer::Unknown)) => {
            // Sent, no answer: spent; sent once more if one is left.
            let mut next = conversation.clone();
            next.report = if next.report_sends < 2 {
                Report::ToSend
            } else {
                Report::Done
            };
            Step::stay(&next)
        }
        (State::Unjoinable, Trigger::ReportDue) => match conversation.report {
            Report::ToSend | Report::RetryAt(_)
                if conversation.report_sends < 2
                    && context.minor >= 8
                    && match conversation.report {
                        Report::RetryAt(at) => context.now_ms >= at,
                        _ => true,
                    } =>
            {
                let mut next = conversation.clone();
                next.report = Report::Sent;
                next.report_sends += 1;
                Step {
                    conversation: next,
                    actions: vec![SendReport],
                }
            }
            _ => Step::stay(conversation),
        },
        (State::Unjoinable, Trigger::JoinConversation) if !conversation.read_only => {
            let mut next = conversation.clone();
            next.failed_epoch = None;
            next.tries = None;
            Step::to(&next, State::Joining, &[ExternalCommit(CommitKind::Join)])
        }
        (State::Unjoinable, Trigger::Listed(listed))
            if !listed.joined
                && !conversation.read_only
                && listed_epoch(&listed).is_some()
                && listed_epoch(&listed) != conversation.failed_epoch =>
        {
            let mut next = conversation.clone();
            next.failed_epoch = None;
            next.tries = None;
            Step::to(&next, State::Joining, &[ExternalCommit(CommitKind::Join)])
        }

        // Everything else changes nothing (the read-only flag excepted).
        _ => Step::stay(conversation),
    }
}

/// A resync caused by `OutOfSync`, within its bounds (a second within 24
/// hours, or a fourth within 30 days, breaks the conversation).
fn out_of_sync(conversation: &Conversation, pending: Option<CommitKind>, context: Context) -> Step {
    let mut actions = Vec::new();
    if pending.is_some() {
        actions.push(Action::DropPendingCommit);
    }
    if context.resyncs_day >= 1 || context.resyncs_month >= 3 {
        return Step::to(
            conversation,
            State::Broken(BrokenCause::ResyncBounds),
            &actions,
        );
    }
    actions.push(Action::RecordResync);
    actions.push(Action::ExternalCommit(CommitKind::Resync));
    Step::to(conversation, State::Resyncing, &actions)
}

/// Neither a Welcome nor an external commit can join: one report, if the
/// instance takes it.
fn unjoinable(conversation: &Conversation, context: Context) -> Step {
    let mut next = conversation.clone();
    next.failed_epoch = next.tries.map(|(epoch, _)| epoch);
    next.tries = None;
    let mut actions = vec![Action::DropPendingCommit, Action::DeleteGroup];
    if context.minor >= 8 && next.report_sends == 0 {
        next.report = Report::Sent;
        next.report_sends = 1;
        actions.push(Action::SendReport);
    } else {
        next.report = Report::Done;
    }
    Step {
        conversation: {
            next.state = State::Unjoinable;
            next
        },
        actions,
    }
}

#[cfg(test)]
#[path = "state_tests.rs"]
mod tests;
