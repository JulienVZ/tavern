// SPDX-License-Identifier: AGPL-3.0-or-later

//! The transition table of a conversation (ADR 0019, task 10b): a pure
//! function from a conversation, what happened, and what the engine knows
//! of the instance, to the next state and what to do. The actor writes the
//! new state in the transaction of the MLS operation that caused it, then
//! does the actions.

use uuid::Uuid;

use crate::local::sync::{AlarmCause, BrokenCause, CommitKind, Conversation, Report, State};

/// A day, in milliseconds.
pub(crate) const DAY_MS: u64 = 24 * 60 * 60 * 1000;
/// A conversation without a group, created this long ago, is created by
/// any device of its users at a pass of `Connected`.
pub(crate) const CREATION_DELAY_MS: u64 = 10 * 60 * 1000;
// (Counted from when this device first saw the conversation: the list gives
// no creation time.)
/// External commits tried at one epoch before waiting for another.
pub(crate) const TRIES_PER_EPOCH: u32 = 3;
/// A device makes a group's first commit at most this many times while the
/// instance refuses it as invalid (review of v2, a): then it waits for
/// another device's creation, or a change of circumstances.
pub(crate) const CREATIONS: u32 = 2;
/// The count of refused creations goes back to zero on a change of
/// circumstances at most once in this time (review of a19dd6d..a8b802d, 6).
pub(crate) const CREATIONS_RESET_MS: u64 = DAY_MS;

impl Conversation {
    /// The conversation could not be created: this device creates no more
    /// until the circumstances change or the user tries again.
    pub(crate) fn creation_failed(&self) -> bool {
        self.state == State::NoGroup && self.creations_refused >= CREATIONS
    }
}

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
    /// Whether a Welcome of the conversation waits in the inbox.
    pub(crate) welcome_waiting: bool,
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
    /// A commit or a Welcome breaks the rules (`MlsError::is_alarm`): its
    /// cause, and the sender of the message that raised it when known.
    Alarm {
        cause: AlarmCause,
        device: Option<Uuid>,
        /// The user it is about: the leaf's, or the sender's.
        user: Option<Uuid>,
    },
    /// The conversation as the list shows it.
    Listed(Listed),
    /// This device reserved the conversation (`POST /v1/conversations`).
    Reserved,
    /// A Welcome of the conversation waits in the inbox. Its generation is
    /// known once it is staged: [`Action::JoinByWelcome`] applies the rules
    /// of the inbox.
    Welcome,
    /// A Welcome was processed: joined at `generation`, its cursor
    /// `joined_seq`.
    WelcomeJoined { joined_seq: u64, generation: u64 },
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
    /// A number of the sequence shows the group at `epoch` (the epoch after
    /// it, for a commit): an external commit waiting for another epoch is
    /// tried again (review of v2, minor 7).
    EpochSeen { epoch: u64 },
    /// Reading is done, and a member's commit may be needed: the pending
    /// one was lost to another device's commit, or refused (review of
    /// a19dd6d..a8b802d, minor 3).
    CommitNeeded,
    /// The circumstances of a creation changed: the other user became a
    /// friend again, or enrolled a device (review of a19dd6d..a8b802d, 6).
    CircumstancesChanged,
    /// The user asks to try the creation again.
    RetryCreation,
    /// The pending commit is past the retention since its first send: never
    /// sent again blindly (review of v2, minor 2). A member's one was looked
    /// for in the sequence first.
    PendingExpired,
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
    /// Deletes the local state of the group, at its generation before the
    /// transition (`Group::delete`).
    DeleteGroup,
    /// Drops the pending commit.
    DropPendingCommit,
    /// Merges the pending commit (a creation or an external commit,
    /// accepted), in the transition's transaction; the cursor is set to its
    /// number by the transition.
    MergePendingCommit { seq: u64 },
    /// Records the number the instance gave a member's pending commit,
    /// merged once the reading reaches it (invariant 4).
    AcknowledgePending { seq: u64 },
    /// Sends the pending commit again, as the same bytes.
    ResendPendingCommit,
    /// Reads the sequence up to the instance's epoch, then builds a
    /// member's commit again if one is still needed: a removal of the
    /// server waiting, or the leaf's update due (review of v2, c).
    RebuildPendingCommit,
    /// Processes the Welcomes of the conversation waiting in the inbox, by
    /// the rules of the inbox (review of v2, d): one of an older generation
    /// than the conversation's, or of its generation once joined, is
    /// acknowledged and dropped; another is joined, the earlier local
    /// state of the group deleted in the join's transaction (OpenMLS
    /// refuses a Welcome over an existing group).
    JoinByWelcome,
    /// Reads the list again; its rows come back as [`Trigger::Listed`].
    ReadList,
    /// Records the alarm, in the transition's transaction: kept apart, and
    /// never erased by a transition.
    RecordAlarm {
        cause: AlarmCause,
        device: Option<Uuid>,
        user: Option<Uuid>,
    },
    /// Acknowledges and drops the Welcomes of the conversation waiting in
    /// the inbox, unprocessed.
    DropWelcomes,
    /// Queued after the reading: whether this device's state of the group
    /// holds its own removal (the list said it is not a member, which may
    /// be stale).
    CheckRemoval,
    /// Queued after the actions before it (after a reading): `Trigger`.
    Then(Trigger),
    /// Reads the sequence to its end, then `Trigger`; never if the reading
    /// stopped short (not sent, no answer), which is tried again (review
    /// of a8b802d..da59e63, minor 1).
    ReadThen(Trigger),
    /// Sends a `Heartbeat` as this conversation's own barrier, the list
    /// read before it (review of v2, e): only a barrier sent after the
    /// conversation entered `AwaitingWelcome` concludes that no Welcome
    /// comes.
    Barrier,
    /// Builds an external commit and keeps it (the earlier local state of
    /// the group deleted in the same transaction).
    ExternalCommit(CommitKind),
    /// Records a resync caused by `OutOfSync`.
    RecordResync,
    /// Writes the numbers between the cursor and the external commit's as
    /// a gap, once it is accepted: after a resync, and after a device that
    /// was a member before comes back (review of a8b802d..da59e63, 3).
    WriteGap,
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

/// Joined by a Welcome, from any state that processes one.
fn joined_by_welcome(
    conversation: &Conversation,
    pending: Option<CommitKind>,
    joined_seq: u64,
    generation: u64,
) -> Step {
    let mut next = conversation.clone();
    next.generation = generation;
    next.cursor = joined_seq;
    next.acked_seq = next.acked_seq.min(joined_seq);
    next.tries = None;
    next.failed_epoch = None;
    next.report = Report::None;
    next.report_sends = 0;
    next.creations_refused = 0;
    let mut actions = Vec::new();
    if pending.is_some() {
        actions.push(Action::DropPendingCommit);
    }
    // Read first: the leaf's update is built at the group's epoch, never at
    // the Welcome's when other commits followed it (the creator's own
    // update does, at once).
    actions.extend([Action::Read, Action::UpdateDue]);
    Step::to(&next, State::Joined, &actions)
}

/// `actions`, then the inbox's Welcomes if one waits.
fn then_inbox(context: Context, actions: &[Action]) -> Vec<Action> {
    let mut actions = actions.to_vec();
    if context.welcome_waiting {
        actions.push(Action::JoinByWelcome);
    }
    actions
}

/// The kind of external commit of `state`.
fn external_kind(state: State) -> CommitKind {
    if state == State::Resyncing {
        CommitKind::Resync
    } else {
        CommitKind::Join
    }
}

/// An external commit that waited for another epoch is tried again.
fn try_again(conversation: &Conversation) -> Step {
    let mut next = conversation.clone();
    next.failed_epoch = None;
    next.tries = None;
    let kind = external_kind(conversation.state);
    Step::to(&next, conversation.state, &[Action::ExternalCommit(kind)])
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
    let alarmed = state == State::Broken(BrokenCause::Alarm);
    // Global transitions, before any other.
    match trigger {
        Trigger::Recreate if alarmed => {
            // Nothing takes a conversation out of an alarm by itself
            // (review of a19dd6d..a8b802d, 2): the recreation is noted, and
            // applied once the user lifted the alarm (task 11).
            let mut next = conversation.clone();
            next.recreation_requested = true;
            return Step::stay(&next);
        }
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
        Trigger::Alarm {
            cause,
            device,
            user,
        } => {
            let mut actions = Vec::new();
            if pending.is_some() {
                actions.push(DropPendingCommit);
            }
            actions.push(RecordAlarm {
                cause,
                device,
                user,
            });
            return Step::to(conversation, State::Broken(BrokenCause::Alarm), &actions);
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
    // A later generation in the list (review of a19dd6d..a8b802d, minor 4):
    // recreated by another device, its Welcome perhaps dropped from a full
    // inbox. The earlier group is deleted; the device waits for a Welcome
    // (with its own barrier) or joins by external commit.
    if let Trigger::Listed(listed) = trigger
        && let Some((generation, _)) = listed.group
        && generation > conversation.generation
        && !matches!(state, State::NoGroup | State::Creating)
        && !alarmed
    {
        let mut next = conversation.clone();
        next.generation = generation;
        next.tries = None;
        next.failed_epoch = None;
        next.report = Report::None;
        next.report_sends = 0;
        let mut actions = Vec::new();
        if pending.is_some() {
            actions.push(DropPendingCommit);
        }
        actions.push(DeleteGroup);
        if listed.joined {
            actions.push(Barrier);
            return Step::to(&next, State::AwaitingWelcome, &actions);
        }
        next.state = State::Outside;
        let mut joined = step(&next, None, context, trigger);
        actions.extend(joined.actions);
        joined.actions = actions;
        return joined;
    }
    match (state, trigger) {
        // An alarm: no way out by itself (review of a19dd6d..a8b802d, 2).
        // A Welcome is acknowledged and dropped, never counted on: after
        // the user's action, the way out is an external commit or a
        // recreation.
        (State::Broken(BrokenCause::Alarm), Trigger::Welcome) => {
            Step::to(conversation, state, &[DropWelcomes])
        }
        (State::Broken(BrokenCause::Alarm), _) => Step::stay(conversation),
        // Otherwise a broken conversation (too many resyncs, not a security
        // event), or one to recreate, takes a Welcome (the rules of the
        // inbox: in practice a later generation, recreated by another
        // device) and otherwise waits for tasks 10c and 11.
        (State::Broken(_) | State::NeedsRecreation, Trigger::Welcome) => {
            Step::to(conversation, state, &[JoinByWelcome])
        }
        (
            State::Broken(_) | State::NeedsRecreation,
            Trigger::WelcomeJoined {
                joined_seq,
                generation,
            },
        ) => joined_by_welcome(conversation, pending, joined_seq, generation),
        (State::Broken(_) | State::NeedsRecreation, _) => Step::stay(conversation),

        // --- No group ---
        (State::NoGroup, Trigger::Reserved)
            if !conversation.read_only
                && context.minor >= 9
                && conversation.creations_refused < CREATIONS =>
        {
            Step::to(conversation, State::Creating, &[Create])
        }
        (State::NoGroup, Trigger::Listed(listed)) => match listed.group {
            None if !conversation.read_only
                && context.minor >= 9
                && conversation.creations_refused < CREATIONS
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
                    // Its own barrier: the pass's may have been sent before
                    // this entry (review of v2, e).
                    Step::to(&next, State::AwaitingWelcome, &[Barrier])
                } else {
                    // Outside the group, the device joins by itself at once.
                    next.state = State::Outside;
                    step(&next, pending, context, trigger)
                }
            }
        },
        (State::NoGroup, Trigger::Welcome) => Step::to(conversation, state, &[JoinByWelcome]),
        // A creation that could not be made (review of a19dd6d..a8b802d, 6):
        // tried again after a change of circumstances, at most once a day,
        // or when the user asks.
        (State::NoGroup, Trigger::CircumstancesChanged)
            if conversation.creation_failed()
                && conversation
                    .creations_reset_at_ms
                    .is_none_or(|at| context.now_ms >= at.saturating_add(CREATIONS_RESET_MS)) =>
        {
            let mut next = conversation.clone();
            next.creations_refused = 0;
            next.creations_reset_at_ms = Some(context.now_ms);
            Step::to(&next, state, &[ReadList])
        }
        (State::NoGroup, Trigger::RetryCreation)
            if conversation.creation_failed() && !conversation.read_only && context.minor >= 9 =>
        {
            let mut next = conversation.clone();
            next.creations_refused = 0;
            Step::to(&next, State::Creating, &[Create])
        }

        // --- Creating ---
        (State::Creating, Trigger::CommitAnswered(Answer::Accepted { seq })) => {
            // Its creation won: a Welcome that waited for it is dropped.
            let mut next = conversation.clone();
            next.creations_refused = 0;
            next.cursor = seq;
            next.acked_seq = next.acked_seq.min(seq);
            Step::to(
                &next,
                State::Joined,
                &then_inbox(context, &[MergePendingCommit { seq }, UpdateDue]),
            )
        }
        (State::Creating, Trigger::CommitAnswered(Answer::Unknown))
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
        ) => {
            // Another device's creation won: joined by its Welcome if one
            // waits, else the state taken again from the list (review of
            // v2, d and e).
            let actions: &[Action] = if context.welcome_waiting {
                &[DropPendingCommit, DeleteGroup, JoinByWelcome]
            } else {
                &[DropPendingCommit, DeleteGroup, ReadList]
            };
            Step::to(conversation, State::NoGroup, actions)
        }
        (
            State::Creating,
            Trigger::CommitAnswered(Answer::Refused {
                code: Refusal::InvalidCommit,
                ..
            }),
        ) => {
            // Made again once with new KeyPackages, then left to another
            // device (review of v2, a).
            let mut next = conversation.clone();
            next.creations_refused = next.creations_refused.saturating_add(1);
            if next.creations_refused >= CREATIONS {
                Step::to(
                    &next,
                    State::NoGroup,
                    &then_inbox(context, &[DropPendingCommit, DeleteGroup]),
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

        // --- Welcomes (review of v2, d) ---
        // Processed in every state, except while its own first commit or an
        // external commit waits for its outcome; the action drops one of
        // an older generation, or of the same once joined.
        (
            State::AwaitingWelcome
            | State::Outside
            | State::Unjoinable
            | State::Joined
            | State::BeingRemoved { .. },
            Trigger::Welcome,
        ) => Step::to(conversation, state, &[JoinByWelcome]),
        (
            State::NoGroup
            | State::AwaitingWelcome
            | State::Outside
            | State::Unjoinable
            | State::Joined
            | State::BeingRemoved { .. }
            | State::Resyncing
            | State::Joining,
            Trigger::WelcomeJoined {
                joined_seq,
                generation,
            },
        ) => joined_by_welcome(conversation, pending, joined_seq, generation),

        // --- Awaiting a Welcome ---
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
        // The instance lets a device being removed read up to its removal:
        // read, then see whether its state holds its own removal (the
        // proposal may have been read already). A refused request, the
        // list, or `JoinConversation` (review of a19dd6d..a8b802d, 1).
        (State::Joined, Trigger::NotAMember) => {
            Step::to(conversation, state, &[PauseOutbox, Read, CheckRemoval])
        }
        (State::Joined, Trigger::Listed(listed)) if listed.group.is_some() && !listed.joined => {
            Step::to(conversation, state, &[PauseOutbox, Read, CheckRemoval])
        }
        // The instance says it is not in the group: read what it allows,
        // then join (`RemovalReached` once the reading reached its end).
        (State::Joined, Trigger::JoinConversation) => Step::to(
            conversation,
            state,
            &[PauseOutbox, ReadThen(Trigger::RemovalReached)],
        ),
        (State::Joined, Trigger::CommitNeeded) if pending.is_none() => {
            Step::to(conversation, state, &[RebuildPendingCommit])
        }
        (State::Joined, Trigger::CommitAnswered(Answer::Accepted { seq })) => {
            // A member's commit merges when the reading reaches its number
            // (invariant 4): recorded, and the sequence read at once, even
            // ahead of the cursor (review of v2, minor 4).
            Step::to(conversation, state, &[AcknowledgePending { seq }, Read])
        }
        (State::Joined, Trigger::CommitAnswered(Answer::Unknown))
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
            // Built again once the sequence is read up to the winning
            // commit (review of a19dd6d..a8b802d, minor 3).
            &[DropPendingCommit, Read, Then(Trigger::CommitNeeded)],
        ),
        (
            State::Joined,
            Trigger::CommitAnswered(Answer::Refused {
                code: Refusal::NotAMember,
                ..
            }),
        ) => Step::to(
            conversation,
            state,
            &[DropPendingCommit, PauseOutbox, Read, CheckRemoval],
        ),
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
            next.cursor = seq;
            next.acked_seq = next.acked_seq.min(seq);
            // A leaf from an external commit: no update due. A Welcome that
            // waited for the outcome is dropped. The numbers missed are a
            // visible gap, after a resync or when a device that was a
            // member comes back (its cursor past 0); a new device has no
            // history before it joined (ADR 0006).
            let actions: &[Action] = if state == State::Resyncing || conversation.cursor > 0 {
                &[WriteGap, MergePendingCommit { seq }, Read]
            } else {
                &[MergePendingCommit { seq }, Read]
            };
            Step::to(&next, State::Joined, &then_inbox(context, actions))
        }
        // Refused, a Welcome waiting for the outcome: joined by it first,
        // the refusal not counted (review of v2, d).
        (
            State::Resyncing | State::Joining,
            Trigger::CommitAnswered(Answer::Refused {
                code:
                    Refusal::StaleEpoch | Refusal::RateLimited | Refusal::Other | Refusal::InvalidCommit,
                ..
            }),
        )
        | (State::Resyncing | State::Joining, Trigger::JoinExpired)
            if context.welcome_waiting =>
        {
            let actions: &[Action] = if pending.is_some() {
                &[DropPendingCommit, JoinByWelcome]
            } else {
                &[JoinByWelcome]
            };
            Step::to(conversation, state, actions)
        }
        // The Welcome failed: the external commit is built again, unless it
        // waits for another epoch.
        (State::Resyncing | State::Joining, Trigger::WelcomeFailed)
            if pending.is_none() && conversation.failed_epoch.is_none() =>
        {
            Step::to(conversation, state, &[ExternalCommit(external_kind(state))])
        }
        (State::Resyncing | State::Joining, Trigger::CommitAnswered(Answer::Unknown)) => {
            Step::to(conversation, state, &[ResendPendingCommit])
        }
        // Past the retention since its first send (review of v2, minor 2):
        // a creation or an external commit is abandoned and the device
        // resyncs from the list or by a new external commit; a member's one
        // (looked for in the sequence first) is built again if still needed.
        (State::Creating, Trigger::PendingExpired) => Step::to(
            conversation,
            State::NoGroup,
            &[DropPendingCommit, DeleteGroup, ReadList],
        ),
        (State::Joined, Trigger::PendingExpired) if pending.is_some() => Step::to(
            conversation,
            state,
            &[DropPendingCommit, Then(Trigger::CommitNeeded)],
        ),
        (State::Resyncing | State::Joining, Trigger::PendingExpired) if pending.is_some() => {
            let mut next = conversation.clone();
            next.tries = None;
            Step::to(
                &next,
                state,
                &[DropPendingCommit, ExternalCommit(external_kind(state))],
            )
        }
        (
            State::Resyncing | State::Joining,
            Trigger::CommitAnswered(Answer::Refused {
                code: Refusal::StaleEpoch | Refusal::RateLimited | Refusal::Other,
                ..
            }),
        ) => {
            let kind = external_kind(state);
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
        // Waiting for another epoch after its tries (review of v2, minor
        // 7): the list at another epoch, a number of the sequence at
        // another epoch, or `JoinConversation`, tries again.
        (State::Resyncing | State::Joining, Trigger::Listed(listed))
            if pending.is_none()
                && conversation.failed_epoch.is_some()
                && listed_epoch(&listed) != conversation.failed_epoch =>
        {
            try_again(conversation)
        }
        (State::Resyncing | State::Joining, Trigger::EpochSeen { epoch })
            if pending.is_none()
                && conversation.failed_epoch.is_some()
                && Some(epoch) != conversation.failed_epoch =>
        {
            try_again(conversation)
        }
        (State::Resyncing | State::Joining, Trigger::JoinConversation)
            if pending.is_none() && conversation.failed_epoch.is_some() =>
        {
            try_again(conversation)
        }
        // A Welcome of the current generation while an external commit is
        // pending waits for its outcome (the inbox rules); without one, it
        // joins.
        (State::Resyncing | State::Joining, Trigger::Welcome) if pending.is_none() => {
            Step::to(conversation, state, &[JoinByWelcome])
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
