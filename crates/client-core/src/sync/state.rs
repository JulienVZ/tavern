// SPDX-License-Identifier: AGPL-3.0-or-later

//! The transition table of a conversation (ADR 0019, tasks 10b and 10c): a pure
//! function from a conversation, what happened, and what the engine knows
//! of the instance, to the next state and what to do. The actor writes the
//! new state in the transaction of the MLS operation that caused it, then
//! does the actions.

use uuid::Uuid;

use crate::local::sync::{
    AlarmCause, BrokenCause, CommitKind, Conversation, Outdated, Recreation, RecreationCause,
    Report, ResyncRetry, State,
};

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
/// A leaf is updated at least this often (ADR 0019, section 9).
pub(crate) const LEAF_PERIOD_MS: u64 = 7 * DAY_MS;
/// A device updates its leaf after sending this many messages since its
/// last update (decision 3 of task 10c).
pub(crate) const MESSAGES_PER_UPDATE: u32 = 100;

impl Conversation {
    /// The conversation could not be created (or recreated): this device
    /// creates no more until the circumstances change or the user tries
    /// again.
    pub(crate) fn creation_failed(&self) -> bool {
        matches!(self.state, State::NoGroup | State::NeedsRecreation)
            && self.creations_refused >= CREATIONS
    }

    /// Whether this device's pending first commit is a recreation.
    fn recreating(&self) -> bool {
        self.state == State::Creating && self.recreation.is_some()
    }
}

/// The recreation the list asks for (review of the plan of 10c, I1): the
/// first generation of the instance generation after a restore if the
/// conversation has no group, or one of an earlier instance generation;
/// else the next generation of the listed one (a dead group). `None` past
/// the generations that fit.
pub(crate) fn recreation_asked(
    listed_generation: Option<u64>,
    instance_generation: u64,
) -> Option<(u64, RecreationCause)> {
    let restore = || {
        tavern_protocol::group_generation::after_restore(instance_generation)
            .map(|target| (u64::from(target), RecreationCause::Restore))
    };
    match listed_generation {
        None => restore(),
        Some(generation) if generation >> 16 < instance_generation => restore(),
        Some(generation) => {
            let current = u32::try_from(generation).ok()?;
            tavern_protocol::group_generation::next(current)
                .map(|target| (u64::from(target), RecreationCause::DeadGroup))
        }
    }
}

/// The cause of a change from generation `left` to `entered`, when the
/// device did not make it itself: a restore if the instance generation
/// changed (rule C).
fn cause_of_change(left: u64, entered: u64) -> Option<RecreationCause> {
    (entered >> 16 > left >> 16).then_some(RecreationCause::Restore)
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
    /// The instance generation of the last `Connected` (review of the plan
    /// of 10c, C: taken from the event, never from the store).
    pub(crate) instance_generation: u64,
    /// For the user's lifting of an alarm (task 11): an alarm only keeping
    /// the pinned key lifts is open in the conversation; for keeping the
    /// pinned key, an alarm stays open beyond those it lifts (review of
    /// plan v2, Im4). Read in the transaction of the decision.
    pub(crate) alarms_left: bool,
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
    /// `RecreateConversation`, or `GROUP_RECREATION_REQUIRED`: the list is
    /// read again, and only the list starts a recreation (review of the plan
    /// of 10c, I1).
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
    /// The old group's sequence was read to its end (review of the plan of
    /// 10c, B): this device may claim from this time, by its rank.
    OldRead { not_before_ms: u64 },
    /// The conditions of a recreation are to be checked again: a pass, a
    /// friendship or a device list that changed, the time of its rank.
    RecreationDue,
    /// This device kept its recreation's commit (the old group deleted in
    /// the same transaction).
    RecreationKept,
    /// The claim of a recreation was refused `FORBIDDEN`: the users are no
    /// longer friends (review of the plan of 10c, I4).
    ClaimRefused,
    /// The old group read to its end, the device enters the later
    /// generation the list shows (rule G).
    Adopt { generation: u64, joined: bool },
    /// The GroupInfo of an external commit is of a later generation than the
    /// conversation's (review of the plan of 10c, I8).
    LaterGroupInfo { generation: u64 },
    /// Reading found a commit of a later generation of this conversation:
    /// a recreation, never `OutOfSync`.
    LaterGeneration,
    /// The user retries a conversation broken by its resyncs (decision 4).
    RetryResync,
    /// The user asks for the recreation of a conversation whose retry
    /// failed (decision 4).
    RecreateRequested,
    /// The user lifted the alarms of the conversation that a plain lifting
    /// lifts (task 11, D3'): refused while one that only keeping the
    /// pinned key lifts is open (`Context::alarms_left`).
    AlarmLifted,
    /// The user kept the pinned key of `user` for the alarms of `cause`
    /// (task 11, C1): every change of that user for that cause kept, its
    /// alarms lifted, and the pinned keys recreate the group.
    KeptPinned { user: Uuid, cause: AlarmCause },
    /// The GroupInfo of an external commit, at `epoch`, is of a generation
    /// up to the one at which the user kept the pinned keys: never joined
    /// (review of plan v2, Im5), nor tried again before another epoch.
    KeptGeneration { epoch: u64 },
    /// A certificate of a later version than this client reads (issue #13):
    /// the conversation waits for an update; `from_ms`, when the first
    /// message it cannot read was sent (or its Welcome received).
    ClientOutdated { from_ms: Option<u64> },
    /// This client is another version than the one that found a certificate
    /// it could not read (D6).
    ClientUpdated,
    /// A pass: what waits for an update of the client is tried again (the
    /// Welcome, the external commit; the reading is the pass's own).
    OutdatedRetry,
    /// The time to check the leaf's age has come (every 24 hours, and at
    /// each `Connected`).
    LeafCheck,
    /// The instance accepted a message this device sent.
    MessageSent,
}

/// What follows the reading of an old group's sequence to its end.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum AfterOldRead {
    /// The recreation is scheduled by this device's rank: `OldRead`.
    Schedule,
    /// The later generation is entered: `Adopt`.
    Adopt { generation: u64, joined: bool },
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
    /// Reads the old group's sequence to its end, moving only the cursor
    /// (review of the plan of 10c, B): no transition comes of what it
    /// finds, a refusal or a sequence gone counts as its end; then what
    /// follows.
    ReadOld(AfterOldRead),
    /// Checks, just before claiming, that no Welcome of the target waits
    /// and that the list shows no generation as late (rule D), then claims
    /// and builds the recreation, keeps it and deletes the old group in one
    /// transaction (`RecreationKept`).
    Recreate,
    /// Deletes this device's own group at the recreation's target, before
    /// the transition: its recreation was lost or abandoned.
    DeleteTarget,
    /// Sends the pending commit again, as the same bytes, after this wait
    /// (`RATE_LIMITED`'s, review of the plan of 10c, I2).
    ResendAfter { wait_ms: u32 },
    /// Writes the line of the generation entered at `seq` (rule C).
    GenerationLine {
        seq: u64,
        generation: u64,
        cause: Option<RecreationCause>,
    },
    /// Lifts the conversation's open alarms that a plain lifting lifts
    /// (task 11, D3').
    LiftAlarms,
    /// Keeps every change of `user`'s keys for `cause` not kept yet, and
    /// lifts the conversation's alarms of that user and cause (task 11,
    /// C1; review of plan v2, Im3).
    KeepPinned { user: Uuid, cause: AlarmCause },
    /// Sends what waits (the pending commit, else the outbox).
    Flush,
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

/// Whether this device's leaf is due for an update (decision 3 of task
/// 10c): never updated as far as it knows, updated 7 days ago or more, or
/// 100 messages sent since.
pub(crate) fn leaf_due(conversation: &Conversation, now_ms: u64) -> bool {
    conversation
        .leaf_updated_at_ms
        .is_none_or(|at| now_ms >= at.saturating_add(LEAF_PERIOD_MS))
        || conversation.sent_since_update >= MESSAGES_PER_UPDATE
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

/// The line of the generation entered at `seq`, if the device left an
/// earlier one for it (rule C): the generation it left and why, noted when
/// it left, or its recreation's, else the one it read before.
fn generation_line(conversation: &Conversation, seq: u64, generation: u64) -> Option<Action> {
    let (left, cause) = match (conversation.left, conversation.recreation) {
        (Some(left), _) => left,
        (None, Some(recreation)) => (conversation.generation, Some(recreation.cause)),
        // A device that read an earlier generation (never a new one).
        (None, None) if conversation.cursor > 0 && generation > conversation.generation => {
            (conversation.generation, None)
        }
        (None, None) => return None,
    };
    (generation > left).then(|| Action::GenerationLine {
        seq,
        generation,
        cause: cause.or_else(|| cause_of_change(left, generation)),
    })
}

/// Where the history of a device that never read the conversation starts,
/// joined at `seq`: 0 (all of it) at the creation's commit, the first
/// number of the sequence.
fn history_from(seq: u64) -> u64 {
    if seq > 1 { seq } else { 0 }
}

/// Joined by a Welcome, from any state that processes one.
fn joined_by_welcome(
    conversation: &Conversation,
    pending: Option<CommitKind>,
    joined_seq: u64,
    generation: u64,
) -> Step {
    let line = generation_line(conversation, joined_seq, generation);
    let mut next = conversation.clone();
    next.generation = generation;
    next.recreation = None;
    next.left = None;
    if conversation.cursor == 0 {
        // A device that never read this conversation: added after its
        // start, what came before is not available here (ADR 0006).
        next.history_from = history_from(joined_seq);
    }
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
    actions.extend(line);
    // Read first: the leaf's update is built at the group's epoch, never at
    // the Welcome's when other commits followed it (the creator's own
    // update does, at once).
    actions.extend([Action::Read, Action::UpdateDue]);
    Step::to(&next, State::Joined, &actions)
}

/// The list asks for a recreation (review of the plan of 10c, I1 and I2):
/// its target from the list and the instance generation of `Connected`.
fn needs_recreation(
    conversation: &Conversation,
    pending: Option<CommitKind>,
    context: Context,
    listed: Listed,
) -> Step {
    let mut next = conversation.clone();
    next.read_only = listed.read_only;
    let Some((target, cause)) = recreation_asked(
        listed.group.map(|(generation, _)| generation),
        context.instance_generation,
    ) else {
        return Step::stay(&next);
    };
    // A target this device holds already, or one before it: a list read
    // before its recreation (or another's) was recorded; the next reading
    // tells (found by the end-to-end test of a restore).
    if target <= conversation.generation {
        return Step::stay(&next);
    }
    let same = conversation
        .recreation
        .is_some_and(|recreation| recreation.target == target);
    // Its own recreation at that target waits for its answer, never
    // abandoned for new claims (I2).
    if conversation.recreating() && same {
        return Step::stay(&next);
    }
    // Checked again at each pass (review of the plan of 10c, minor 6).
    if conversation.state == State::NeedsRecreation && same {
        return recreation_due(&next, context);
    }
    let mut actions = Vec::new();
    if pending.is_some() {
        actions.push(Action::DropPendingCommit);
    }
    if conversation.recreating() {
        actions.push(Action::DeleteTarget);
    } else if conversation.state == State::Creating {
        actions.push(Action::DeleteGroup);
    }
    next.recreation = Some(Recreation {
        target,
        cause,
        not_before_ms: None,
        old_read: false,
    });
    next.creations_refused = 0;
    next.tries = None;
    next.failed_epoch = None;
    next.report = Report::None;
    next.report_sends = 0;
    next.resync_retry = ResyncRetry::None;
    actions.push(Action::ReadOld(AfterOldRead::Schedule));
    Step::to(&next, State::NeedsRecreation, &actions)
}

/// The conditions of a recreation checked again (review of the plan of
/// 10c, minor 6): the old sequence read, writable, an instance that takes
/// it, not given up, and this device's time by its rank. The connection
/// and the keys are the engine's to check.
fn recreation_due(conversation: &Conversation, context: Context) -> Step {
    let Some(recreation) = conversation.recreation else {
        return Step::stay(conversation);
    };
    if !recreation.old_read {
        return Step::to(
            conversation,
            conversation.state,
            &[Action::ReadOld(AfterOldRead::Schedule)],
        );
    }
    if conversation.read_only
        || context.minor < 9
        || conversation.creation_failed()
        || recreation
            .not_before_ms
            .is_none_or(|at| context.now_ms < at)
    {
        return Step::stay(conversation);
    }
    Step::to(conversation, conversation.state, &[Action::Recreate])
}

/// The device enters the later generation `generation` (rule G), the old
/// group read to its end and deleted, no gap written and no resync counted:
/// it waits for its Welcome, with its own barrier, or joins by external
/// commit.
fn adopt(
    conversation: &Conversation,
    pending: Option<CommitKind>,
    context: Context,
    generation: u64,
    joined: bool,
) -> Step {
    let mut next = conversation.clone();
    let cause = conversation
        .recreation
        .map(|recreation| recreation.cause)
        .or_else(|| cause_of_change(conversation.generation, generation));
    next.left = Some(
        conversation
            .left
            .unwrap_or((conversation.generation, cause)),
    );
    next.generation = generation;
    next.recreation = None;
    next.resync_retry = ResyncRetry::None;
    next.creations_refused = 0;
    next.tries = None;
    next.failed_epoch = None;
    next.report = Report::None;
    next.report_sends = 0;
    let mut actions = Vec::new();
    if pending.is_some() {
        actions.push(Action::DropPendingCommit);
    }
    if conversation.recreating() {
        actions.push(Action::DeleteTarget);
    } else {
        actions.push(Action::DeleteGroup);
    }
    if joined {
        actions.push(Action::Barrier);
        return Step::to(
            &next,
            State::AwaitingWelcome,
            &then_inbox(context, &actions),
        );
    }
    if !next.read_only && context.minor >= 9 {
        actions.push(Action::ExternalCommit(CommitKind::Join));
        return Step::to(&next, State::Joining, &actions);
    }
    Step::to(&next, State::Outside, &actions)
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
    let mut next = transition(conversation, pending, context, trigger);
    let entered = &mut next.conversation;
    if entered.state == State::Joined {
        // Joined in a generation after the one the user kept the pinned
        // keys at (task 11, invariant 9): done.
        if entered
            .recreate_pinned
            .is_some_and(|kept| entered.generation > kept)
        {
            entered.recreate_pinned = None;
            entered.recreate_cause = None;
        }
        // A join made (issue #13): the group holds no certificate this
        // client cannot read; reading may find one again.
        let joined = match trigger {
            Trigger::WelcomeJoined { .. } => true,
            Trigger::CommitAnswered(Answer::Accepted { .. }) => matches!(
                conversation.state,
                State::Creating | State::Joining | State::Resyncing
            ),
            _ => false,
        };
        if joined {
            entered.client_outdated = None;
        }
    }
    next
}

/// A certificate this client cannot read (issue #13): the state kept, the
/// conversation waits for an update, from the oldest message it cannot
/// read.
fn outdated(conversation: &Conversation, context: Context, from_ms: Option<u64>) -> Step {
    let mut next = conversation.clone();
    let earlier = conversation.client_outdated;
    next.client_outdated = Some(Outdated {
        since_ms: earlier.map_or(context.now_ms, |outdated| outdated.since_ms),
        from_ms: match (earlier.and_then(|outdated| outdated.from_ms), from_ms) {
            (Some(earlier), Some(from)) => Some(earlier.min(from)),
            (earlier, from) => earlier.or(from),
        },
    });
    Step::stay(&next)
}

/// While a conversation waits for an update of the client (issue #13):
/// nothing new starts, neither a reading of a notification (the actor's),
/// nor a join, a commit or a recreation; what was sent is still answered,
/// the user's decisions still apply. `None`: the trigger goes on.
fn while_outdated(
    conversation: &Conversation,
    pending: Option<CommitKind>,
    context: Context,
    trigger: Trigger,
) -> Option<Step> {
    use Action::*;
    let state = conversation.state;
    // What waited, in this order (D6): the inbox, the reading, the external
    // commit; then what is to send.
    let again = |actions: &mut Vec<Action>| {
        if context.welcome_waiting {
            actions.push(JoinByWelcome);
        }
        if matches!(state, State::Joining | State::Resyncing)
            && pending.is_none()
            && conversation.failed_epoch.is_none()
        {
            actions.push(ExternalCommit(external_kind(state)));
        }
    };
    match trigger {
        Trigger::ClientUpdated => {
            let mut next = conversation.clone();
            next.client_outdated = None;
            if state == State::Broken(BrokenCause::Alarm) {
                return Some(Step::stay(&next));
            }
            let mut actions = Vec::new();
            if context.welcome_waiting {
                actions.push(JoinByWelcome);
            }
            if matches!(state, State::Joined | State::BeingRemoved { .. }) {
                actions.push(Read);
            }
            if matches!(state, State::Joining | State::Resyncing)
                && pending.is_none()
                && conversation.failed_epoch.is_none()
            {
                actions.push(ExternalCommit(external_kind(state)));
            }
            actions.push(Flush);
            Some(Step::to(&next, state, &actions))
        }
        // The pass reads by itself; the Welcome and the external commit are
        // tried again (the GroupInfo may no longer hold the later device).
        Trigger::OutdatedRetry => {
            if state == State::Broken(BrokenCause::Alarm) {
                return Some(Step::stay(conversation));
            }
            let mut actions = Vec::new();
            again(&mut actions);
            Some(Step::to(conversation, state, &actions))
        }
        Trigger::Listed(listed) => {
            let mut next = conversation.clone();
            next.read_only = listed.read_only;
            Some(Step::stay(&next))
        }
        // The message that stopped it is gone (past the retention): a gap,
        // and the resync it starts, not counted in the bounds.
        Trigger::Gap
        | Trigger::WelcomeJoined { .. }
        | Trigger::CommitAnswered(_)
        | Trigger::Reported(_)
        | Trigger::PendingExpired
        | Trigger::AlarmLifted
        | Trigger::KeptPinned { .. } => None,
        _ => Some(Step::stay(conversation)),
    }
}

/// Where the user kept the pinned keys at generation `kept` (task 11, C1;
/// review of plan v2, Im5): no generation up to it is joined again, by any
/// path; the list gives a later one to join, or a recreation with the
/// pinned keys at rank 0. `None`: the trigger goes on.
fn kept_pinned(
    conversation: &Conversation,
    pending: Option<CommitKind>,
    context: Context,
    trigger: Trigger,
    kept: u64,
) -> Option<Step> {
    use Action::*;
    let state = conversation.state;
    let outside = |conversation: &Conversation| {
        let mut actions = Vec::new();
        if pending.is_some() {
            actions.push(DropPendingCommit);
        }
        actions.push(ReadList);
        let mut next = conversation.clone();
        next.tries = None;
        next.failed_epoch = None;
        Step::to(&next, State::Outside, &actions)
    };
    match trigger {
        Trigger::Listed(listed) => {
            let (generation, _) = listed.group?;
            if generation > kept {
                return None;
            }
            let mut next = conversation.clone();
            next.read_only = listed.read_only;
            match state {
                // Its pending commit is its recreation, answered by the
                // instance; one in the list is checked again (Im6).
                State::Creating => None,
                State::NeedsRecreation => Some(recreation_due(&next, context)),
                State::NoGroup
                | State::Outside
                | State::Unjoinable
                | State::AwaitingWelcome
                | State::Joining
                | State::Resyncing => {
                    let target = u32::try_from(generation.max(kept))
                        .ok()
                        .and_then(tavern_protocol::group_generation::next)
                        .map(u64::from)?;
                    if target <= next.generation {
                        return Some(Step::stay(&next));
                    }
                    next.recreation = Some(Recreation {
                        target,
                        cause: RecreationCause::UserRequest,
                        not_before_ms: None,
                        old_read: false,
                    });
                    next.creations_refused = 0;
                    next.tries = None;
                    next.failed_epoch = None;
                    next.report = Report::None;
                    next.report_sends = 0;
                    let mut actions = Vec::new();
                    if pending.is_some() {
                        actions.push(DropPendingCommit);
                    }
                    actions.push(ReadOld(AfterOldRead::Schedule));
                    Some(Step::to(&next, State::NeedsRecreation, &actions))
                }
                _ => None,
            }
        }
        // The list decides, never a direct external commit.
        Trigger::JoinConversation
            if matches!(state, State::Outside | State::Unjoinable | State::NoGroup) =>
        {
            Some(Step::to(conversation, state, &[ReadList]))
        }
        Trigger::BarrierPassed | Trigger::WelcomeFailed
            if matches!(state, State::AwaitingWelcome | State::NoGroup)
                && conversation.generation <= kept =>
        {
            Some(outside(conversation))
        }
        Trigger::KeptGeneration { epoch } => {
            let mut step = outside(conversation);
            step.conversation.failed_epoch = Some(epoch);
            Some(step)
        }
        Trigger::LaterGroupInfo { generation } | Trigger::Adopt { generation, .. }
            if generation <= kept =>
        {
            Some(Step::stay(conversation))
        }
        _ => None,
    }
}

fn transition(
    conversation: &Conversation,
    pending: Option<CommitKind>,
    context: Context,
    trigger: Trigger,
) -> Step {
    use Action::*;
    let state = conversation.state;
    let alarmed = state == State::Broken(BrokenCause::Alarm);
    // Global transitions, before any other: the alarm, then a certificate
    // this client cannot read (issue #13), before `WelcomeFailed`,
    // `BarrierPassed`, `OutOfSync` and the joins.
    match trigger {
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
        Trigger::ClientOutdated { from_ms } => return outdated(conversation, context, from_ms),
        _ => {}
    }
    match trigger {
        Trigger::Recreate
        | Trigger::Listed(Listed {
            needs_recreation: true,
            ..
        })
        | Trigger::CommitAnswered(Answer::Refused {
            code: Refusal::GroupRecreationRequired,
            ..
        }) if alarmed => {
            // Nothing takes a conversation out of an alarm by itself
            // (review of a19dd6d..a8b802d, 2): the recreation is noted, and
            // applied once the user lifted the alarm (task 11).
            let mut next = conversation.clone();
            next.recreation_requested = true;
            return Step::stay(&next);
        }
        // Told to recreate, or refused for a group the instance no longer
        // takes (to recreate, or recreated since: the same code): only the
        // list starts a recreation (review of the plan of 10c, I1).
        Trigger::Recreate
        | Trigger::CommitAnswered(Answer::Refused {
            code: Refusal::GroupRecreationRequired,
            ..
        }) => return Step::to(conversation, state, &[ReadList]),
        Trigger::Listed(
            listed @ Listed {
                needs_recreation: true,
                ..
            },
        ) if conversation.client_outdated.is_none() => {
            return needs_recreation(conversation, pending, context, listed);
        }
        _ => {}
    }
    if conversation.client_outdated.is_some()
        && let Some(step) = while_outdated(conversation, pending, context, trigger)
    {
        return step;
    }
    if let Some(kept) = conversation.recreate_pinned
        && let Some(step) = kept_pinned(conversation, pending, context, trigger, kept)
    {
        return step;
    }
    // The read-only flag follows the list in every state; it changes
    // nothing else by itself.
    let mut conversation = conversation.clone();
    if let Trigger::Listed(listed) = trigger {
        conversation.read_only = listed.read_only;
    }
    let conversation = &conversation;
    // A later generation in the list (rule G; review of a19dd6d..a8b802d,
    // minor 4): recreated by another device, its Welcome perhaps dropped
    // from a full inbox. Compared with the generation this device holds
    // (review of the plan of 10c, A). The old group's sequence is read to
    // its end first, then the device enters the later generation.
    if let Trigger::Listed(listed) = trigger
        && let Some((generation, _)) = listed.group
        && !alarmed
    {
        if conversation.recreating() {
            let target = conversation
                .recreation
                .map_or(conversation.generation, |recreation| recreation.target);
            // Equal: its own recreation's answer decides (A). Later: lost to
            // a later one; its old group was read and deleted already.
            if generation > target {
                return adopt(conversation, pending, context, generation, listed.joined);
            }
            return Step::stay(conversation);
        }
        if generation > conversation.generation
            && !matches!(state, State::NoGroup | State::Creating)
        {
            return Step::to(
                conversation,
                state,
                &[ReadOld(AfterOldRead::Adopt {
                    generation,
                    joined: listed.joined,
                })],
            );
        }
    }
    // The old group read, the later generation entered (rule G).
    if let Trigger::Adopt { generation, joined } = trigger {
        if generation > conversation.generation && !alarmed {
            return adopt(conversation, pending, context, generation, joined);
        }
        return Step::stay(conversation);
    }
    match (state, trigger) {
        // An alarm: no way out by itself (review of a19dd6d..a8b802d, 2).
        // A Welcome is acknowledged and dropped, never counted on: after
        // the user's action, the way out is an external commit or a
        // recreation.
        (State::Broken(BrokenCause::Alarm), Trigger::Welcome) => {
            Step::to(conversation, state, &[DropWelcomes])
        }
        // The user lifted the alarm (task 11; review of the plan of 10c,
        // minor 7): the local group is deleted and the device is outside;
        // the list then decides, the members all checked again as it joins.
        // A recreation noted meanwhile is applied only if the list still
        // asks for it.
        //
        // Task 11 (D3', Im4): refused while an alarm only keeping the pinned
        // key lifts is open; the conversation leaves the alarm only once no
        // alarm is open.
        (State::Broken(BrokenCause::Alarm), Trigger::AlarmLifted) => {
            if context.alarms_left {
                return Step::stay(conversation);
            }
            let mut next = conversation.clone();
            next.recreation_requested = false;
            next.recreation = None;
            next.tries = None;
            next.failed_epoch = None;
            Step::to(&next, State::Outside, &[LiftAlarms, DeleteGroup, ReadList])
        }
        // The user kept the pinned key (C1): its changes kept and its alarms
        // lifted; the recreation with the pinned keys noted for good, at the
        // generation held. Out of the alarm only once none is open (Im4).
        (State::Broken(BrokenCause::Alarm), Trigger::KeptPinned { user, cause })
            if cause.kept_only() =>
        {
            let mut next = conversation.clone();
            next.recreate_pinned = Some(
                conversation
                    .recreate_pinned
                    .map_or(conversation.generation, |kept| {
                        kept.max(conversation.generation)
                    }),
            );
            // Both kinds kept: the identity key says the more.
            next.recreate_cause = match conversation.recreate_cause {
                Some(AlarmCause::IdentityChanged) => Some(AlarmCause::IdentityChanged),
                _ => Some(cause),
            };
            if context.alarms_left {
                return Step::to(&next, state, &[KeepPinned { user, cause }]);
            }
            next.recreation_requested = false;
            next.recreation = None;
            next.tries = None;
            next.failed_epoch = None;
            Step::to(
                &next,
                State::Outside,
                &[KeepPinned { user, cause }, DeleteGroup, ReadList],
            )
        }
        (State::Broken(BrokenCause::Alarm), _) => Step::stay(conversation),
        // Broken by its resyncs (decision 4 of task 10c): the user's retry
        // resyncs once, counted, past the bounds for this one time (M5).
        // Never dropped for an instance not known yet: the external commit
        // waits for a pass with one that takes it.
        (State::Broken(BrokenCause::ResyncBounds), Trigger::RetryResync)
            if !conversation.read_only =>
        {
            let mut next = conversation.clone();
            next.resync_retry = ResyncRetry::Trying;
            next.tries = None;
            next.failed_epoch = None;
            Step::to(
                &next,
                State::Resyncing,
                &[RecordResync, ExternalCommit(CommitKind::Resync)],
            )
        }
        // Its retry failed: the recreation the user asks for, at the next
        // generation, by this device at once (rank 0, review of the plan of
        // 10c, minor 2).
        (State::Broken(BrokenCause::ResyncBounds), Trigger::RecreateRequested)
            if conversation.resync_retry == ResyncRetry::Failed =>
        {
            let Some(target) = u32::try_from(conversation.generation)
                .ok()
                .and_then(tavern_protocol::group_generation::next)
            else {
                return Step::stay(conversation);
            };
            let mut next = conversation.clone();
            next.resync_retry = ResyncRetry::None;
            next.creations_refused = 0;
            next.recreation = Some(Recreation {
                target: u64::from(target),
                cause: RecreationCause::UserRequest,
                not_before_ms: None,
                old_read: false,
            });
            Step::to(
                &next,
                State::NeedsRecreation,
                &[ReadOld(AfterOldRead::Schedule)],
            )
        }

        // --- Needs a recreation (task 10c) ---
        // While the old sequence is read, what it finds changes nothing
        // (review of the plan of 10c, B): the catch-all below.
        (State::NeedsRecreation, Trigger::OldRead { not_before_ms }) => {
            let mut next = conversation.clone();
            if let Some(recreation) = next.recreation.as_mut() {
                recreation.old_read = true;
                recreation.not_before_ms = Some(not_before_ms);
            }
            recreation_due(&next, context)
        }
        (State::NeedsRecreation, Trigger::RecreationDue) => recreation_due(conversation, context),
        (State::NeedsRecreation, Trigger::RecreationKept) if conversation.recreation.is_some() => {
            Step::to(conversation, State::Creating, &[])
        }
        // The claim refused `FORBIDDEN`: no longer friends (I4). Read-only,
        // no claim until the friendship changes and the list says so.
        (State::NeedsRecreation, Trigger::ClaimRefused) => {
            let mut next = conversation.clone();
            next.read_only = true;
            Step::stay(&next)
        }
        // Given up after its refusals: tried again on a change of
        // circumstances at most once a day, or when the user asks.
        (State::NeedsRecreation, Trigger::CircumstancesChanged)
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
        (State::NeedsRecreation, Trigger::RetryCreation) if conversation.creation_failed() => {
            let mut next = conversation.clone();
            next.creations_refused = 0;
            recreation_due(&next, context)
        }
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
        // Created without this device (it had no KeyPackage then, after a
        // restore for one): the list shows the group, and the device joins
        // by itself (found by the end-to-end test of a restore, task 10c).
        (State::NoGroup, Trigger::JoinConversation) => Step::to(conversation, state, &[ReadList]),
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

        // --- Creating: this device's recreation (task 10c) ---
        // Accepted: the recreation is its own; the conversation now holds
        // the target generation (review of the plan of 10c, A).
        (State::Creating, Trigger::CommitAnswered(Answer::Accepted { seq }))
            if conversation.recreating() =>
        {
            let recreation = conversation.recreation.unwrap_or(Recreation {
                target: conversation.generation,
                cause: RecreationCause::DeadGroup,
                not_before_ms: None,
                old_read: true,
            });
            let mut next = conversation.clone();
            next.generation = recreation.target;
            next.recreation = None;
            next.left = None;
            next.creations_refused = 0;
            // Its own commit with a path, merged (decision 3, m4).
            next.leaf_updated_at_ms = Some(context.now_ms);
            next.sent_since_update = 0;
            next.cursor = seq;
            next.acked_seq = next.acked_seq.min(seq);
            Step::to(
                &next,
                State::Joined,
                &then_inbox(
                    context,
                    &[
                        MergePendingCommit { seq },
                        GenerationLine {
                            seq,
                            generation: recreation.target,
                            cause: Some(recreation.cause),
                        },
                        UpdateDue,
                    ],
                ),
            )
        }
        // `RATE_LIMITED` (the hourly limit of a user's request): the same
        // bytes after the wait, never a new claim (I2).
        (
            State::Creating,
            Trigger::CommitAnswered(Answer::Refused {
                code: Refusal::RateLimited,
                retry_after_ms,
            }),
        ) if conversation.recreating() => Step::to(
            conversation,
            state,
            &[ResendAfter {
                wait_ms: retry_after_ms,
            }],
        ),
        // Lost to another device's recreation at the same target (A): its
        // own group at the target deleted, the old sequence not read again;
        // then its Welcome, or the list (with a barrier) decides.
        (
            State::Creating,
            Trigger::CommitAnswered(Answer::Refused {
                code: Refusal::StaleEpoch,
                ..
            }),
        ) if conversation.recreating() => {
            let recreation = conversation.recreation;
            let mut next = conversation.clone();
            next.left = Some((
                conversation.generation,
                recreation.map(|recreation| recreation.cause),
            ));
            next.generation = recreation.map_or(conversation.generation, |r| r.target);
            next.recreation = None;
            next.creations_refused = 0;
            Step::to(
                &next,
                State::AwaitingWelcome,
                &then_inbox(context, &[DropPendingCommit, DeleteTarget, Barrier]),
            )
        }
        (
            State::Creating,
            Trigger::CommitAnswered(Answer::Refused {
                code: Refusal::NotFriends | Refusal::Blocked,
                ..
            }),
        ) if conversation.recreating() => {
            let mut next = conversation.clone();
            next.read_only = true;
            Step::to(
                &next,
                State::NeedsRecreation,
                &[DropPendingCommit, DeleteTarget],
            )
        }
        (
            State::Creating,
            Trigger::CommitAnswered(Answer::Refused {
                code: Refusal::InvalidCommit,
                ..
            }),
        ) if conversation.recreating() => {
            // Made again once with new KeyPackages, then given up until the
            // circumstances change or the user asks (as a creation).
            let mut next = conversation.clone();
            next.creations_refused = next.creations_refused.saturating_add(1);
            let actions = if next.creations_refused >= CREATIONS {
                then_inbox(context, &[DropPendingCommit, DeleteTarget])
            } else {
                vec![DropPendingCommit, DeleteTarget, Recreate]
            };
            Step::to(&next, State::NeedsRecreation, &actions)
        }
        (State::Creating, Trigger::PendingExpired) if conversation.recreating() => Step::to(
            conversation,
            State::NeedsRecreation,
            &[DropPendingCommit, DeleteTarget, ReadList],
        ),

        // --- Creating ---
        (State::Creating, Trigger::CommitAnswered(Answer::Accepted { seq })) => {
            // Its creation won: a Welcome that waited for it is dropped.
            let mut next = conversation.clone();
            next.creations_refused = 0;
            // Its own commit with a path, merged (decision 3, m4).
            next.leaf_updated_at_ms = Some(context.now_ms);
            next.sent_since_update = 0;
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
        // The leaf at least every 7 days, and after 100 messages this device
        // sent (decision 3 of task 10c).
        (State::Joined, Trigger::LeafCheck) => {
            if leaf_due(conversation, context.now_ms) {
                Step::to(conversation, state, &[UpdateDue])
            } else {
                Step::stay(conversation)
            }
        }
        (State::Joined, Trigger::MessageSent) => {
            let mut next = conversation.clone();
            next.sent_since_update = next.sent_since_update.saturating_add(1);
            if next.sent_since_update >= MESSAGES_PER_UPDATE {
                Step::to(&next, state, &[UpdateDue])
            } else {
                Step::stay(&next)
            }
        }
        // A commit of a later generation of this conversation in the
        // sequence: a recreation (never `OutOfSync`); the list says which.
        (
            State::Joined | State::BeingRemoved { .. } | State::AwaitingWelcome,
            Trigger::LaterGeneration,
        ) => Step::to(conversation, state, &[ReadList]),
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
            let line = generation_line(conversation, seq, conversation.generation);
            let mut next = conversation.clone();
            next.tries = None;
            next.failed_epoch = None;
            next.report = Report::None;
            next.report_sends = 0;
            next.cursor = seq;
            next.acked_seq = next.acked_seq.min(seq);
            next.left = None;
            next.resync_retry = ResyncRetry::None;
            // A leaf from an external commit, fresh: its update counted
            // from now (review of the plan of 10c, m4).
            next.leaf_updated_at_ms = Some(context.now_ms);
            next.sent_since_update = 0;
            // A Welcome that waited for the outcome is dropped. The numbers
            // missed are a visible gap, after a resync or when a device that
            // was a member comes back (its cursor past 0); a new device has
            // no history before it joined (ADR 0006). Never across a change
            // of generation: its line says that messages may be missing
            // (m3; review of the plan of 10c, B).
            let mut actions = Vec::new();
            match line {
                Some(line) => actions.push(line),
                None if state == State::Resyncing || conversation.cursor > 0 => {
                    actions.push(WriteGap);
                }
                // A new device after the start: its history says that what
                // came before is not available here.
                None => next.history_from = history_from(seq),
            }
            actions.extend([MergePendingCommit { seq }, Read]);
            Step::to(&next, State::Joined, &then_inbox(context, &actions))
        }
        // The user's retry failed (decision 4; review of the plan of 10c,
        // minor 5): broken again, never unjoinable, the recreation offered.
        (
            State::Resyncing,
            Trigger::CommitAnswered(Answer::Refused {
                code: Refusal::InvalidCommit | Refusal::NotFriends | Refusal::Blocked,
                ..
            })
            | Trigger::JoinExpired,
        ) if conversation.resync_retry == ResyncRetry::Trying && !context.welcome_waiting => {
            let mut next = conversation.clone();
            next.resync_retry = ResyncRetry::Failed;
            next.tries = None;
            next.failed_epoch = None;
            if matches!(
                trigger,
                Trigger::CommitAnswered(Answer::Refused {
                    code: Refusal::NotFriends | Refusal::Blocked,
                    ..
                })
            ) {
                next.read_only = true;
            }
            let actions: &[Action] = if pending.is_some() {
                &[DropPendingCommit]
            } else {
                &[]
            };
            Step::to(&next, State::Broken(BrokenCause::ResyncBounds), actions)
        }
        // The GroupInfo is of a later generation (I8): entered first, then
        // the external commit at it, no report.
        (State::Resyncing | State::Joining, Trigger::LaterGroupInfo { generation })
            if generation > conversation.generation =>
        {
            let mut next = conversation.clone();
            next.left = Some(conversation.left.unwrap_or((
                conversation.generation,
                cause_of_change(conversation.generation, generation),
            )));
            next.generation = generation;
            next.tries = None;
            next.failed_epoch = None;
            let actions: &[Action] = if pending.is_some() {
                &[
                    DropPendingCommit,
                    DeleteGroup,
                    ExternalCommit(external_kind(state)),
                ]
            } else {
                &[DeleteGroup, ExternalCommit(external_kind(state))]
            };
            Step::to(&next, state, actions)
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
