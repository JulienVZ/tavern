// SPDX-License-Identifier: AGPL-3.0-or-later

//! The transition table, row by row (ADR 0019, task 10b).

use uuid::Uuid;

use super::*;
use crate::local::sync::{AlarmCause, BrokenCause, CommitKind, Conversation, Report, State};

/// An alarm raised by device 7's message.
const ALARM: Trigger = Trigger::Alarm {
    cause: AlarmCause::UnknownProposal,
    device: Some(Uuid::from_u128(7)),
    user: Some(Uuid::from_u128(8)),
};
const RECORD: Action = Action::RecordAlarm {
    cause: AlarmCause::UnknownProposal,
    device: Some(Uuid::from_u128(7)),
    user: Some(Uuid::from_u128(8)),
};

const NOW_MS: u64 = 1_794_000_000_000;

fn context() -> Context {
    Context {
        minor: 9,
        now_ms: NOW_MS,
        resyncs_day: 0,
        resyncs_month: 0,
        welcome_waiting: false,
    }
}

/// [`context`], a Welcome waiting in the inbox.
fn waiting() -> Context {
    Context {
        welcome_waiting: true,
        ..context()
    }
}

fn in_state(state: State) -> Conversation {
    let mut conversation = Conversation::new(Uuid::from_u128(1), state, NOW_MS - DAY_MS);
    conversation.cursor = 10;
    conversation.acked_seq = 8;
    conversation
}

fn listed(group: Option<(u64, u64)>, joined: bool) -> Listed {
    Listed {
        group,
        joined,
        read_only: false,
        needs_recreation: false,
    }
}

fn refused(code: Refusal) -> Trigger {
    Trigger::CommitAnswered(Answer::Refused {
        code,
        retry_after_ms: 0,
    })
}

/// The state and actions after `trigger`.
fn after(
    conversation: &Conversation,
    pending: Option<CommitKind>,
    trigger: Trigger,
) -> (State, Vec<Action>) {
    let step = step(conversation, pending, context(), trigger);
    (step.conversation.state, step.actions)
}

use Action::*;

#[test]
fn global_transitions_come_first() {
    for state in [
        State::NoGroup,
        State::Creating,
        State::Joined,
        State::Resyncing,
        State::BeingRemoved { proposal: 3 },
        State::Unjoinable,
    ] {
        let conversation = in_state(state);
        assert_eq!(
            after(&conversation, Some(CommitKind::Member), Trigger::Recreate),
            (State::NeedsRecreation, vec![DropPendingCommit]),
            "{state:?}"
        );
        let mut needs = listed(Some((0, 4)), true);
        needs.needs_recreation = true;
        assert_eq!(
            after(&conversation, None, Trigger::Listed(needs)),
            (State::NeedsRecreation, vec![]),
            "{state:?}"
        );
        assert_eq!(
            after(
                &conversation,
                Some(CommitKind::Member),
                refused(Refusal::GroupRecreationRequired)
            ),
            (State::NeedsRecreation, vec![DropPendingCommit]),
            "{state:?}"
        );
        assert_eq!(
            after(&conversation, None, ALARM),
            (State::Broken(BrokenCause::Alarm), vec![RECORD]),
            "{state:?}"
        );
        assert_eq!(
            after(&conversation, Some(CommitKind::Member), ALARM),
            (
                State::Broken(BrokenCause::Alarm),
                vec![DropPendingCommit, RECORD]
            ),
            "{state:?}"
        );
    }
    // The read-only flag follows the list, and changes nothing else.
    let mut read_only = listed(Some((0, 4)), true);
    read_only.read_only = true;
    let step = step(
        &in_state(State::Joined),
        None,
        context(),
        Trigger::Listed(read_only),
    );
    assert_eq!(step.conversation.state, State::Joined);
    assert!(step.conversation.read_only);
    assert!(step.actions.is_empty());
    // Too many resyncs: not a security event. A recreation, or a Welcome
    // (`a_welcome_is_processed_in_every_state`), takes it out; nothing else.
    let broken = in_state(State::Broken(BrokenCause::ResyncBounds));
    for trigger in [Trigger::JoinConversation, Trigger::Gap, Trigger::OutOfSync] {
        assert_eq!(
            after(&broken, None, trigger),
            (State::Broken(BrokenCause::ResyncBounds), vec![])
        );
    }
    assert_eq!(
        after(&broken, None, Trigger::Recreate).0,
        State::NeedsRecreation
    );

    // Review of a19dd6d..a8b802d, 2: nothing takes a conversation out of an
    // alarm by itself. A recreation asked for is noted for later; a Welcome
    // is acknowledged and dropped; another alarm is recorded too.
    let alarmed = in_state(State::Broken(BrokenCause::Alarm));
    let mut needs = listed(Some((0, 4)), true);
    needs.needs_recreation = true;
    for trigger in [
        Trigger::Recreate,
        Trigger::Listed(needs),
        refused(Refusal::GroupRecreationRequired),
    ] {
        let step = step_of(&alarmed, None, trigger);
        assert_eq!(
            step.conversation.state,
            State::Broken(BrokenCause::Alarm),
            "{trigger:?}"
        );
        assert!(step.conversation.recreation_requested, "{trigger:?}");
        assert!(step.actions.is_empty(), "{trigger:?}");
    }
    for trigger in [
        Trigger::JoinConversation,
        Trigger::Listed(listed(Some((5, 1)), true)),
        Trigger::Listed(listed(Some((5, 1)), false)),
        Trigger::Gap,
        Trigger::WelcomeJoined {
            joined_seq: 40,
            generation: 3,
        },
        Trigger::RemovalReached,
    ] {
        assert_eq!(
            after(&alarmed, None, trigger),
            (State::Broken(BrokenCause::Alarm), vec![]),
            "{trigger:?}"
        );
    }
    assert_eq!(
        after(&alarmed, None, Trigger::Welcome),
        (State::Broken(BrokenCause::Alarm), vec![DropWelcomes])
    );
    assert_eq!(
        after(&alarmed, None, ALARM),
        (State::Broken(BrokenCause::Alarm), vec![RECORD])
    );
}

#[test]
fn a_conversation_without_a_group() {
    let conversation = in_state(State::NoGroup);
    assert_eq!(
        after(&conversation, None, Trigger::Reserved),
        (State::Creating, vec![Create])
    );
    // Created long ago without a group: any device creates it.
    assert_eq!(
        after(&conversation, None, Trigger::Listed(listed(None, false))),
        (State::Creating, vec![Create])
    );
    // First seen a minute ago: the reserving device has the time to.
    let mut recent = conversation.clone();
    recent.created_at_ms = NOW_MS - 60_000;
    assert_eq!(
        after(&recent, None, Trigger::Listed(listed(None, false))),
        (State::NoGroup, vec![])
    );
    // Read-only, or an instance older than minor 9: nothing.
    let mut read_only = listed(None, false);
    read_only.read_only = true;
    assert_eq!(
        after(&conversation, None, Trigger::Listed(read_only)),
        (State::NoGroup, vec![])
    );
    let old = Context {
        minor: 8,
        ..context()
    };
    assert_eq!(
        step(&conversation, None, old, Trigger::Reserved)
            .conversation
            .state,
        State::NoGroup
    );
    // A group made elsewhere.
    let step = step(
        &conversation,
        None,
        context(),
        Trigger::Listed(listed(Some((2, 1)), true)),
    );
    assert_eq!(step.conversation.state, State::AwaitingWelcome);
    assert_eq!(step.conversation.generation, 2);
    assert_eq!(step.actions, [Barrier], "its own barrier (review of v2, e)");
    assert_eq!(
        after(
            &conversation,
            None,
            Trigger::Listed(listed(Some((0, 1)), false))
        ),
        (State::Joining, vec![ExternalCommit(CommitKind::Join)]),
        "outside: joins at once"
    );
    // Review of v2, d: a Welcome in NoGroup is joined.
    assert_eq!(
        after(&conversation, None, Trigger::Welcome),
        (State::NoGroup, vec![JoinByWelcome])
    );
    // Review of v2, a: its creation refused twice, it leaves the creation
    // to another device.
    let mut refused_twice = conversation.clone();
    refused_twice.creations_refused = CREATIONS;
    for trigger in [Trigger::Reserved, Trigger::Listed(listed(None, false))] {
        assert_eq!(
            after(&refused_twice, None, trigger),
            (State::NoGroup, vec![]),
            "{trigger:?}"
        );
    }
    assert_eq!(
        after(&refused_twice, None, Trigger::Welcome),
        (State::NoGroup, vec![JoinByWelcome])
    );
}

#[test]
fn creating_the_group() {
    let conversation = in_state(State::Creating);
    let pending = Some(CommitKind::Creation);
    assert_eq!(
        after(
            &conversation,
            pending,
            Trigger::CommitAnswered(Answer::Accepted { seq: 1 })
        ),
        (
            State::Joined,
            vec![MergePendingCommit { seq: 1 }, UpdateDue]
        )
    );
    // Review of v2, d: won, the Welcome that waited is dropped by the rules
    // of the inbox.
    assert_eq!(
        step(
            &conversation,
            pending,
            waiting(),
            Trigger::CommitAnswered(Answer::Accepted { seq: 1 })
        )
        .actions,
        [MergePendingCommit { seq: 1 }, UpdateDue, JoinByWelcome]
    );
    for trigger in [
        Trigger::CommitAnswered(Answer::Unknown),
        refused(Refusal::RateLimited),
        refused(Refusal::Other),
    ] {
        assert_eq!(
            after(&conversation, pending, trigger),
            (State::Creating, vec![ResendPendingCommit])
        );
    }
    // Never sent: sent at the next pass, nothing now.
    assert_eq!(
        after(
            &conversation,
            pending,
            Trigger::CommitAnswered(Answer::NotSent)
        ),
        (State::Creating, vec![])
    );
    // Lost: the state taken again from the list (review of v2, e), or the
    // Welcome that waited joined (review of v2, d).
    assert_eq!(
        after(&conversation, pending, refused(Refusal::StaleEpoch)),
        (
            State::NoGroup,
            vec![DropPendingCommit, DeleteGroup, ReadList]
        )
    );
    let lost = step(
        &conversation,
        pending,
        waiting(),
        refused(Refusal::StaleEpoch),
    );
    assert_eq!(lost.conversation.state, State::NoGroup);
    assert_eq!(
        lost.actions,
        [DropPendingCommit, DeleteGroup, JoinByWelcome]
    );
    // Review of v2, a: an invalid creation is made again once, then left
    // to another device.
    let step = step(
        &conversation,
        pending,
        context(),
        refused(Refusal::InvalidCommit),
    );
    assert_eq!(step.conversation.state, State::Creating);
    assert_eq!(step.actions, [DropPendingCommit, DeleteGroup, Create]);
    let twice = step_of(&step.conversation, pending, refused(Refusal::InvalidCommit));
    assert_eq!(twice.conversation.state, State::NoGroup);
    assert_eq!(twice.conversation.creations_refused, CREATIONS);
    assert_eq!(twice.actions, [DropPendingCommit, DeleteGroup]);
    let step = step_of(&conversation, pending, refused(Refusal::NotFriends));
    assert_eq!(step.conversation.state, State::NoGroup);
    assert!(step.conversation.read_only);
    assert_eq!(step.actions, [DropPendingCommit, DeleteGroup]);
    // Review of v2, d: a Welcome waits for the creation's answer.
    assert_eq!(
        after(&conversation, pending, Trigger::Welcome),
        (State::Creating, vec![])
    );
}

fn step_of(conversation: &Conversation, pending: Option<CommitKind>, trigger: Trigger) -> Step {
    step(conversation, pending, context(), trigger)
}

#[test]
fn awaiting_a_welcome() {
    let conversation = in_state(State::AwaitingWelcome);
    assert_eq!(
        after(&conversation, None, Trigger::Welcome),
        (State::AwaitingWelcome, vec![JoinByWelcome])
    );
    // Joined: the cursor is the commit that added the device.
    let step = step_of(
        &conversation,
        None,
        Trigger::WelcomeJoined {
            joined_seq: 4,
            generation: 0,
        },
    );
    assert_eq!(step.conversation.state, State::Joined);
    assert_eq!(step.conversation.cursor, 4);
    assert_eq!(step.conversation.acked_seq, 4);
    assert_eq!(step.actions, [Read, UpdateDue]);
    for trigger in [Trigger::WelcomeFailed, Trigger::BarrierPassed] {
        assert_eq!(
            after(&conversation, None, trigger),
            (State::Resyncing, vec![ExternalCommit(CommitKind::Resync)]),
            "{trigger:?}"
        );
    }
    assert_eq!(
        after(
            &conversation,
            None,
            Trigger::Listed(listed(Some((0, 3)), false))
        ),
        (State::Joining, vec![ExternalCommit(CommitKind::Join)])
    );
    assert_eq!(
        after(
            &conversation,
            None,
            Trigger::Listed(listed(Some((0, 3)), true))
        ),
        (State::AwaitingWelcome, vec![])
    );
}

#[test]
fn joined_and_reading() {
    let conversation = in_state(State::Joined);
    assert_eq!(
        after(&conversation, None, Trigger::OutOfSync),
        (
            State::Resyncing,
            vec![RecordResync, ExternalCommit(CommitKind::Resync)]
        )
    );
    // The bounds: a second within 24 hours, a fourth within 30 days.
    for (day, month) in [(1, 1), (0, 3)] {
        let bounded = Context {
            resyncs_day: day,
            resyncs_month: month,
            ..context()
        };
        assert_eq!(
            step(&conversation, None, bounded, Trigger::OutOfSync)
                .conversation
                .state,
            State::Broken(BrokenCause::ResyncBounds)
        );
    }
    let within = Context {
        resyncs_day: 0,
        resyncs_month: 2,
        ..context()
    };
    assert_eq!(
        step(&conversation, None, within, Trigger::OutOfSync)
            .conversation
            .state,
        State::Resyncing
    );
    // A gap, or no state of the group, resyncs, not counted.
    for trigger in [Trigger::Gap, Trigger::NoState] {
        assert_eq!(
            after(&conversation, Some(CommitKind::Member), trigger),
            (
                State::Resyncing,
                vec![DropPendingCommit, ExternalCommit(CommitKind::Resync)]
            )
        );
    }
    assert_eq!(
        after(&conversation, None, Trigger::SelfRemoval { seq: 12 }),
        (
            State::BeingRemoved { proposal: 12 },
            vec![PauseOutbox, Read]
        )
    );
    // Review of a19dd6d..a8b802d, 1: told it is not a member, it reads what
    // the instance allows, then sees whether its state holds its removal;
    // told to join, it reads, then joins.
    assert_eq!(
        after(&conversation, None, Trigger::NotAMember),
        (State::Joined, vec![PauseOutbox, Read, CheckRemoval])
    );
    assert_eq!(
        after(
            &conversation,
            None,
            Trigger::Listed(listed(Some((0, 3)), false))
        ),
        (State::Joined, vec![PauseOutbox, Read, CheckRemoval])
    );
    assert_eq!(
        after(
            &conversation,
            None,
            Trigger::Listed(listed(Some((0, 3)), true))
        ),
        (State::Joined, vec![])
    );
    assert_eq!(
        after(&conversation, None, Trigger::JoinConversation),
        (
            State::Joined,
            vec![PauseOutbox, ReadThen(Trigger::RemovalReached)]
        )
    );
    assert_eq!(
        after(&conversation, None, Trigger::RemovalReached),
        (State::Joining, vec![ExternalCommit(CommitKind::Join)])
    );
    // Review of a19dd6d..a8b802d, minor 4: a later generation in the list.
    let step = step_of(
        &conversation,
        Some(CommitKind::Member),
        Trigger::Listed(listed(Some((1, 1)), true)),
    );
    assert_eq!(step.conversation.state, State::AwaitingWelcome);
    assert_eq!(step.conversation.generation, 1);
    assert_eq!(step.actions, [DropPendingCommit, DeleteGroup, Barrier]);
    let step = step_of(
        &conversation,
        None,
        Trigger::Listed(listed(Some((1, 1)), false)),
    );
    assert_eq!(step.conversation.state, State::Joining);
    assert_eq!(step.conversation.generation, 1);
    assert_eq!(
        step.actions,
        [DeleteGroup, ExternalCommit(CommitKind::Join)]
    );
    for state in [
        State::NeedsRecreation,
        State::Broken(BrokenCause::ResyncBounds),
        State::Outside,
        State::Unjoinable,
    ] {
        assert_eq!(
            after(
                &in_state(state),
                None,
                Trigger::Listed(listed(Some((1, 1)), true))
            ),
            (State::AwaitingWelcome, vec![DeleteGroup, Barrier]),
            "{state:?}"
        );
    }
}

#[test]
fn joined_and_committing() {
    let conversation = in_state(State::Joined);
    let pending = Some(CommitKind::Member);
    assert_eq!(
        after(
            &conversation,
            pending,
            Trigger::CommitAnswered(Answer::Accepted { seq: 11 })
        ),
        (State::Joined, vec![AcknowledgePending { seq: 11 }, Read]),
        "recorded; merged when the reading reaches it"
    );
    for trigger in [
        Trigger::CommitAnswered(Answer::Unknown),
        refused(Refusal::RateLimited),
    ] {
        assert_eq!(
            after(&conversation, pending, trigger),
            (State::Joined, vec![ResendPendingCommit])
        );
    }
    assert_eq!(
        after(
            &conversation,
            pending,
            Trigger::CommitAnswered(Answer::NotSent)
        ),
        (State::Joined, vec![])
    );
    // Past the retention (review of v2, minor 2), looked for in the
    // sequence first: abandoned, and built again if still needed.
    assert_eq!(
        after(&conversation, pending, Trigger::PendingExpired),
        (
            State::Joined,
            vec![DropPendingCommit, Then(Trigger::CommitNeeded)]
        )
    );
    // Built again once the sequence is read (review of a19dd6d..a8b802d,
    // minor 3), if one is still needed.
    for code in [Refusal::StaleEpoch, Refusal::RemovalPending] {
        assert_eq!(
            after(&conversation, pending, refused(code)),
            (
                State::Joined,
                vec![DropPendingCommit, Read, Then(Trigger::CommitNeeded)]
            )
        );
    }
    assert_eq!(
        after(&conversation, None, Trigger::CommitNeeded),
        (State::Joined, vec![RebuildPendingCommit])
    );
    assert_eq!(
        after(&conversation, pending, Trigger::CommitNeeded),
        (State::Joined, vec![]),
        "one pending commit at most"
    );
    assert_eq!(
        after(&conversation, pending, refused(Refusal::InvalidCommit)),
        (
            State::Resyncing,
            vec![
                DropPendingCommit,
                RecordResync,
                ExternalCommit(CommitKind::Resync)
            ]
        )
    );
    assert_eq!(
        after(&conversation, pending, refused(Refusal::NotAMember)),
        (
            State::Joined,
            vec![DropPendingCommit, PauseOutbox, Read, CheckRemoval]
        )
    );
    let step = step_of(&conversation, pending, refused(Refusal::Blocked));
    assert!(step.conversation.read_only);
    assert_eq!(step.actions, [DropPendingCommit, PauseOutbox]);
}

#[test]
fn being_removed() {
    let conversation = in_state(State::BeingRemoved { proposal: 12 });
    assert_eq!(
        after(&conversation, None, Trigger::RemovalReached),
        (State::Joining, vec![ExternalCommit(CommitKind::Join)])
    );
    let mut read_only = conversation.clone();
    read_only.read_only = true;
    assert_eq!(
        after(&read_only, None, Trigger::RemovalReached),
        (State::Outside, vec![])
    );
    // It commits nothing, whatever it reads (a Welcome is joined:
    // `a_welcome_is_processed_in_every_state`).
    for trigger in [Trigger::Gap, Trigger::OutOfSync] {
        assert_eq!(after(&conversation, None, trigger).1, vec![], "{trigger:?}");
    }
}

#[test]
fn resyncing_and_joining() {
    for (state, kind) in [
        (State::Resyncing, CommitKind::Resync),
        (State::Joining, CommitKind::Join),
    ] {
        let mut conversation = in_state(state);
        conversation.tries = Some((7, 0));
        let pending = Some(kind);
        let step = step_of(
            &conversation,
            pending,
            Trigger::CommitAnswered(Answer::Accepted { seq: 20 }),
        );
        assert_eq!(step.conversation.state, State::Joined);
        assert_eq!(step.conversation.tries, None);
        // Its cursor past 0: a member before. The numbers it missed are a
        // gap, after a resync and when it comes back (review of
        // a8b802d..da59e63, 3).
        assert_eq!(
            step.actions,
            vec![WriteGap, MergePendingCommit { seq: 20 }, Read],
            "{state:?}: no update due"
        );
        // A new device (cursor 0) has no history before it joined (ADR
        // 0006): no gap when it joins.
        let mut new = conversation.clone();
        new.cursor = 0;
        let expected = if state == State::Resyncing {
            vec![WriteGap, MergePendingCommit { seq: 20 }, Read]
        } else {
            vec![MergePendingCommit { seq: 20 }, Read]
        };
        assert_eq!(
            step_of(
                &new,
                pending,
                Trigger::CommitAnswered(Answer::Accepted { seq: 20 })
            )
            .actions,
            expected,
            "{state:?}"
        );
        assert_eq!(
            after(
                &conversation,
                pending,
                Trigger::CommitAnswered(Answer::Unknown)
            ),
            (state, vec![ResendPendingCommit])
        );
        // STALE_EPOCH or RATE_LIMITED: tried again, 3 times per epoch.
        let first = step_of(&conversation, pending, refused(Refusal::StaleEpoch));
        assert_eq!(first.actions, [DropPendingCommit, ExternalCommit(kind)]);
        assert_eq!(first.conversation.tries, Some((7, 1)));
        let second = step_of(&first.conversation, pending, refused(Refusal::RateLimited));
        assert_eq!(second.conversation.tries, Some((7, 2)));
        let third = step_of(&second.conversation, pending, refused(Refusal::StaleEpoch));
        assert_eq!(
            third.actions,
            [DropPendingCommit],
            "waits for another epoch"
        );
        assert_eq!(third.conversation.failed_epoch, Some(7));
        assert_eq!(third.conversation.state, state);
        // Review of v2, minor: out of the wait.
        assert_eq!(
            after(
                &third.conversation,
                None,
                Trigger::Listed(listed(Some((0, 7)), false))
            )
            .1,
            vec![],
            "the same epoch"
        );
        assert_eq!(
            after(
                &third.conversation,
                None,
                Trigger::Listed(listed(Some((0, 8)), false))
            ),
            (state, vec![ExternalCommit(kind)])
        );
        assert_eq!(
            after(&third.conversation, None, Trigger::JoinConversation),
            (state, vec![ExternalCommit(kind)])
        );
        // Review of v2, minor 7: a number of the sequence at another epoch.
        assert_eq!(
            after(&third.conversation, None, Trigger::EpochSeen { epoch: 7 }).1,
            vec![],
            "the same epoch"
        );
        let seen = step_of(&third.conversation, None, Trigger::EpochSeen { epoch: 8 });
        assert_eq!(seen.actions, [ExternalCommit(kind)]);
        assert_eq!(
            (seen.conversation.failed_epoch, seen.conversation.tries),
            (None, None)
        );
        assert_eq!(
            after(&third.conversation, None, Trigger::Welcome),
            (state, vec![JoinByWelcome])
        );
        // A Welcome waits while an external commit is pending (review of
        // v2, d): accepted, it is then dropped; refused, it is joined first,
        // the refusal not counted; failing, the external commit is built
        // again.
        assert_eq!(
            after(&conversation, pending, Trigger::Welcome),
            (state, vec![])
        );
        let accepted = super::step(
            &conversation,
            pending,
            waiting(),
            Trigger::CommitAnswered(Answer::Accepted { seq: 20 }),
        );
        assert_eq!(accepted.actions.last(), Some(&JoinByWelcome));
        for trigger in [
            refused(Refusal::StaleEpoch),
            refused(Refusal::RateLimited),
            refused(Refusal::InvalidCommit),
            Trigger::JoinExpired,
        ] {
            let refused = super::step(&conversation, pending, waiting(), trigger);
            assert_eq!(refused.conversation.state, state, "{trigger:?}");
            assert_eq!(refused.conversation.tries, conversation.tries);
            assert_eq!(refused.actions, [DropPendingCommit, JoinByWelcome]);
        }
        assert_eq!(
            after(&conversation, None, Trigger::WelcomeFailed),
            (state, vec![ExternalCommit(kind)])
        );
        assert_eq!(
            after(&third.conversation, None, Trigger::WelcomeFailed).1,
            vec![],
            "waiting for another epoch"
        );
        let joined = step_of(
            &conversation,
            None,
            Trigger::WelcomeJoined {
                joined_seq: 30,
                generation: 0,
            },
        );
        assert_eq!(joined.conversation.state, State::Joined);
        assert_eq!(joined.conversation.cursor, 30);
        // Expired or invalid: unjoinable, one report.
        for trigger in [refused(Refusal::InvalidCommit), Trigger::JoinExpired] {
            let step = step_of(&conversation, pending, trigger);
            assert_eq!(step.conversation.state, State::Unjoinable);
            assert_eq!(step.actions, [DropPendingCommit, DeleteGroup, SendReport]);
            assert_eq!(step.conversation.report, Report::Sent);
            assert_eq!(step.conversation.report_sends, 1);
        }
        let step = step_of(&conversation, pending, refused(Refusal::NotFriends));
        assert_eq!(step.conversation.state, State::Outside);
        assert!(step.conversation.read_only);
    }
}

#[test]
fn outside() {
    let conversation = in_state(State::Outside);
    assert_eq!(
        after(
            &conversation,
            None,
            Trigger::Listed(listed(Some((0, 3)), false))
        ),
        (State::Joining, vec![ExternalCommit(CommitKind::Join)])
    );
    let mut failed = conversation.clone();
    failed.failed_epoch = Some(3);
    assert_eq!(
        after(&failed, None, Trigger::Listed(listed(Some((0, 3)), false))),
        (State::Outside, vec![]),
        "no new try at the epoch that failed"
    );
    let mut read_only = listed(Some((0, 3)), false);
    read_only.read_only = true;
    assert_eq!(
        after(&conversation, None, Trigger::Listed(read_only)),
        (State::Outside, vec![])
    );
    assert_eq!(
        after(&conversation, None, Trigger::JoinConversation),
        (State::Joining, vec![ExternalCommit(CommitKind::Join)])
    );
    assert_eq!(
        after(&conversation, None, Trigger::Welcome),
        (State::Outside, vec![JoinByWelcome])
    );
    let old = Context {
        minor: 8,
        ..context()
    };
    assert_eq!(
        step(&conversation, None, old, Trigger::JoinConversation)
            .conversation
            .state,
        State::Outside,
        "an instance older than minor 9"
    );
}

#[test]
fn unjoinable_reports_once() {
    let mut conversation = in_state(State::Unjoinable);
    conversation.report = Report::Sent;
    conversation.report_sends = 1;
    assert_eq!(
        step_of(
            &conversation,
            None,
            Trigger::Reported(Answer::Accepted { seq: 0 })
        )
        .conversation
        .report,
        Report::Done
    );
    // RATE_LIMITED: one more try after its wait, never a third.
    let limited = step_of(
        &conversation,
        None,
        Trigger::Reported(Answer::Refused {
            code: Refusal::RateLimited,
            retry_after_ms: 5_000,
        }),
    );
    assert_eq!(limited.conversation.report, Report::RetryAt(NOW_MS + 5_000));
    assert!(
        step_of(&limited.conversation, None, Trigger::ReportDue)
            .actions
            .is_empty(),
        "too early"
    );
    let later = Context {
        now_ms: NOW_MS + 5_000,
        ..context()
    };
    let retried = step(&limited.conversation, None, later, Trigger::ReportDue);
    assert_eq!(retried.actions, [SendReport]);
    assert_eq!(retried.conversation.report_sends, 2);
    let again = step(
        &retried.conversation,
        None,
        later,
        Trigger::Reported(Answer::Refused {
            code: Refusal::RateLimited,
            retry_after_ms: 5_000,
        }),
    );
    assert_eq!(again.conversation.report, Report::Done);
    assert!(
        step(&again.conversation, None, later, Trigger::ReportDue)
            .actions
            .is_empty()
    );
    // Never sent: not spent.
    let unsent = step_of(&conversation, None, Trigger::Reported(Answer::NotSent));
    assert_eq!(unsent.conversation.report, Report::ToSend);
    assert_eq!(unsent.conversation.report_sends, 0);
    // An instance older than minor 8: no report.
    let mut joining = in_state(State::Joining);
    joining.tries = Some((4, 1));
    let old = Context {
        minor: 7,
        ..context()
    };
    let step = step(&joining, Some(CommitKind::Join), old, Trigger::JoinExpired);
    assert_eq!(step.conversation.state, State::Unjoinable);
    assert!(!step.actions.contains(&SendReport));
    assert_eq!(step.conversation.report, Report::Done);
    assert_eq!(step.conversation.failed_epoch, Some(4));
    // Out of it: JoinConversation, the list at another epoch, a Welcome.
    let waiting = step.conversation;
    assert_eq!(
        after(&waiting, None, Trigger::JoinConversation),
        (State::Joining, vec![ExternalCommit(CommitKind::Join)])
    );
    assert_eq!(
        after(&waiting, None, Trigger::Listed(listed(Some((0, 4)), false))),
        (State::Unjoinable, vec![])
    );
    assert_eq!(
        after(&waiting, None, Trigger::Listed(listed(Some((0, 5)), false))),
        (State::Joining, vec![ExternalCommit(CommitKind::Join)])
    );
    assert_eq!(
        after(&waiting, None, Trigger::Welcome),
        (State::Unjoinable, vec![JoinByWelcome])
    );
}

/// Review of v2, d: a Welcome is processed in every state but while its
/// own first commit or an external commit waits for its outcome; the
/// action applies the rules of the inbox (an older generation, or the same
/// once joined, dropped). Joined by it, from any of them. An alarm excepted
/// (`global_transitions_come_first`).
#[test]
fn a_welcome_is_processed_in_every_state() {
    for state in [
        State::NoGroup,
        State::AwaitingWelcome,
        State::Joined,
        State::Outside,
        State::BeingRemoved { proposal: 12 },
        State::Unjoinable,
        State::NeedsRecreation,
        State::Broken(BrokenCause::ResyncBounds),
        State::Resyncing,
        State::Joining,
    ] {
        let conversation = in_state(state);
        assert_eq!(
            after(&conversation, None, Trigger::Welcome),
            (state, vec![JoinByWelcome]),
            "{state:?}"
        );
        let mut later = conversation.clone();
        later.report = Report::Done;
        later.report_sends = 1;
        let joined = step_of(
            &later,
            None,
            Trigger::WelcomeJoined {
                joined_seq: 40,
                generation: 3,
            },
        );
        assert_eq!(joined.conversation.state, State::Joined, "{state:?}");
        assert_eq!(
            (
                joined.conversation.generation,
                joined.conversation.cursor,
                joined.conversation.report,
                joined.conversation.report_sends,
            ),
            (3, 40, Report::None, 0),
            "{state:?}"
        );
        assert_eq!(joined.actions, [Read, UpdateDue], "{state:?}");
    }
    let creating = in_state(State::Creating);
    let pending = Some(CommitKind::Creation);
    assert_eq!(
        after(&creating, pending, Trigger::Welcome),
        (State::Creating, vec![])
    );
    assert_eq!(
        after(
            &creating,
            pending,
            Trigger::WelcomeJoined {
                joined_seq: 40,
                generation: 3
            }
        ),
        (State::Creating, vec![]),
        "never joined over its own creation"
    );
}

/// Review of a19dd6d..a8b802d, 6: a creation that could not be made is
/// tried again after a change of circumstances, at most once a day, or
/// when the user asks; it is visible meanwhile.
#[test]
fn a_creation_that_failed_is_tried_again() {
    let mut failed = in_state(State::NoGroup);
    failed.creations_refused = CREATIONS;
    assert!(failed.creation_failed());
    assert!(!in_state(State::NoGroup).creation_failed());
    let step = step_of(&failed, None, Trigger::CircumstancesChanged);
    assert_eq!(step.conversation.creations_refused, 0);
    assert_eq!(step.conversation.creations_reset_at_ms, Some(NOW_MS));
    assert_eq!(step.actions, [ReadList]);
    // Once a day at most.
    let mut again = failed.clone();
    again.creations_reset_at_ms = Some(NOW_MS - DAY_MS + 1);
    assert_eq!(
        after(&again, None, Trigger::CircumstancesChanged),
        (State::NoGroup, vec![])
    );
    again.creations_reset_at_ms = Some(NOW_MS - DAY_MS);
    assert_eq!(
        step_of(&again, None, Trigger::CircumstancesChanged)
            .conversation
            .creations_refused,
        0
    );
    // Nothing to reset when no creation failed.
    assert_eq!(
        after(
            &in_state(State::NoGroup),
            None,
            Trigger::CircumstancesChanged
        ),
        (State::NoGroup, vec![])
    );
    // The user's new try, whenever.
    let step = step_of(&again, None, Trigger::RetryCreation);
    assert_eq!(step.conversation.state, State::Creating);
    assert_eq!(step.conversation.creations_refused, 0);
    assert_eq!(step.actions, [Create]);
    assert_eq!(
        after(&in_state(State::Joined), None, Trigger::RetryCreation),
        (State::Joined, vec![])
    );
}
