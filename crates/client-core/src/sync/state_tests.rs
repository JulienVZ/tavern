// SPDX-License-Identifier: AGPL-3.0-or-later

//! The transition table, row by row (ADR 0019, tasks 10b and 10c).

use uuid::Uuid;

use super::*;
use crate::local::sync::{
    AlarmCause, BrokenCause, CommitKind, Conversation, Outdated, Recreation, RecreationCause,
    Report, ResyncRetry, State,
};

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
        instance_generation: 0,
        alarms_left: false,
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

fn accepted(seq: u64) -> Trigger {
    Trigger::CommitAnswered(Answer::Accepted { seq })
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
        // Told to recreate, or refused for an old group: the list alone
        // starts a recreation (review of the plan of 10c, I1).
        for trigger in [Trigger::Recreate, refused(Refusal::GroupRecreationRequired)] {
            assert_eq!(
                after(&conversation, Some(CommitKind::Member), trigger),
                (state, vec![ReadList]),
                "{state:?}"
            );
        }
        let mut needs = listed(Some((0, 4)), true);
        needs.needs_recreation = true;
        let step = step_of(&conversation, None, Trigger::Listed(needs));
        let expected: &[Action] = if state == State::Creating {
            &[DeleteGroup, ReadOld(AfterOldRead::Schedule)]
        } else {
            &[ReadOld(AfterOldRead::Schedule)]
        };
        assert_eq!(
            (step.conversation.state, step.actions.as_slice()),
            (State::NeedsRecreation, expected),
            "{state:?}"
        );
        // A dead group: the next generation; the generation held unchanged
        // (review of the plan of 10c, A).
        assert_eq!(
            step.conversation.recreation,
            Some(Recreation {
                target: 1,
                cause: RecreationCause::DeadGroup,
                not_before_ms: None,
                old_read: false,
            }),
            "{state:?}"
        );
        assert_eq!(step.conversation.generation, 0, "{state:?}");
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
    let mut needs = listed(Some((0, 4)), true);
    needs.needs_recreation = true;
    assert_eq!(
        after(&broken, None, Trigger::Listed(needs)).0,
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
    // Created by another device without this one: the list tells it so.
    assert_eq!(
        after(&in_state(State::NoGroup), None, Trigger::JoinConversation),
        (State::NoGroup, vec![ReadList])
    );
    // Its own commit with a path merged: the leaf's age and count start
    // (task 10c, decision 3, m4).
    let mut counted = conversation.clone();
    counted.sent_since_update = 7;
    let won = step_of(
        &counted,
        pending,
        Trigger::CommitAnswered(Answer::Accepted { seq: 1 }),
    );
    assert_eq!(won.conversation.leaf_updated_at_ms, Some(NOW_MS));
    assert_eq!(won.conversation.sent_since_update, 0);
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
    // Rule G (review of a19dd6d..a8b802d, minor 4; of the plan of 10c, B):
    // a later generation in the list; the old sequence read to its end
    // first, nothing else.
    for joined in [true, false] {
        assert_eq!(
            after(
                &conversation,
                Some(CommitKind::Member),
                Trigger::Listed(listed(Some((1, 1)), joined))
            ),
            (
                State::Joined,
                vec![ReadOld(AfterOldRead::Adopt {
                    generation: 1,
                    joined
                })]
            )
        );
    }
    // Then entered: no gap, no resync; the generation left noted for its
    // line.
    let step = step_of(
        &conversation,
        Some(CommitKind::Member),
        Trigger::Adopt {
            generation: 1,
            joined: true,
        },
    );
    assert_eq!(step.conversation.state, State::AwaitingWelcome);
    assert_eq!(step.conversation.generation, 1);
    assert_eq!(step.conversation.left, Some((0, None)));
    assert_eq!(step.actions, [DropPendingCommit, DeleteGroup, Barrier]);
    let step = step_of(
        &conversation,
        None,
        Trigger::Adopt {
            generation: 1,
            joined: false,
        },
    );
    assert_eq!(step.conversation.state, State::Joining);
    assert_eq!(step.conversation.generation, 1);
    assert_eq!(
        step.actions,
        [DeleteGroup, ExternalCommit(CommitKind::Join)]
    );
    // An `Adopt` that is no longer later changes nothing.
    let mut entered = conversation.clone();
    entered.generation = 1;
    assert_eq!(
        after(
            &entered,
            None,
            Trigger::Adopt {
                generation: 1,
                joined: true
            }
        ),
        (State::Joined, vec![])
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
                Trigger::Adopt {
                    generation: 1,
                    joined: true
                }
            ),
            (State::AwaitingWelcome, vec![DeleteGroup, Barrier]),
            "{state:?}"
        );
    }
    // An alarm holds.
    let alarmed = in_state(State::Broken(BrokenCause::Alarm));
    assert_eq!(
        after(
            &alarmed,
            None,
            Trigger::Adopt {
                generation: 1,
                joined: true
            }
        ),
        (State::Broken(BrokenCause::Alarm), vec![])
    );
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
        // Read before at an earlier generation (its cursor): the line of
        // the one it enters (rule C of task 10c).
        assert_eq!(
            joined.actions,
            [
                GenerationLine {
                    seq: 40,
                    generation: 3,
                    cause: None
                },
                Read,
                UpdateDue
            ],
            "{state:?}"
        );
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

// --- Task 10c: recreations, rule G, the leaf ---

/// `state`, needing (or making) a recreation at generation 1 of a group
/// held at 0.
fn recreating(state: State, old_read: bool, not_before_ms: Option<u64>) -> Conversation {
    let mut conversation = in_state(state);
    conversation.recreation = Some(Recreation {
        target: 1,
        cause: RecreationCause::DeadGroup,
        not_before_ms,
        old_read,
    });
    conversation
}

fn needs(group: Option<(u64, u64)>) -> Trigger {
    let mut listed = listed(group, true);
    listed.needs_recreation = true;
    Trigger::Listed(listed)
}

fn restored(generation: u64) -> Context {
    Context {
        instance_generation: generation,
        ..context()
    }
}

#[test]
fn the_list_s_recreation_aims_at_the_right_generation() {
    // I1: after a restore, the first generation of the new instance
    // generation, for a group of an earlier one or for none; else the next.
    assert_eq!(
        recreation_asked(Some(3), 1),
        Some((65_536, RecreationCause::Restore))
    );
    assert_eq!(
        recreation_asked(None, 1),
        Some((65_536, RecreationCause::Restore))
    );
    assert_eq!(
        recreation_asked(Some(65_536), 1),
        Some((65_537, RecreationCause::DeadGroup))
    );
    assert_eq!(
        recreation_asked(Some(3), 0),
        Some((4, RecreationCause::DeadGroup))
    );
    assert_eq!(recreation_asked(None, 0), None, "no group, no restore");
    assert_eq!(recreation_asked(Some(0xFFFF), 0), None, "its block used up");
    // A conversation without a group at the restore (I1, scenario 3).
    let step = step(&in_state(State::NoGroup), None, restored(1), needs(None));
    assert_eq!(step.conversation.state, State::NeedsRecreation);
    assert_eq!(
        step.conversation.recreation.map(|r| (r.target, r.cause)),
        Some((65_536, RecreationCause::Restore))
    );
}

#[test]
fn a_recreation_pending_is_never_abandoned_for_the_same_target() {
    // I2: its own recreation at the target the list asks for waits for its
    // answer, whatever the reconnections.
    let mine = recreating(State::Creating, true, Some(NOW_MS));
    let pending = Some(CommitKind::Creation);
    assert_eq!(
        after(&mine, pending, needs(Some((0, 4)))),
        (State::Creating, vec![])
    );
    // Another target (another restore since): abandoned, its own group at
    // the old target deleted, the new one read for.
    let step = step(&mine, pending, restored(1), needs(Some((0, 4))));
    assert_eq!(step.conversation.state, State::NeedsRecreation);
    assert_eq!(
        step.actions,
        [
            DropPendingCommit,
            DeleteTarget,
            ReadOld(AfterOldRead::Schedule)
        ]
    );
    assert_eq!(step.conversation.recreation.map(|r| r.target), Some(65_536));
}

#[test]
fn needing_a_recreation_checks_its_conditions_again() {
    // Minor 6: at each pass (the list), and when its time comes.
    let unread = recreating(State::NeedsRecreation, false, None);
    for trigger in [needs(Some((0, 4))), Trigger::RecreationDue] {
        assert_eq!(
            after(&unread, None, trigger),
            (
                State::NeedsRecreation,
                vec![ReadOld(AfterOldRead::Schedule)]
            )
        );
    }
    let due = recreating(State::NeedsRecreation, true, Some(NOW_MS));
    for trigger in [needs(Some((0, 4))), Trigger::RecreationDue] {
        assert_eq!(
            after(&due, None, trigger),
            (State::NeedsRecreation, vec![Recreate])
        );
    }
    let early = recreating(State::NeedsRecreation, true, Some(NOW_MS + 1));
    assert_eq!(
        after(&early, None, Trigger::RecreationDue),
        (State::NeedsRecreation, vec![])
    );
    let mut read_only = due.clone();
    read_only.read_only = true;
    assert_eq!(
        after(&read_only, None, Trigger::RecreationDue),
        (State::NeedsRecreation, vec![])
    );
    let mut given_up = due.clone();
    given_up.creations_refused = CREATIONS;
    assert!(given_up.creation_failed());
    assert_eq!(
        after(&given_up, None, Trigger::RecreationDue),
        (State::NeedsRecreation, vec![])
    );
    let old = Context {
        minor: 8,
        ..context()
    };
    assert!(
        step(&due, None, old, Trigger::RecreationDue)
            .actions
            .is_empty()
    );
    // The old sequence read: scheduled by its rank.
    let step = step_of(
        &unread,
        None,
        Trigger::OldRead {
            not_before_ms: NOW_MS,
        },
    );
    assert_eq!(step.actions, [Recreate]);
    let recreation = step.conversation.recreation.unwrap();
    assert!(recreation.old_read);
    assert_eq!(recreation.not_before_ms, Some(NOW_MS));
    assert!(
        step_of(
            &unread,
            None,
            Trigger::OldRead {
                not_before_ms: NOW_MS + 20_000
            }
        )
        .actions
        .is_empty(),
        "its rank's wait"
    );
}

#[test]
fn reading_the_old_sequence_changes_nothing() {
    // B: while the old group is read, what reading finds moves no state.
    let reading = recreating(State::NeedsRecreation, false, None);
    for trigger in [
        Trigger::SelfRemoval { seq: 11 },
        Trigger::CommitNeeded,
        Trigger::OutOfSync,
        Trigger::Gap,
        Trigger::EpochSeen { epoch: 5 },
        Trigger::NotAMember,
        Trigger::NoState,
        Trigger::RemovalReached,
        Trigger::JoinConversation,
        Trigger::LaterGeneration,
    ] {
        assert_eq!(
            after(&reading, None, trigger),
            (State::NeedsRecreation, vec![]),
            "{trigger:?}"
        );
    }
}

#[test]
fn a_recreation_kept_claimed_or_refused() {
    let due = recreating(State::NeedsRecreation, true, Some(NOW_MS));
    let kept = step_of(&due, None, Trigger::RecreationKept);
    assert_eq!(kept.conversation.state, State::Creating);
    assert!(kept.actions.is_empty());
    assert_eq!(
        kept.conversation.generation, 0,
        "the group held, until its answer (A)"
    );
    // I4: FORBIDDEN at the claim: read-only, no claim.
    let refused = step_of(&due, None, Trigger::ClaimRefused);
    assert_eq!(refused.conversation.state, State::NeedsRecreation);
    assert!(refused.conversation.read_only);
    assert!(refused.actions.is_empty());
    assert!(
        step_of(&refused.conversation, None, Trigger::RecreationDue)
            .actions
            .is_empty()
    );
    // Given up: tried again on a change of circumstances (once a day), or
    // when the user asks.
    let mut given_up = due.clone();
    given_up.creations_refused = CREATIONS;
    let reset = step_of(&given_up, None, Trigger::CircumstancesChanged);
    assert_eq!(reset.actions, [ReadList]);
    assert_eq!(reset.conversation.creations_refused, 0);
    assert_eq!(reset.conversation.creations_reset_at_ms, Some(NOW_MS));
    let mut again = given_up.clone();
    again.creations_reset_at_ms = Some(NOW_MS - 1);
    assert!(
        step_of(&again, None, Trigger::CircumstancesChanged)
            .actions
            .is_empty()
    );
    assert_eq!(
        after(&given_up, None, Trigger::RetryCreation),
        (State::NeedsRecreation, vec![Recreate])
    );
}

#[test]
fn its_own_recreation_answered() {
    let mine = recreating(State::Creating, true, Some(NOW_MS));
    let pending = Some(CommitKind::Creation);
    // Accepted: its own; the target held from now on.
    let won = step_of(&mine, pending, accepted(70));
    assert_eq!(won.conversation.state, State::Joined);
    assert_eq!(won.conversation.generation, 1);
    assert_eq!(won.conversation.cursor, 70);
    assert_eq!(won.conversation.recreation, None);
    assert_eq!(won.conversation.leaf_updated_at_ms, Some(NOW_MS));
    assert_eq!(
        won.actions,
        [
            MergePendingCommit { seq: 70 },
            GenerationLine {
                seq: 70,
                generation: 1,
                cause: Some(RecreationCause::DeadGroup)
            },
            UpdateDue
        ]
    );
    // I2: `RATE_LIMITED`, the same bytes after its wait, no claim.
    assert_eq!(
        after(
            &mine,
            pending,
            Trigger::CommitAnswered(Answer::Refused {
                code: Refusal::RateLimited,
                retry_after_ms: 3_000_000
            })
        ),
        (State::Creating, vec![ResendAfter { wait_ms: 3_000_000 }])
    );
    for trigger in [
        Trigger::CommitAnswered(Answer::Unknown),
        refused(Refusal::Other),
    ] {
        assert_eq!(
            after(&mine, pending, trigger),
            (State::Creating, vec![ResendPendingCommit])
        );
    }
    // A: lost; its group at the target deleted, the old sequence not read
    // again; its Welcome, or the list with a barrier.
    let lost = step_of(&mine, pending, refused(Refusal::StaleEpoch));
    assert_eq!(lost.conversation.state, State::AwaitingWelcome);
    assert_eq!(lost.conversation.generation, 1);
    assert_eq!(
        lost.conversation.left,
        Some((0, Some(RecreationCause::DeadGroup)))
    );
    assert_eq!(lost.actions, [DropPendingCommit, DeleteTarget, Barrier]);
    let lost = step(&mine, pending, waiting(), refused(Refusal::StaleEpoch));
    assert_eq!(
        lost.actions,
        [DropPendingCommit, DeleteTarget, Barrier, JoinByWelcome]
    );
    // Its Welcome then: the line, with the cause noted when it left.
    let joined = step_of(
        &lost.conversation,
        None,
        Trigger::WelcomeJoined {
            joined_seq: 71,
            generation: 1,
        },
    );
    assert_eq!(
        joined.actions,
        [
            GenerationLine {
                seq: 71,
                generation: 1,
                cause: Some(RecreationCause::DeadGroup)
            },
            Read,
            UpdateDue
        ]
    );
    assert_eq!(joined.conversation.left, None);
    // No longer friends: read-only, waiting; a later recreation by another
    // device at the same target is a later generation than the one held (A).
    let unfriended = step_of(&mine, pending, refused(Refusal::NotFriends));
    assert_eq!(unfriended.conversation.state, State::NeedsRecreation);
    assert!(unfriended.conversation.read_only);
    assert_eq!(unfriended.actions, [DropPendingCommit, DeleteTarget]);
    assert_eq!(
        after(
            &unfriended.conversation,
            None,
            Trigger::Listed(listed(Some((1, 0)), true))
        ),
        (
            State::NeedsRecreation,
            vec![ReadOld(AfterOldRead::Adopt {
                generation: 1,
                joined: true
            })]
        )
    );
    // Invalid: made again once, then given up.
    let invalid = step_of(&mine, pending, refused(Refusal::InvalidCommit));
    assert_eq!(invalid.conversation.state, State::NeedsRecreation);
    assert_eq!(invalid.actions, [DropPendingCommit, DeleteTarget, Recreate]);
    let mut second = mine.clone();
    second.creations_refused = 1;
    let given_up = step_of(&second, pending, refused(Refusal::InvalidCommit));
    assert!(given_up.conversation.creation_failed());
    assert_eq!(given_up.actions, [DropPendingCommit, DeleteTarget]);
    assert_eq!(
        after(&mine, pending, Trigger::PendingExpired),
        (
            State::NeedsRecreation,
            vec![DropPendingCommit, DeleteTarget, ReadList]
        )
    );
    // The list at its target: its answer decides (A); later: lost to it.
    assert_eq!(
        after(&mine, pending, Trigger::Listed(listed(Some((1, 0)), true))),
        (State::Creating, vec![])
    );
    let later = step_of(&mine, pending, Trigger::Listed(listed(Some((2, 0)), true)));
    assert_eq!(later.conversation.state, State::AwaitingWelcome);
    assert_eq!(later.conversation.generation, 2);
    assert_eq!(later.actions, [DropPendingCommit, DeleteTarget, Barrier]);
    assert_eq!(
        after(&mine, pending, Trigger::Welcome),
        (State::Creating, vec![])
    );
}

#[test]
fn a_conversation_broken_by_its_resyncs_is_retried_then_recreated() {
    // Decision 4: the user's retry, counted, past the bounds once (M5).
    let mut broken = in_state(State::Broken(BrokenCause::ResyncBounds));
    let retry = step_of(&broken, None, Trigger::RetryResync);
    assert_eq!(retry.conversation.state, State::Resyncing);
    assert_eq!(retry.conversation.resync_retry, ResyncRetry::Trying);
    assert_eq!(
        retry.actions,
        [RecordResync, ExternalCommit(CommitKind::Resync)]
    );
    let bounds = Context {
        resyncs_day: 1,
        resyncs_month: 3,
        ..context()
    };
    assert_eq!(
        step(&broken, None, bounds, Trigger::RetryResync)
            .conversation
            .state,
        State::Resyncing,
        "past the bounds"
    );
    let unknown = Context {
        minor: 0,
        ..context()
    };
    assert_eq!(
        step(&broken, None, unknown, Trigger::RetryResync)
            .conversation
            .state,
        State::Resyncing,
        "never dropped before the instance is known"
    );
    // The recreation only once the retry failed.
    assert_eq!(
        after(&broken, None, Trigger::RecreateRequested),
        (State::Broken(BrokenCause::ResyncBounds), vec![])
    );
    // Minor 5: its failure is broken again, never unjoinable.
    let trying = retry.conversation;
    for trigger in [
        refused(Refusal::InvalidCommit),
        Trigger::JoinExpired,
        refused(Refusal::NotFriends),
    ] {
        let failed = step_of(&trying, Some(CommitKind::Resync), trigger);
        assert_eq!(
            failed.conversation.state,
            State::Broken(BrokenCause::ResyncBounds),
            "{trigger:?}"
        );
        assert_eq!(failed.conversation.resync_retry, ResyncRetry::Failed);
        assert_eq!(failed.actions, [DropPendingCommit]);
    }
    let succeeded = step_of(&trying, Some(CommitKind::Resync), accepted(80));
    assert_eq!(succeeded.conversation.state, State::Joined);
    assert_eq!(succeeded.conversation.resync_retry, ResyncRetry::None);
    // Then the recreation, at the next generation, at once (rank 0).
    broken.resync_retry = ResyncRetry::Failed;
    broken.generation = 4;
    let step = step_of(&broken, None, Trigger::RecreateRequested);
    assert_eq!(step.conversation.state, State::NeedsRecreation);
    assert_eq!(step.actions, [ReadOld(AfterOldRead::Schedule)]);
    assert_eq!(
        step.conversation.recreation.map(|r| (r.target, r.cause)),
        Some((5, RecreationCause::UserRequest))
    );
}

#[test]
fn an_alarm_lifted_starts_again_from_outside() {
    // Minor 7: the local group deleted, outside, the list decides; a
    // recreation noted meanwhile is applied only if the list still asks.
    let mut alarmed = in_state(State::Broken(BrokenCause::Alarm));
    for trigger in [
        needs(Some((0, 4))),
        Trigger::Recreate,
        refused(Refusal::GroupRecreationRequired),
    ] {
        let noted = step_of(&alarmed, None, trigger);
        assert_eq!(noted.conversation.state, State::Broken(BrokenCause::Alarm));
        assert!(noted.conversation.recreation_requested);
        assert!(noted.actions.is_empty());
    }
    alarmed.recreation_requested = true;
    let lifted = step_of(&alarmed, None, Trigger::AlarmLifted);
    assert_eq!(lifted.conversation.state, State::Outside);
    assert!(!lifted.conversation.recreation_requested);
    assert_eq!(lifted.actions, [LiftAlarms, DeleteGroup, ReadList]);
    // Task 11 (D3', Im4): refused while an alarm only keeping the pinned
    // key lifts is open.
    let left = Context {
        alarms_left: true,
        ..context()
    };
    assert_eq!(
        step(&alarmed, None, left, Trigger::AlarmLifted),
        Step::stay(&alarmed)
    );
    assert_eq!(
        after(&lifted.conversation, None, needs(Some((0, 4)))).0,
        State::NeedsRecreation
    );
}

#[test]
fn the_leaf_is_kept_up() {
    // Decision 3: every 7 days, and after 100 messages this device sent.
    let mut joined = in_state(State::Joined);
    assert_eq!(
        after(&joined, None, Trigger::LeafCheck),
        (State::Joined, vec![UpdateDue]),
        "never updated"
    );
    joined.leaf_updated_at_ms = Some(NOW_MS - LEAF_PERIOD_MS + 1);
    assert_eq!(
        after(&joined, None, Trigger::LeafCheck),
        (State::Joined, vec![])
    );
    joined.leaf_updated_at_ms = Some(NOW_MS - LEAF_PERIOD_MS);
    assert_eq!(
        after(&joined, None, Trigger::LeafCheck),
        (State::Joined, vec![UpdateDue])
    );
    joined.sent_since_update = MESSAGES_PER_UPDATE - 2;
    let sent = step_of(&joined, None, Trigger::MessageSent);
    assert_eq!(sent.conversation.sent_since_update, MESSAGES_PER_UPDATE - 1);
    assert!(sent.actions.is_empty());
    let hundredth = step_of(&sent.conversation, None, Trigger::MessageSent);
    assert_eq!(hundredth.actions, [UpdateDue]);
    // An external commit's leaf is fresh (m4).
    let resyncing = in_state(State::Resyncing);
    let merged = step_of(&resyncing, Some(CommitKind::Resync), accepted(40));
    assert_eq!(merged.conversation.leaf_updated_at_ms, Some(NOW_MS));
    assert_eq!(merged.conversation.sent_since_update, 0);
}

#[test]
fn a_later_generation_is_entered_on_every_path() {
    // Read in the sequence: a recreation, the list says which; never
    // `OutOfSync`.
    for state in [
        State::Joined,
        State::BeingRemoved { proposal: 20 },
        State::AwaitingWelcome,
    ] {
        assert_eq!(
            after(&in_state(state), None, Trigger::LaterGeneration),
            (state, vec![ReadList]),
            "{state:?}"
        );
    }
    // I8: the GroupInfo of a later generation, entered before the external
    // commit; then no gap, its line instead (m3).
    for state in [State::Resyncing, State::Joining] {
        let step = step_of(
            &in_state(state),
            None,
            Trigger::LaterGroupInfo { generation: 65_536 },
        );
        assert_eq!(step.conversation.state, state);
        assert_eq!(step.conversation.generation, 65_536);
        assert_eq!(
            step.conversation.left,
            Some((0, Some(RecreationCause::Restore)))
        );
        let kind = if state == State::Resyncing {
            CommitKind::Resync
        } else {
            CommitKind::Join
        };
        assert_eq!(step.actions, [DeleteGroup, ExternalCommit(kind)]);
        let merged = step_of(&step.conversation, Some(kind), accepted(90));
        assert_eq!(
            merged.actions,
            [
                GenerationLine {
                    seq: 90,
                    generation: 65_536,
                    cause: Some(RecreationCause::Restore)
                },
                MergePendingCommit { seq: 90 },
                Read
            ],
            "{state:?}"
        );
        assert_eq!(merged.conversation.left, None);
    }
    // The same generation: nothing.
    assert_eq!(
        after(
            &in_state(State::Joining),
            None,
            Trigger::LaterGroupInfo { generation: 0 }
        ),
        (State::Joining, vec![])
    );
    // A Welcome after a need: the line, with its cause.
    let needing = recreating(State::NeedsRecreation, true, Some(NOW_MS));
    let joined = step_of(
        &needing,
        None,
        Trigger::WelcomeJoined {
            joined_seq: 50,
            generation: 1,
        },
    );
    assert_eq!(joined.conversation.recreation, None);
    assert_eq!(
        joined.actions,
        [
            GenerationLine {
                seq: 50,
                generation: 1,
                cause: Some(RecreationCause::DeadGroup)
            },
            Read,
            UpdateDue
        ]
    );
    // A new device, which read nothing before: no line.
    let mut fresh = in_state(State::AwaitingWelcome);
    fresh.cursor = 0;
    fresh.acked_seq = 0;
    let first = step_of(
        &fresh,
        None,
        Trigger::WelcomeJoined {
            joined_seq: 9,
            generation: 2,
        },
    );
    assert_eq!(first.actions, [Read, UpdateDue]);
}

/// Found by the end-to-end test of a restore: a list read before this
/// device's recreation was recorded still asks for it, at the generation
/// the device now holds: nothing, never a recreation again.
#[test]
fn a_stale_list_never_asks_for_a_generation_held() {
    let mut joined = in_state(State::Joined);
    joined.generation = 1 << 16;
    let stale = Listed {
        needs_recreation: true,
        ..listed(Some((0, 3)), true)
    };
    let context = Context {
        instance_generation: 1,
        ..context()
    };
    let after = step(&joined, None, context, Trigger::Listed(stale));
    assert_eq!(after.conversation.state, State::Joined);
    assert!(after.actions.is_empty(), "{:?}", after.actions);
}

// --- Task 11: trust and its alarms ---

const BOB: Uuid = Uuid::from_u128(0xb0b);

/// `state`, the user having kept the pinned keys at generation 5, which it
/// holds.
fn kept_at_5(state: State) -> Conversation {
    let mut conversation = in_state(state);
    conversation.generation = 5;
    conversation.recreate_pinned = Some(5);
    conversation
}

#[test]
fn keeping_the_pinned_key() {
    // C1 and Im4: the changes kept and the alarms of that user and cause
    // lifted; the recreation with the pinned keys noted at the generation
    // held; out of the alarm only once none is open.
    let mut alarmed = in_state(State::Broken(BrokenCause::Alarm));
    alarmed.generation = 5;
    alarmed.recreation_requested = true;
    let keep = Trigger::KeptPinned {
        user: BOB,
        cause: AlarmCause::IdentityChanged,
    };
    let kept = step_of(&alarmed, Some(CommitKind::Member), keep);
    assert_eq!(kept.conversation.state, State::Outside);
    assert_eq!(kept.conversation.recreate_pinned, Some(5));
    assert_eq!(
        kept.conversation.recreate_cause,
        Some(AlarmCause::IdentityChanged)
    );
    assert!(!kept.conversation.recreation_requested);
    assert_eq!(
        kept.actions,
        [
            KeepPinned {
                user: BOB,
                cause: AlarmCause::IdentityChanged
            },
            DeleteGroup,
            ReadList
        ]
    );
    // Another alarm open: kept, noted, and still in the alarm.
    let left = Context {
        alarms_left: true,
        ..context()
    };
    let stays = step(&alarmed, None, left, keep);
    assert_eq!(stays.conversation.state, State::Broken(BrokenCause::Alarm));
    assert_eq!(stays.conversation.recreate_pinned, Some(5));
    assert_eq!(
        stays.actions,
        [KeepPinned {
            user: BOB,
            cause: AlarmCause::IdentityChanged
        }]
    );
    // That one lifted next: out, the recreation with the pinned keys still
    // noted (it survives the lifting).
    let lifted = step_of(&stays.conversation, None, Trigger::AlarmLifted);
    assert_eq!(lifted.conversation.state, State::Outside);
    assert_eq!(lifted.conversation.recreate_pinned, Some(5));
    // Both kinds kept, in either order: the identity key is the one told.
    let device = Trigger::KeptPinned {
        user: BOB,
        cause: AlarmCause::DeviceChanged,
    };
    for (first, second) in [(keep, device), (device, keep)] {
        let once = step(&alarmed, None, left, first);
        let twice = step_of(&once.conversation, None, second);
        assert_eq!(
            twice.conversation.recreate_cause,
            Some(AlarmCause::IdentityChanged)
        );
    }
    assert_eq!(
        step_of(&alarmed, None, device).conversation.recreate_cause,
        Some(AlarmCause::DeviceChanged)
    );
    // Keeping is no answer to the other causes, and only in an alarm.
    let policy = Trigger::KeptPinned {
        user: BOB,
        cause: AlarmCause::Policy,
    };
    assert_eq!(step_of(&alarmed, None, policy), Step::stay(&alarmed));
    let outside = in_state(State::Outside);
    assert_eq!(step_of(&outside, None, keep), Step::stay(&outside));
}

#[test]
fn no_generation_kept_is_joined_again() {
    // Im5: while the recreation with the pinned keys is noted, no
    // generation up to the one kept is joined, by any path: the list makes
    // the recreation at rank 0 (the user's request) instead.
    let to_recreation = |conversation: &Conversation, trigger: Trigger| {
        let next = step_of(conversation, None, trigger);
        assert_eq!(
            next.conversation.state,
            State::NeedsRecreation,
            "{trigger:?}"
        );
        assert_eq!(
            next.conversation.recreation,
            Some(Recreation {
                target: 6,
                cause: RecreationCause::UserRequest,
                not_before_ms: None,
                old_read: false,
            })
        );
        assert_eq!(next.actions, [ReadOld(AfterOldRead::Schedule)]);
        assert_eq!(next.conversation.recreate_pinned, Some(5));
    };
    for (state, joined) in [
        (State::NoGroup, true),
        (State::NoGroup, false),
        (State::Outside, false),
        (State::Unjoinable, false),
        (State::AwaitingWelcome, true),
        (State::AwaitingWelcome, false),
    ] {
        for generation in [4, 5] {
            to_recreation(
                &kept_at_5(state),
                Trigger::Listed(listed(Some((generation, 3)), joined)),
            );
        }
    }
    // Joining or resyncing at the generation kept: its commit dropped.
    let joining = step_of(
        &kept_at_5(State::Joining),
        Some(CommitKind::Join),
        Trigger::Listed(listed(Some((5, 3)), false)),
    );
    assert_eq!(joining.conversation.state, State::NeedsRecreation);
    assert_eq!(
        joining.actions,
        [DropPendingCommit, ReadOld(AfterOldRead::Schedule)]
    );
    // A later generation is joined as always (rule G).
    let adopt = Trigger::Adopt {
        generation: 6,
        joined: false,
    };
    assert_eq!(
        after(
            &kept_at_5(State::Outside),
            None,
            Trigger::Listed(listed(Some((6, 1)), false))
        ),
        (
            State::Outside,
            vec![ReadOld(AfterOldRead::Adopt {
                generation: 6,
                joined: false
            })]
        )
    );
    let later = step_of(&kept_at_5(State::Outside), None, adopt);
    assert_eq!(later.conversation.state, State::Joining);
    assert_eq!(later.conversation.generation, 6);
    assert_eq!(later.conversation.recreate_pinned, Some(5), "until joined");
    // `JoinConversation`: the list decides, never a direct external commit.
    for state in [State::Outside, State::Unjoinable, State::NoGroup] {
        assert_eq!(
            after(&kept_at_5(state), None, Trigger::JoinConversation),
            (state, vec![ReadList])
        );
    }
    // A barrier without a Welcome, or a Welcome that failed, at the
    // generation kept: no resync, outside, the list read.
    for (state, trigger) in [
        (State::AwaitingWelcome, Trigger::BarrierPassed),
        (State::AwaitingWelcome, Trigger::WelcomeFailed),
        (State::NoGroup, Trigger::WelcomeFailed),
    ] {
        assert_eq!(
            after(&kept_at_5(state), None, trigger),
            (State::Outside, vec![ReadList])
        );
    }
    // The external commit's GroupInfo at the generation kept: never tried
    // again at that epoch (a list of a later generation would else start
    // the same external commit again and again).
    let stale = step_of(
        &kept_at_5(State::Joining),
        Some(CommitKind::Join),
        Trigger::KeptGeneration { epoch: 7 },
    );
    assert_eq!(
        (stale.conversation.state, stale.actions),
        (State::Outside, vec![DropPendingCommit, ReadList])
    );
    assert_eq!(stale.conversation.failed_epoch, Some(7));
    // A GroupInfo or an adoption up to it, from a generation before it.
    for trigger in [
        Trigger::LaterGroupInfo { generation: 5 },
        Trigger::Adopt {
            generation: 5,
            joined: false,
        },
    ] {
        let mut joining = kept_at_5(State::Joining);
        joining.generation = 4;
        assert_eq!(step_of(&joining, None, trigger), Step::stay(&joining));
    }
    // Waiting for its recreation, the list checks it again at each pass
    // (Im6).
    let mut waiting = kept_at_5(State::NeedsRecreation);
    waiting.recreation = Some(Recreation {
        target: 6,
        cause: RecreationCause::UserRequest,
        not_before_ms: Some(NOW_MS),
        old_read: true,
    });
    assert_eq!(
        after(&waiting, None, Trigger::Listed(listed(Some((5, 3)), false))),
        (State::NeedsRecreation, vec![Recreate])
    );
}

#[test]
fn a_later_generation_ends_the_recreation_with_the_pinned_keys() {
    // Invariant 9: cleared on entering `Joined` at a later generation, by
    // its own recreation, an external commit or a Welcome.
    let mut creating = kept_at_5(State::Creating);
    creating.recreation = Some(Recreation {
        target: 6,
        cause: RecreationCause::UserRequest,
        not_before_ms: Some(NOW_MS),
        old_read: true,
    });
    let accepted_here = step_of(&creating, Some(CommitKind::Creation), accepted(40));
    assert_eq!(accepted_here.conversation.state, State::Joined);
    assert_eq!(accepted_here.conversation.recreate_pinned, None);
    let mut joining = kept_at_5(State::Joining);
    joining.generation = 6;
    let joined = step_of(&joining, Some(CommitKind::Join), accepted(40));
    assert_eq!(joined.conversation.state, State::Joined);
    assert_eq!(joined.conversation.recreate_pinned, None);
    let welcomed = step_of(
        &kept_at_5(State::AwaitingWelcome),
        None,
        Trigger::WelcomeJoined {
            joined_seq: 3,
            generation: 6,
        },
    );
    assert_eq!(welcomed.conversation.recreate_pinned, None);
}

#[test]
fn the_served_key_back_tries_the_recreation_again() {
    // Im6: refused while the instance serves another key, the recreation
    // is given up after its second refusal; each pass checks it again,
    // without making it; the served key back to the pinned one is a change
    // of circumstances, and the recreation goes on.
    let mut refused_twice = kept_at_5(State::Creating);
    refused_twice.recreation = Some(Recreation {
        target: 6,
        cause: RecreationCause::UserRequest,
        not_before_ms: Some(NOW_MS),
        old_read: true,
    });
    refused_twice.creations_refused = 1;
    let given_up = step_of(
        &refused_twice,
        Some(CommitKind::Creation),
        refused(Refusal::InvalidCommit),
    );
    assert_eq!(given_up.conversation.state, State::NeedsRecreation);
    assert!(given_up.conversation.creation_failed());
    let pass = Trigger::Listed(listed(Some((5, 3)), false));
    assert_eq!(
        after(&given_up.conversation, None, pass),
        (State::NeedsRecreation, vec![])
    );
    let changed = step_of(&given_up.conversation, None, Trigger::CircumstancesChanged);
    assert_eq!(changed.actions, [ReadList]);
    assert!(!changed.conversation.creation_failed());
    assert_eq!(
        after(&changed.conversation, None, pass),
        (State::NeedsRecreation, vec![Recreate])
    );
}

/// `state`, waiting for an update of the client since `NOW_MS - 10`, from
/// a message sent at 100.
fn outdated_in(state: State) -> Conversation {
    let mut conversation = in_state(state);
    conversation.client_outdated = Some(Outdated {
        since_ms: NOW_MS - 10,
        from_ms: Some(100),
    });
    conversation
}

#[test]
fn a_certificate_too_new_waits_for_an_update() {
    // Issue #13: the state kept, the flag set once, from the oldest
    // message; an alarm still comes first.
    let joined = in_state(State::Joined);
    let first = step_of(
        &joined,
        None,
        Trigger::ClientOutdated { from_ms: Some(100) },
    );
    assert_eq!(first.conversation.state, State::Joined);
    assert!(first.actions.is_empty());
    assert_eq!(
        first.conversation.client_outdated,
        Some(Outdated {
            since_ms: NOW_MS,
            from_ms: Some(100)
        })
    );
    let earlier = step_of(
        &outdated_in(State::Joined),
        None,
        Trigger::ClientOutdated { from_ms: Some(50) },
    );
    assert_eq!(
        earlier.conversation.client_outdated,
        Some(Outdated {
            since_ms: NOW_MS - 10,
            from_ms: Some(50)
        })
    );
    let unknown = step_of(
        &outdated_in(State::Joined),
        None,
        Trigger::ClientOutdated { from_ms: None },
    );
    assert_eq!(
        unknown.conversation.client_outdated,
        outdated_in(State::Joined).client_outdated
    );
    assert_eq!(
        after(&outdated_in(State::Joined), None, ALARM),
        (State::Broken(BrokenCause::Alarm), vec![RECORD])
    );
}

#[test]
fn nothing_new_starts_while_waiting_for_an_update() {
    // Issue #13: before `WelcomeFailed`, `BarrierPassed`, `OutOfSync` and
    // the joins: nothing new starts; the list only sets the read-only flag.
    for (state, trigger) in [
        (State::AwaitingWelcome, Trigger::BarrierPassed),
        (State::AwaitingWelcome, Trigger::WelcomeFailed),
        (State::NoGroup, Trigger::WelcomeFailed),
        (State::AwaitingWelcome, Trigger::Welcome),
        (State::Joined, Trigger::Welcome),
        (State::Joined, Trigger::OutOfSync),
        (State::Joined, Trigger::LeafCheck),
        (State::Joined, Trigger::JoinConversation),
        (State::Outside, Trigger::Listed(listed(Some((0, 4)), false))),
        (State::Outside, Trigger::JoinConversation),
        (State::Unjoinable, Trigger::JoinConversation),
        (State::NoGroup, Trigger::Reserved),
        (State::NoGroup, Trigger::Listed(listed(None, false))),
        (State::Joined, needs(Some((0, 4)))),
        (State::NeedsRecreation, Trigger::RecreationDue),
    ] {
        let conversation = outdated_in(state);
        assert_eq!(
            step_of(&conversation, None, trigger),
            Step::stay(&conversation),
            "{state:?} {trigger:?}"
        );
    }
    let mut read_only = listed(Some((0, 4)), false);
    read_only.read_only = true;
    let listed_now = step_of(
        &outdated_in(State::Outside),
        None,
        Trigger::Listed(read_only),
    );
    assert!(listed_now.conversation.read_only);
    assert!(listed_now.actions.is_empty());
    // The message that stopped it is gone, past the retention: a gap, and
    // its resync, not counted in the bounds.
    let gap = step_of(&outdated_in(State::Joined), None, Trigger::Gap);
    assert_eq!(gap.conversation.state, State::Resyncing);
    assert_eq!(gap.actions, [ExternalCommit(CommitKind::Resync)]);
    // Told to recreate: the list read, as always; its rows wait.
    assert_eq!(
        after(&outdated_in(State::Joined), None, Trigger::Recreate),
        (State::Joined, vec![ReadList])
    );
}

#[test]
fn a_join_made_ends_the_wait_for_an_update() {
    // Issue #13 (m4): what was sent is still answered; a join made means
    // the group holds no certificate this client cannot read.
    let joining = step_of(
        &outdated_in(State::Joining),
        Some(CommitKind::Join),
        accepted(40),
    );
    assert_eq!(joining.conversation.state, State::Joined);
    assert_eq!(joining.conversation.client_outdated, None);
    let welcomed = step_of(
        &outdated_in(State::AwaitingWelcome),
        None,
        Trigger::WelcomeJoined {
            joined_seq: 3,
            generation: 0,
        },
    );
    assert_eq!(welcomed.conversation.state, State::Joined);
    assert_eq!(welcomed.conversation.client_outdated, None);
    // A member's commit answered: merged later, still waiting.
    let member = step_of(
        &outdated_in(State::Joined),
        Some(CommitKind::Member),
        accepted(40),
    );
    assert_eq!(member.actions, [AcknowledgePending { seq: 40 }, Read]);
    assert!(member.conversation.client_outdated.is_some());
}

#[test]
fn an_update_takes_up_what_waited_in_order() {
    // D6 and minor 2: the inbox, the reading, the external commit, then
    // what is to send; in an alarm, the flag alone.
    let update = |state: State, pending: Option<CommitKind>, context: Context| {
        let next = step(
            &outdated_in(state),
            pending,
            context,
            Trigger::ClientUpdated,
        );
        assert_eq!(next.conversation.client_outdated, None);
        assert_eq!(next.conversation.state, state);
        next.actions
    };
    assert_eq!(
        update(State::Joined, None, waiting()),
        [JoinByWelcome, Read, Flush]
    );
    assert_eq!(update(State::Joined, None, context()), [Read, Flush]);
    assert_eq!(
        update(State::Joining, None, waiting()),
        [JoinByWelcome, ExternalCommit(CommitKind::Join), Flush]
    );
    assert_eq!(
        update(State::Resyncing, Some(CommitKind::Resync), context()),
        [Flush]
    );
    assert_eq!(
        update(State::Broken(BrokenCause::Alarm), None, waiting()),
        []
    );
    // Not waiting for an update: nothing.
    let joined = in_state(State::Joined);
    assert_eq!(
        step_of(&joined, None, Trigger::ClientUpdated),
        Step::stay(&joined)
    );
}

#[test]
fn a_pass_tries_again_what_waits_for_an_update() {
    // m4: the Welcome and the external commit tried again (the pass reads
    // by itself); the flag stays until a join is made or the client changes.
    let retry = |state: State, pending: Option<CommitKind>, context: Context| {
        let next = step(
            &outdated_in(state),
            pending,
            context,
            Trigger::OutdatedRetry,
        );
        assert!(next.conversation.client_outdated.is_some());
        next.actions
    };
    assert_eq!(retry(State::Joined, None, waiting()), [JoinByWelcome]);
    assert_eq!(retry(State::Joined, None, context()), []);
    assert_eq!(
        retry(State::Resyncing, None, context()),
        [ExternalCommit(CommitKind::Resync)]
    );
    assert_eq!(retry(State::Joining, Some(CommitKind::Join), context()), []);
    assert_eq!(
        retry(State::Broken(BrokenCause::Alarm), None, waiting()),
        []
    );
    let joined = in_state(State::Joined);
    assert_eq!(
        step_of(&joined, None, Trigger::OutdatedRetry),
        Step::stay(&joined)
    );
}

/// Manual check of task 12 (ADR 0006): a device that joins after the start
/// of a conversation it never read holds it from its join, which its
/// history says; a device that read it before, or joined at its creation,
/// does not.
#[test]
fn a_device_added_later_holds_the_conversation_from_its_join() {
    let welcome = |joined_seq| Trigger::WelcomeJoined {
        joined_seq,
        generation: 0,
    };
    let mut new_device = Conversation::new(Uuid::from_u128(1), State::AwaitingWelcome, NOW_MS);
    assert_eq!(new_device.cursor, 0);
    let joined = step(&new_device, None, context(), welcome(9));
    assert_eq!(joined.conversation.history_from, 9);
    let at_creation = step(&new_device, None, context(), welcome(1));
    assert_eq!(at_creation.conversation.history_from, 0);
    let member = in_state(State::Outside);
    assert_eq!(
        step(&member, None, context(), welcome(40))
            .conversation
            .history_from,
        0
    );

    // By external commit: a new device, then one that was a member.
    new_device.state = State::Joining;
    let joined = step(&new_device, Some(CommitKind::Join), context(), accepted(12));
    assert_eq!(joined.conversation.state, State::Joined);
    assert_eq!(joined.conversation.history_from, 12);
    let back = in_state(State::Joining);
    let joined = step(&back, Some(CommitKind::Join), context(), accepted(12));
    assert_eq!(joined.conversation.history_from, 0);
    assert!(joined.actions.contains(&WriteGap));
}
