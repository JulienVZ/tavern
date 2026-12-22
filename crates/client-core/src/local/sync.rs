// SPDX-License-Identifier: AGPL-3.0-or-later

//! What the sync engine keeps in the local store (ADR 0019, task 10b;
//! schema version 5): each conversation's state and cursor, its one pending
//! commit, the dates of its resyncs, the outbox, the inbox of Welcomes, and
//! the rows of a conversation that are not plain messages (unreadable,
//! missed). Every function runs in the caller's transaction, so that a
//! change of state commits with the MLS operation that causes it.

use rusqlite::{Connection, OptionalExtension, Row, params};
use uuid::Uuid;

use super::{LocalStoreError, database};

/// At most this many Welcomes wait in the inbox; beyond, the oldest are
/// dropped and their conversations recovered by a resync.
pub(crate) const INBOX_LIMIT: usize = 500;

/// Why a conversation is broken (kept, for tasks 10c and 11).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum BrokenCause {
    /// A commit or a Welcome that breaks the rules (`MlsError::is_alarm`).
    Alarm,
    /// Too many resyncs caused by `OutOfSync`.
    ResyncBounds,
}

impl BrokenCause {
    fn code(self) -> i64 {
        match self {
            Self::Alarm => 1,
            Self::ResyncBounds => 2,
        }
    }

    fn from_code(code: i64) -> Option<Self> {
        Some(match code {
            1 => Self::Alarm,
            2 => Self::ResyncBounds,
            _ => return None,
        })
    }
}

/// A conversation's state on this device (the transition table of ADR
/// 0019, task 10b).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum State {
    /// The conversation has no group yet.
    NoGroup,
    /// This device's creation of the group waits for its outcome.
    Creating,
    /// The list says this device is in the group: its Welcome is awaited.
    AwaitingWelcome,
    /// A member, reading the sequence.
    Joined,
    /// Rejoining by external commit as the same device.
    Resyncing,
    /// Joining by external commit, outside the tree.
    Joining,
    /// Outside the group.
    Outside,
    /// The server asked to remove this device, by the proposal numbered
    /// `proposal`: read up to it, commit nothing.
    BeingRemoved {
        /// The proposal's number in the sequence.
        proposal: u64,
    },
    /// Neither a Welcome nor an external commit can join: reported, waiting.
    Unjoinable,
    /// The group must be recreated (task 10c).
    NeedsRecreation,
    /// Broken, for this cause.
    Broken(BrokenCause),
}

impl State {
    fn code(self) -> i64 {
        match self {
            Self::NoGroup => 1,
            Self::Creating => 2,
            Self::AwaitingWelcome => 3,
            Self::Joined => 4,
            Self::Resyncing => 5,
            Self::Joining => 6,
            Self::Outside => 7,
            Self::BeingRemoved { .. } => 8,
            Self::Unjoinable => 9,
            Self::NeedsRecreation => 10,
            Self::Broken(_) => 11,
        }
    }

    fn from_columns(code: i64, removal: Option<i64>, cause: Option<i64>) -> Option<Self> {
        Some(match code {
            1 => Self::NoGroup,
            2 => Self::Creating,
            3 => Self::AwaitingWelcome,
            4 => Self::Joined,
            5 => Self::Resyncing,
            6 => Self::Joining,
            7 => Self::Outside,
            8 => Self::BeingRemoved {
                proposal: u64::try_from(removal?).ok()?,
            },
            9 => Self::Unjoinable,
            10 => Self::NeedsRecreation,
            11 => Self::Broken(BrokenCause::from_code(cause?)?),
            _ => return None,
        })
    }
}

/// Why a conversation's group is recreated (task 10c).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RecreationCause {
    /// A restored backup: every conversation is recreated.
    Restore,
    /// No member of the group can commit any more.
    DeadGroup,
    /// The user asked, for a conversation broken by its resyncs.
    UserRequest,
}

impl RecreationCause {
    pub(crate) fn code(self) -> i64 {
        match self {
            Self::Restore => 1,
            Self::DeadGroup => 2,
            Self::UserRequest => 3,
        }
    }

    pub(crate) fn from_code(code: i64) -> Option<Self> {
        Some(match code {
            1 => Self::Restore,
            2 => Self::DeadGroup,
            3 => Self::UserRequest,
            _ => return None,
        })
    }
}

/// The recreation a conversation needs, or that this device's pending
/// commit makes (task 10c). The conversation's `generation` stays the one
/// of the group this device holds until the recreation is accepted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Recreation {
    /// The generation it aims at.
    pub(crate) target: u64,
    pub(crate) cause: RecreationCause,
    /// When this device, by its rank, may claim KeyPackages for it.
    pub(crate) not_before_ms: Option<u64>,
    /// Whether the old group's sequence was read to its end.
    pub(crate) old_read: bool,
}

/// The user's retry of a conversation broken by its resyncs (decision 4 of
/// task 10c).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ResyncRetry {
    None,
    /// Its resync is under way, past the bounds for this one time.
    Trying,
    /// It failed: the recreation is offered.
    Failed,
}

/// Where the one `ReportUnjoinable` of a conversation stands.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Report {
    /// Nothing to report.
    None,
    /// To send.
    ToSend,
    /// Sent, its answer awaited.
    Sent,
    /// Answered `RATE_LIMITED`: to send once more at this time.
    RetryAt(u64),
    /// Done: nothing more is sent until the state changes.
    Done,
}

/// A conversation as the engine keeps it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Conversation {
    pub(crate) id: Uuid,
    pub(crate) state: State,
    /// The generation of the group this device holds or joins.
    pub(crate) generation: u64,
    /// The last number of the sequence processed.
    pub(crate) cursor: u64,
    /// The last number acknowledged to the instance (`AckMessages`).
    pub(crate) acked_seq: u64,
    pub(crate) read_only: bool,
    /// The epoch at which a join failed: no new try before another epoch.
    pub(crate) failed_epoch: Option<u64>,
    /// External commits tried at this epoch (at most 3).
    pub(crate) tries: Option<(u64, u32)>,
    /// Creations refused as invalid: after the second, this device leaves
    /// the creation to another one, until a change of circumstances.
    pub(crate) creations_refused: u32,
    /// When the count of refused creations was last set back to zero by a
    /// change of circumstances (at most once a day).
    pub(crate) creations_reset_at_ms: Option<u64>,
    /// A recreation asked for while an alarm holds the conversation:
    /// applied once the user lifted the alarm (task 11).
    pub(crate) recreation_requested: bool,
    /// When this device last committed an update of its leaf.
    pub(crate) leaf_updated_at_ms: Option<u64>,
    pub(crate) report: Report,
    /// How many reports were sent (at most 2: one, and one more on
    /// `RATE_LIMITED`).
    pub(crate) report_sends: u32,
    /// When this device first saw the conversation (the list gives no
    /// creation time).
    pub(crate) created_at_ms: u64,
    /// The recreation it needs or makes (task 10c).
    pub(crate) recreation: Option<Recreation>,
    pub(crate) resync_retry: ResyncRetry,
    /// Messages this device sent since it last updated its leaf.
    pub(crate) sent_since_update: u32,
    /// The earlier DM of the same pair this one continues, after a restore.
    pub(crate) continuation_of: Option<Uuid>,
    /// The generation this device left for a later one, and why if known:
    /// until the line of the new generation is written.
    pub(crate) left: Option<(u64, Option<RecreationCause>)>,
    /// A certificate of a later version than this client reads stops it
    /// (issue #13): it waits for an update of the client.
    pub(crate) client_outdated: Option<Outdated>,
    /// The user kept the pinned keys while this device held this generation
    /// (task 11, C1): no generation up to it is joined again; a recreation
    /// with the pinned keys, or a later generation, follows.
    pub(crate) recreate_pinned: Option<u64>,
    /// With `recreate_pinned`, the alarm the user answered so: a changed
    /// identity key, or a changed device key. `None` when unknown (kept
    /// before version 13 of the store).
    pub(crate) recreate_cause: Option<AlarmCause>,
    /// The number from which this device holds the conversation, when it
    /// joined after its start without having read it before (a device
    /// added later: what came before is not available here, ADR 0006); 0
    /// otherwise.
    pub(crate) history_from: u64,
}

/// Since when a conversation waits for an update of the client (issue #13).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Outdated {
    pub(crate) since_ms: u64,
    /// When the first message this device cannot read was sent, or its
    /// Welcome received: the instance keeps it for the retention from then.
    pub(crate) from_ms: Option<u64>,
}

impl Conversation {
    /// A conversation the engine has not seen before, in `state`.
    pub(crate) fn new(id: Uuid, state: State, created_at_ms: u64) -> Self {
        Self {
            id,
            state,
            generation: 0,
            cursor: 0,
            acked_seq: 0,
            read_only: false,
            failed_epoch: None,
            tries: None,
            creations_refused: 0,
            creations_reset_at_ms: None,
            recreation_requested: false,
            leaf_updated_at_ms: None,
            report: Report::None,
            report_sends: 0,
            created_at_ms,
            recreation: None,
            resync_retry: ResyncRetry::None,
            sent_since_update: 0,
            continuation_of: None,
            left: None,
            client_outdated: None,
            recreate_pinned: None,
            recreate_cause: None,
            history_from: 0,
        }
    }
}

fn int(value: u64) -> i64 {
    i64::try_from(value).unwrap_or(i64::MAX)
}

fn unsigned(value: i64) -> rusqlite::Result<u64> {
    u64::try_from(value).map_err(|_| rusqlite::Error::IntegralValueOutOfRange(0, value))
}

fn small(value: i64) -> rusqlite::Result<u32> {
    u32::try_from(value).map_err(|_| rusqlite::Error::IntegralValueOutOfRange(0, value))
}

fn uuid(bytes: &[u8]) -> rusqlite::Result<Uuid> {
    Uuid::from_slice(bytes).map_err(|_| rusqlite::Error::InvalidQuery)
}

const CONVERSATION_COLUMNS: &str = "conversation_id, state, removal_seq, broken_cause, \
    generation, cursor, acked_seq, read_only, failed_epoch, tries_epoch, tries, \
    creations_refused, leaf_updated_at_ms, report, report_sends, report_retry_at_ms, \
    created_at_ms, recreation_requested, creations_reset_at_ms, recreation_target, \
    recreation_cause, recreation_not_before_ms, recreation_old_read, resync_retry, \
    sent_since_update, continuation_of, left_generation, left_cause, \
    client_outdated_since_ms, client_outdated_from_ms, recreate_pinned, alarm_generation, \
    history_from_seq, recreate_cause";

fn conversation_row(row: &Row<'_>) -> rusqlite::Result<Conversation> {
    let id: Vec<u8> = row.get(0)?;
    let state = State::from_columns(row.get(1)?, row.get(2)?, row.get(3)?)
        .ok_or(rusqlite::Error::InvalidQuery)?;
    let tries_epoch: Option<i64> = row.get(9)?;
    let tries = match tries_epoch {
        Some(epoch) => Some((unsigned(epoch)?, small(row.get(10)?)?)),
        None => None,
    };
    let report = match (row.get::<_, i64>(13)?, row.get::<_, Option<i64>>(15)?) {
        (0, None) => Report::None,
        (1, None) => Report::ToSend,
        (2, None) => Report::Sent,
        (3, Some(at)) => Report::RetryAt(unsigned(at)?),
        (4, None) => Report::Done,
        _ => return Err(rusqlite::Error::InvalidQuery),
    };
    Ok(Conversation {
        id: uuid(&id)?,
        state,
        generation: unsigned(row.get(4)?)?,
        cursor: unsigned(row.get(5)?)?,
        acked_seq: unsigned(row.get(6)?)?,
        read_only: row.get(7)?,
        failed_epoch: row.get::<_, Option<i64>>(8)?.map(unsigned).transpose()?,
        tries,
        creations_refused: small(row.get(11)?)?,
        leaf_updated_at_ms: row.get::<_, Option<i64>>(12)?.map(unsigned).transpose()?,
        report,
        report_sends: small(row.get(14)?)?,
        created_at_ms: unsigned(row.get(16)?)?,
        recreation_requested: row.get(17)?,
        creations_reset_at_ms: row.get::<_, Option<i64>>(18)?.map(unsigned).transpose()?,
        recreation: match (
            row.get::<_, Option<i64>>(19)?,
            row.get::<_, Option<i64>>(20)?,
        ) {
            (Some(target), Some(cause)) => Some(Recreation {
                target: unsigned(target)?,
                cause: RecreationCause::from_code(cause).ok_or(rusqlite::Error::InvalidQuery)?,
                not_before_ms: row.get::<_, Option<i64>>(21)?.map(unsigned).transpose()?,
                old_read: row.get(22)?,
            }),
            (None, None) => None,
            _ => return Err(rusqlite::Error::InvalidQuery),
        },
        resync_retry: match row.get::<_, i64>(23)? {
            0 => ResyncRetry::None,
            1 => ResyncRetry::Trying,
            2 => ResyncRetry::Failed,
            _ => return Err(rusqlite::Error::InvalidQuery),
        },
        sent_since_update: small(row.get(24)?)?,
        continuation_of: row
            .get::<_, Option<Vec<u8>>>(25)?
            .map(|bytes| uuid(&bytes))
            .transpose()?,
        left: match row.get::<_, Option<i64>>(26)? {
            Some(generation) => Some((
                unsigned(generation)?,
                row.get::<_, Option<i64>>(27)?
                    .map(|code| {
                        RecreationCause::from_code(code).ok_or(rusqlite::Error::InvalidQuery)
                    })
                    .transpose()?,
            )),
            None => None,
        },
        client_outdated: match row.get::<_, Option<i64>>(28)? {
            Some(since) => Some(Outdated {
                since_ms: unsigned(since)?,
                from_ms: row.get::<_, Option<i64>>(29)?.map(unsigned).transpose()?,
            }),
            None => None,
        },
        recreate_pinned: match (row.get::<_, bool>(30)?, row.get::<_, Option<i64>>(31)?) {
            (true, Some(generation)) => Some(unsigned(generation)?),
            (false, None) => None,
            _ => return Err(rusqlite::Error::InvalidQuery),
        },
        history_from: unsigned(row.get(32)?)?,
        recreate_cause: row
            .get::<_, Option<i64>>(33)?
            .map(|code| AlarmCause::from_code(code).ok_or(rusqlite::Error::InvalidQuery))
            .transpose()?,
    })
}

/// The conversation `id`, if the engine keeps it.
pub(crate) fn conversation(
    connection: &Connection,
    id: Uuid,
) -> Result<Option<Conversation>, LocalStoreError> {
    connection
        .query_row(
            &format!("SELECT {CONVERSATION_COLUMNS} FROM conversations WHERE conversation_id = ?1"),
            [id.as_bytes().as_slice()],
            conversation_row,
        )
        .optional()
        .map_err(|error| database(&error))
}

/// Every conversation the engine keeps.
pub(crate) fn conversations(connection: &Connection) -> Result<Vec<Conversation>, LocalStoreError> {
    let mut statement = connection
        .prepare(&format!(
            "SELECT {CONVERSATION_COLUMNS} FROM conversations ORDER BY conversation_id"
        ))
        .map_err(|error| database(&error))?;
    statement
        .query_map([], conversation_row)
        .map_err(|error| database(&error))?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|error| database(&error))
}

/// Writes `conversation` as it is (created or replaced).
pub(crate) fn put_conversation(
    connection: &Connection,
    conversation: &Conversation,
    now_ms: u64,
) -> Result<(), LocalStoreError> {
    let removal = match conversation.state {
        State::BeingRemoved { proposal } => Some(int(proposal)),
        _ => None,
    };
    let cause = match conversation.state {
        State::Broken(cause) => Some(cause.code()),
        _ => None,
    };
    let (report, retry_at) = match conversation.report {
        Report::None => (0, None),
        Report::ToSend => (1, None),
        Report::Sent => (2, None),
        Report::RetryAt(at) => (3, Some(int(at))),
        Report::Done => (4, None),
    };
    connection
        .execute(
            &format!(
                "INSERT INTO conversations ({CONVERSATION_COLUMNS}, updated_at_ms) \
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, \
                         ?17, ?18, ?19, ?20, ?21, ?22, ?23, ?24, ?25, ?26, ?27, ?28, ?29, \
                         ?30, ?31, ?32, ?33, ?34, ?35) \
                 ON CONFLICT (conversation_id) DO UPDATE SET \
                     state = excluded.state, removal_seq = excluded.removal_seq, \
                     broken_cause = excluded.broken_cause, generation = excluded.generation, \
                     cursor = excluded.cursor, acked_seq = excluded.acked_seq, \
                     read_only = excluded.read_only, failed_epoch = excluded.failed_epoch, \
                     tries_epoch = excluded.tries_epoch, tries = excluded.tries, \
                     creations_refused = excluded.creations_refused, \
                     leaf_updated_at_ms = excluded.leaf_updated_at_ms, \
                     report = excluded.report, report_sends = excluded.report_sends, \
                     report_retry_at_ms = excluded.report_retry_at_ms, \
                     created_at_ms = excluded.created_at_ms, \
                     recreation_requested = excluded.recreation_requested, \
                     creations_reset_at_ms = excluded.creations_reset_at_ms, \
                     recreation_target = excluded.recreation_target, \
                     recreation_cause = excluded.recreation_cause, \
                     recreation_not_before_ms = excluded.recreation_not_before_ms, \
                     recreation_old_read = excluded.recreation_old_read, \
                     resync_retry = excluded.resync_retry, \
                     sent_since_update = excluded.sent_since_update, \
                     continuation_of = excluded.continuation_of, \
                     left_generation = excluded.left_generation, \
                     left_cause = excluded.left_cause, \
                     client_outdated_since_ms = excluded.client_outdated_since_ms, \
                     client_outdated_from_ms = excluded.client_outdated_from_ms, \
                     recreate_pinned = excluded.recreate_pinned, \
                     alarm_generation = excluded.alarm_generation, \
                     history_from_seq = excluded.history_from_seq, \
                     recreate_cause = excluded.recreate_cause, \
                     updated_at_ms = excluded.updated_at_ms"
            ),
            params![
                conversation.id.as_bytes().as_slice(),
                conversation.state.code(),
                removal,
                cause,
                int(conversation.generation),
                int(conversation.cursor),
                int(conversation.acked_seq),
                conversation.read_only,
                conversation.failed_epoch.map(int),
                conversation.tries.map(|(epoch, _)| int(epoch)),
                conversation.tries.map_or(0, |(_, tries)| i64::from(tries)),
                i64::from(conversation.creations_refused),
                conversation.leaf_updated_at_ms.map(int),
                report,
                i64::from(conversation.report_sends),
                retry_at,
                int(conversation.created_at_ms),
                conversation.recreation_requested,
                conversation.creations_reset_at_ms.map(int),
                conversation
                    .recreation
                    .map(|recreation| int(recreation.target)),
                conversation
                    .recreation
                    .map(|recreation| recreation.cause.code()),
                conversation
                    .recreation
                    .and_then(|recreation| recreation.not_before_ms)
                    .map(int),
                conversation
                    .recreation
                    .is_some_and(|recreation| recreation.old_read),
                match conversation.resync_retry {
                    ResyncRetry::None => 0,
                    ResyncRetry::Trying => 1,
                    ResyncRetry::Failed => 2,
                },
                i64::from(conversation.sent_since_update),
                conversation
                    .continuation_of
                    .map(|id| id.as_bytes().to_vec()),
                conversation.left.map(|(generation, _)| int(generation)),
                conversation
                    .left
                    .and_then(|(_, cause)| cause)
                    .map(RecreationCause::code),
                conversation
                    .client_outdated
                    .map(|outdated| int(outdated.since_ms)),
                conversation
                    .client_outdated
                    .and_then(|outdated| outdated.from_ms)
                    .map(int),
                conversation.recreate_pinned.is_some(),
                conversation.recreate_pinned.map(int),
                int(conversation.history_from),
                conversation.recreate_cause.map(AlarmCause::code),
                int(now_ms),
            ],
        )
        .map(|_| ())
        .map_err(|error| database(&error))
}

/// Writes the line of the generation `generation` of `conversation`,
/// entered at `seq` (rule C of task 10c): once per generation.
pub(crate) fn put_generation_line(
    connection: &Connection,
    conversation: Uuid,
    generation: u64,
    seq: u64,
    cause: Option<RecreationCause>,
    now_ms: u64,
) -> Result<(), LocalStoreError> {
    connection
        .execute(
            // A restore's line carries the date of the backup restored at
            // its instance generation, kept from the notice before it was
            // acknowledged (task 10c).
            "INSERT INTO generation_lines \
                 (conversation_id, generation, seq, cause, backup_taken_at_ms, written_at_ms) \
             VALUES (?1, ?2, ?3, ?4, \
                 CASE WHEN ?4 = 1 THEN (SELECT value FROM client_state \
                     WHERE name = 'backup_taken_at_ms:' || (?2 >> 16)) END, ?5) \
             ON CONFLICT (conversation_id, generation) DO NOTHING",
            params![
                conversation.as_bytes().as_slice(),
                int(generation),
                int(seq),
                cause.map(RecreationCause::code),
                int(now_ms),
            ],
        )
        .map(|_| ())
        .map_err(|error| database(&error))
}

/// Moves the cursor of `id` from `from` to `to`, only if it is still at
/// `from` (read again in the caller's transaction: invariant 1). Returns
/// whether it moved.
pub(crate) fn advance_cursor(
    connection: &Connection,
    id: Uuid,
    from: u64,
    to: u64,
    now_ms: u64,
) -> Result<bool, LocalStoreError> {
    if to <= from {
        return Ok(false);
    }
    connection
        .execute(
            "UPDATE conversations SET cursor = ?3, updated_at_ms = ?4 \
             WHERE conversation_id = ?1 AND cursor = ?2",
            params![id.as_bytes().as_slice(), int(from), int(to), int(now_ms)],
        )
        .map(|changed| changed == 1)
        .map_err(|error| database(&error))
}

/// The kind of a pending commit.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum CommitKind {
    /// The group's first commit, at a new generation.
    Creation,
    /// A member's commit (removals, an update of its leaf).
    Member,
    /// An external commit that joins, the device outside the tree.
    Join,
    /// An external commit that resyncs the device, as itself.
    Resync,
}

impl CommitKind {
    fn code(self) -> i64 {
        match self {
            Self::Creation => 1,
            Self::Member => 2,
            Self::Join => 3,
            Self::Resync => 4,
        }
    }

    fn from_code(code: i64) -> Option<Self> {
        Some(match code {
            1 => Self::Creation,
            2 => Self::Member,
            3 => Self::Join,
            4 => Self::Resync,
            _ => return None,
        })
    }
}

/// The one commit of a conversation waiting for its outcome.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct PendingCommit {
    pub(crate) kind: CommitKind,
    pub(crate) generation: u64,
    /// The epoch it was built for.
    pub(crate) epoch: u64,
    pub(crate) commit: Vec<u8>,
    /// SHA-256 of `commit`: its own commit is recognised in the sequence.
    pub(crate) commit_hash: [u8; 32],
    pub(crate) welcome: Option<Vec<u8>>,
    pub(crate) group_info: Vec<u8>,
    /// Its number in the sequence, once acknowledged.
    pub(crate) seq: Option<u64>,
    /// The first send, and the retention the instance announced then:
    /// never sent again past the retention ([`past_retention`]).
    pub(crate) first_sent: Option<(u64, u32)>,
}

/// Whether something first sent at `first_sent` (the time, and the
/// retention announced then) is past the retention at `now_ms`, counted
/// with the smaller of that retention and the current one: the instance may
/// have purged its record of idempotency, so sending it again could store
/// it twice (a message) or be misread (a commit).
pub(crate) fn past_retention(
    first_sent: Option<(u64, u32)>,
    retention_days: u32,
    now_ms: u64,
) -> bool {
    first_sent.is_some_and(|(at_ms, announced)| {
        let days = u64::from(announced.min(retention_days));
        now_ms.saturating_sub(at_ms) >= days.saturating_mul(24 * 60 * 60 * 1000)
    })
}

/// The pending commit of `id`, if any.
pub(crate) fn pending_commit(
    connection: &Connection,
    id: Uuid,
) -> Result<Option<PendingCommit>, LocalStoreError> {
    connection
        .query_row(
            "SELECT kind, generation, epoch, mls_commit, commit_hash, mls_welcome, \
                    mls_group_info, seq, first_sent_at_ms, retention_days \
             FROM pending_commits WHERE conversation_id = ?1",
            [id.as_bytes().as_slice()],
            |row| {
                let hash: Vec<u8> = row.get(4)?;
                Ok(PendingCommit {
                    kind: CommitKind::from_code(row.get(0)?)
                        .ok_or(rusqlite::Error::InvalidQuery)?,
                    generation: unsigned(row.get(1)?)?,
                    epoch: unsigned(row.get(2)?)?,
                    commit: row.get(3)?,
                    commit_hash: hash.try_into().map_err(|_| rusqlite::Error::InvalidQuery)?,
                    welcome: row.get(5)?,
                    group_info: row.get(6)?,
                    seq: row.get::<_, Option<i64>>(7)?.map(unsigned).transpose()?,
                    first_sent: match (row.get::<_, Option<i64>>(8)?, row.get::<_, Option<i64>>(9)?)
                    {
                        (Some(at_ms), Some(days)) => Some((unsigned(at_ms)?, small(days)?)),
                        _ => None,
                    },
                })
            },
        )
        .optional()
        .map_err(|error| database(&error))
}

/// Keeps `commit` as the pending commit of `id`, before it is sent. A
/// conversation has one at most: keeping a second one fails (invariant 4).
pub(crate) fn keep_pending_commit(
    connection: &Connection,
    id: Uuid,
    commit: &PendingCommit,
    now_ms: u64,
) -> Result<(), LocalStoreError> {
    connection
        .execute(
            "INSERT INTO pending_commits (conversation_id, kind, generation, epoch, mls_commit, \
                 commit_hash, mls_welcome, mls_group_info, seq, first_sent_at_ms, retention_days, \
                 created_at_ms) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)",
            params![
                id.as_bytes().as_slice(),
                commit.kind.code(),
                int(commit.generation),
                int(commit.epoch),
                commit.commit,
                commit.commit_hash.as_slice(),
                commit.welcome,
                commit.group_info,
                commit.seq.map(int),
                commit.first_sent.map(|(at_ms, _)| int(at_ms)),
                commit.first_sent.map(|(_, days)| i64::from(days)),
                int(now_ms),
            ],
        )
        .map(|_| ())
        .map_err(|error| database(&error))
}

/// Records that the pending commit of `id` was sent, with the retention
/// the instance announces: the first time only.
pub(crate) fn pending_commit_sent(
    connection: &Connection,
    id: Uuid,
    now_ms: u64,
    retention_days: u32,
) -> Result<(), LocalStoreError> {
    connection
        .execute(
            "UPDATE pending_commits SET first_sent_at_ms = coalesce(first_sent_at_ms, ?2), \
                 retention_days = coalesce(retention_days, ?3) \
             WHERE conversation_id = ?1",
            params![
                id.as_bytes().as_slice(),
                int(now_ms),
                i64::from(retention_days)
            ],
        )
        .map(|_| ())
        .map_err(|error| database(&error))
}

/// Records the number the instance gave the pending commit of `id`.
pub(crate) fn pending_commit_acknowledged(
    connection: &Connection,
    id: Uuid,
    seq: u64,
) -> Result<(), LocalStoreError> {
    connection
        .execute(
            "UPDATE pending_commits SET seq = ?2 WHERE conversation_id = ?1",
            params![id.as_bytes().as_slice(), int(seq)],
        )
        .map(|_| ())
        .map_err(|error| database(&error))
}

/// Drops the pending commit of `id`: merged, settled or abandoned.
pub(crate) fn drop_pending_commit(
    connection: &Connection,
    id: Uuid,
) -> Result<(), LocalStoreError> {
    connection
        .execute(
            "DELETE FROM pending_commits WHERE conversation_id = ?1",
            [id.as_bytes().as_slice()],
        )
        .map(|_| ())
        .map_err(|error| database(&error))
}

/// Records a resync of `id` caused by `OutOfSync`, and forgets those older
/// than 30 days, which no bound counts.
pub(crate) fn record_resync(
    connection: &Connection,
    id: Uuid,
    now_ms: u64,
) -> Result<(), LocalStoreError> {
    const MONTH_MS: u64 = 30 * 24 * 60 * 60 * 1000;
    connection
        .execute(
            "DELETE FROM resyncs WHERE conversation_id = ?1 AND at_ms <= ?2",
            params![
                id.as_bytes().as_slice(),
                int(now_ms.saturating_sub(MONTH_MS))
            ],
        )
        .map_err(|error| database(&error))?;
    connection
        .execute(
            "INSERT INTO resyncs (conversation_id, at_ms) VALUES (?1, ?2)",
            params![id.as_bytes().as_slice(), int(now_ms)],
        )
        .map(|_| ())
        .map_err(|error| database(&error))
}

/// How many resyncs of `id` caused by `OutOfSync` happened after `since_ms`.
pub(crate) fn resyncs_since(
    connection: &Connection,
    id: Uuid,
    since_ms: u64,
) -> Result<u32, LocalStoreError> {
    connection
        .query_row(
            "SELECT count(*) FROM resyncs WHERE conversation_id = ?1 AND at_ms > ?2",
            params![id.as_bytes().as_slice(), int(since_ms)],
            |row| small(row.get(0)?),
        )
        .map_err(|error| database(&error))
}

/// Where an outbox entry stands.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum OutboxStatus {
    /// To send, or sent and waiting for its answer.
    Waiting,
    /// Refused for good, or three transient failures: "not sent, retry".
    Failed,
    /// Past the retention since its first send: never sent again.
    Expired,
}

impl OutboxStatus {
    fn code(self) -> i64 {
        match self {
            Self::Waiting => 1,
            Self::Failed => 2,
            Self::Expired => 3,
        }
    }

    fn from_code(code: i64) -> Option<Self> {
        Some(match code {
            1 => Self::Waiting,
            2 => Self::Failed,
            3 => Self::Expired,
            _ => return None,
        })
    }
}

/// Why an outbox entry failed (task 12): kept with it, for the screen.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum OutboxFailure {
    /// The instance refused it for good: never sent again as it is.
    RefusedPermanently,
    /// Three transient failures: it may be sent again.
    FailedTransient,
}

impl OutboxFailure {
    fn code(self) -> i64 {
        match self {
            Self::RefusedPermanently => 1,
            Self::FailedTransient => 2,
        }
    }

    fn from_code(code: i64) -> Option<Self> {
        Some(match code {
            1 => Self::RefusedPermanently,
            2 => Self::FailedTransient,
            _ => return None,
        })
    }
}

/// A message written on this device, not yet in the sequence.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct OutboxEntry {
    /// Its local id and display order.
    pub(crate) id: i64,
    pub(crate) conversation: Uuid,
    pub(crate) client_message_id: Uuid,
    pub(crate) body: Vec<u8>,
    /// The ciphertext sent, with its generation and epoch.
    pub(crate) ciphertext: Option<(Vec<u8>, u64, u64)>,
    pub(crate) status: OutboxStatus,
    /// Transient failures counted (at most 3).
    pub(crate) failures: u32,
    pub(crate) next_attempt_at_ms: Option<u64>,
    /// The first send, and the retention the instance announced then.
    pub(crate) first_sent: Option<(u64, u32)>,
    pub(crate) created_at_ms: u64,
    /// Why it failed, when it did (`None` for a failure of an earlier
    /// version).
    pub(crate) failure: Option<OutboxFailure>,
}

const OUTBOX_COLUMNS: &str = "id, conversation_id, client_message_id, body, ciphertext, \
    generation, epoch, status, failures, next_attempt_at_ms, first_sent_at_ms, retention_days, \
    created_at_ms, failure";

fn outbox_row(row: &Row<'_>) -> rusqlite::Result<OutboxEntry> {
    let conversation: Vec<u8> = row.get(1)?;
    let client_message_id: Vec<u8> = row.get(2)?;
    let ciphertext = match row.get::<_, Option<Vec<u8>>>(4)? {
        Some(bytes) => Some((bytes, unsigned(row.get(5)?)?, unsigned(row.get(6)?)?)),
        None => None,
    };
    let first_sent = match row.get::<_, Option<i64>>(10)? {
        Some(at) => Some((unsigned(at)?, small(row.get(11)?)?)),
        None => None,
    };
    Ok(OutboxEntry {
        id: row.get(0)?,
        conversation: uuid(&conversation)?,
        client_message_id: uuid(&client_message_id)?,
        body: row.get(3)?,
        ciphertext,
        status: OutboxStatus::from_code(row.get(7)?).ok_or(rusqlite::Error::InvalidQuery)?,
        failures: small(row.get(8)?)?,
        next_attempt_at_ms: row.get::<_, Option<i64>>(9)?.map(unsigned).transpose()?,
        first_sent,
        created_at_ms: unsigned(row.get(12)?)?,
        failure: row
            .get::<_, Option<i64>>(13)?
            .map(|code| OutboxFailure::from_code(code).ok_or(rusqlite::Error::InvalidQuery))
            .transpose()?,
    })
}

/// Queues `body` for `conversation`: its local id.
pub(crate) fn queue_message(
    connection: &Connection,
    conversation: Uuid,
    client_message_id: Uuid,
    body: &[u8],
    now_ms: u64,
) -> Result<i64, LocalStoreError> {
    connection
        .execute(
            "INSERT INTO outbox (conversation_id, client_message_id, body, status, failures, \
                 created_at_ms) VALUES (?1, ?2, ?3, 1, 0, ?4)",
            params![
                conversation.as_bytes().as_slice(),
                client_message_id.as_bytes().as_slice(),
                body,
                int(now_ms),
            ],
        )
        .map_err(|error| database(&error))?;
    Ok(connection.last_insert_rowid())
}

/// The outbox of `conversation`, in display order.
pub(crate) fn outbox(
    connection: &Connection,
    conversation: Uuid,
) -> Result<Vec<OutboxEntry>, LocalStoreError> {
    let mut statement = connection
        .prepare(&format!(
            "SELECT {OUTBOX_COLUMNS} FROM outbox WHERE conversation_id = ?1 ORDER BY id"
        ))
        .map_err(|error| database(&error))?;
    statement
        .query_map([conversation.as_bytes().as_slice()], outbox_row)
        .map_err(|error| database(&error))?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|error| database(&error))
}

/// The waiting entry of `conversation` whose ciphertext is `ciphertext`:
/// this device's own message found in the sequence, its acknowledgement
/// lost.
pub(crate) fn outbox_by_ciphertext(
    connection: &Connection,
    conversation: Uuid,
    ciphertext: &[u8],
) -> Result<Option<OutboxEntry>, LocalStoreError> {
    connection
        .query_row(
            &format!(
                "SELECT {OUTBOX_COLUMNS} FROM outbox \
                 WHERE conversation_id = ?1 AND ciphertext = ?2 AND status = 1"
            ),
            params![conversation.as_bytes().as_slice(), ciphertext],
            outbox_row,
        )
        .optional()
        .map_err(|error| database(&error))
}

/// Writes `entry` back (its ciphertext, status, failures, next attempt and
/// first send).
pub(crate) fn update_outbox(
    connection: &Connection,
    entry: &OutboxEntry,
) -> Result<(), LocalStoreError> {
    let (ciphertext, generation, epoch) = match &entry.ciphertext {
        Some((bytes, generation, epoch)) => (
            Some(bytes.as_slice()),
            Some(int(*generation)),
            Some(int(*epoch)),
        ),
        None => (None, None, None),
    };
    connection
        .execute(
            "UPDATE outbox SET ciphertext = ?2, generation = ?3, epoch = ?4, status = ?5, \
                 failures = ?6, next_attempt_at_ms = ?7, first_sent_at_ms = ?8, \
                 retention_days = ?9, failure = ?10 \
             WHERE id = ?1",
            params![
                entry.id,
                ciphertext,
                generation,
                epoch,
                entry.status.code(),
                i64::from(entry.failures),
                entry.next_attempt_at_ms.map(int),
                entry.first_sent.map(|(at, _)| int(at)),
                entry.first_sent.map(|(_, days)| i64::from(days)),
                entry.failure.map(OutboxFailure::code),
            ],
        )
        .map(|_| ())
        .map_err(|error| database(&error))
}

/// The entry `id` is in the sequence at `seq`: its text becomes a message
/// there, with its local id and this account as its sender (`me`: never an
/// unread message, task 12), and leaves the outbox.
pub(crate) fn deliver_outbox(
    connection: &Connection,
    id: i64,
    seq: u64,
    sender_device: Uuid,
    me: Uuid,
    sent_at_ms: u64,
) -> Result<(), LocalStoreError> {
    let conversation: Option<Vec<u8>> = connection
        .query_row(
            "SELECT conversation_id FROM outbox WHERE id = ?1",
            [id],
            |row| row.get(0),
        )
        .optional()
        .map_err(|error| database(&error))?;
    let Some(conversation) = conversation else {
        return Err(LocalStoreError::Database(format!("no outbox entry {id}")));
    };
    // The original acknowledgement of a message encrypted again after a
    // gap that covers its number (review of 10b, important 2): the gap is
    // cut around it; an unreadable row there gives way to the text; a text
    // already there (found by reading) stays. Never an error that would
    // hold the outbox.
    carve_gap(connection, &conversation, seq)?;
    connection
        .execute(
            "DELETE FROM messages WHERE conversation_id = ?1 AND seq = ?2 AND kind = 2",
            params![conversation.as_slice(), int(seq)],
        )
        .map_err(|error| database(&error))?;
    connection
        .execute(
            "INSERT INTO messages (conversation_id, seq, sender_device_id, sent_at_ms, body, \
                 kind, outbox_id, sender_user) \
             SELECT conversation_id, ?2, ?3, ?4, body, 1, id, ?5 FROM outbox WHERE id = ?1 \
             ON CONFLICT (conversation_id, seq) DO NOTHING",
            params![
                id,
                int(seq),
                sender_device.as_bytes().as_slice(),
                int(sent_at_ms),
                me.as_bytes().as_slice(),
            ],
        )
        .map_err(|error| database(&error))?;
    connection
        .execute("DELETE FROM outbox WHERE id = ?1", [id])
        .map(|_| ())
        .map_err(|error| database(&error))
}

/// Deletes the outbox entry `id` (the user deleted a message that failed).
pub(crate) fn delete_outbox(connection: &Connection, id: i64) -> Result<(), LocalStoreError> {
    connection
        .execute("DELETE FROM outbox WHERE id = ?1", [id])
        .map(|_| ())
        .map_err(|error| database(&error))
}

/// Cuts the gap row that covers `seq`, if any, around it: what is left of
/// it before and after stays a gap.
fn carve_gap(
    connection: &Connection,
    conversation: &[u8],
    seq: u64,
) -> Result<(), LocalStoreError> {
    let covering: Option<(i64, i64, i64)> = connection
        .query_row(
            "SELECT seq, gap_until, sent_at_ms FROM messages \
             WHERE conversation_id = ?1 AND kind = 3 AND seq <= ?2 AND gap_until >= ?2 \
             ORDER BY seq DESC LIMIT 1",
            params![conversation, int(seq)],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )
        .optional()
        .map_err(|error| database(&error))?;
    let Some((start, until, at)) = covering else {
        return Ok(());
    };
    let (start, until) = (
        unsigned(start).map_err(|error| database(&error))?,
        unsigned(until).map_err(|error| database(&error))?,
    );
    connection
        .execute(
            "DELETE FROM messages WHERE conversation_id = ?1 AND seq = ?2",
            params![conversation, int(start)],
        )
        .map_err(|error| database(&error))?;
    for (from, to) in [(start, seq.saturating_sub(1)), (seq + 1, until)] {
        if from <= to && from != seq {
            connection
                .execute(
                    "INSERT INTO messages (conversation_id, seq, sent_at_ms, body, kind, gap_until) \
                     VALUES (?1, ?2, ?3, x'', 3, ?4)",
                    params![conversation, int(from), at, int(to)],
                )
                .map_err(|error| database(&error))?;
        }
    }
    Ok(())
}

/// Writes that the message numbered `seq` could not be decrypted.
pub(crate) fn store_unreadable(
    connection: &Connection,
    conversation: Uuid,
    seq: u64,
    sender_device: Option<Uuid>,
    sent_at_ms: u64,
) -> Result<(), LocalStoreError> {
    connection
        .execute(
            "INSERT INTO messages (conversation_id, seq, sender_device_id, sent_at_ms, body, kind) \
             VALUES (?1, ?2, ?3, ?4, x'', 2)",
            params![
                conversation.as_bytes().as_slice(),
                int(seq),
                sender_device.map(|device| device.as_bytes().to_vec()),
                int(sent_at_ms),
            ],
        )
        .map(|_| ())
        .map_err(|error| database(&error))
}

/// Writes that the numbers `from..=until` were missed (a gap, or what a
/// resync skipped), shown as "missed messages". Nothing when the range is
/// empty. A gap written at `from` already (when it was found) is widened
/// (once the resync that follows it is accepted).
pub(crate) fn store_gap(
    connection: &Connection,
    conversation: Uuid,
    from: u64,
    until: u64,
    now_ms: u64,
) -> Result<(), LocalStoreError> {
    if from == 0 || until < from {
        return Ok(());
    }
    // The numbers of the range this device has a row for (its own messages,
    // a gap already written): the gap is written around them, one row per
    // run of missing numbers, so that none is hidden.
    let mut statement = connection
        .prepare(
            "SELECT seq, kind, gap_until FROM messages \
             WHERE conversation_id = ?1 AND seq >= ?2 AND seq <= ?3 ORDER BY seq",
        )
        .map_err(|error| database(&error))?;
    let kept = statement
        .query_map(
            params![conversation.as_bytes().as_slice(), int(from), int(until)],
            |row| {
                Ok((
                    row.get::<_, i64>(0)?,
                    row.get::<_, i64>(1)?,
                    row.get::<_, Option<i64>>(2)?,
                ))
            },
        )
        .map_err(|error| database(&error))?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|error| database(&error))?;
    let mut next = from;
    // Each run of missing numbers, and the gap row it extends if it
    // follows one at once.
    let mut runs: Vec<(u64, u64, Option<u64>)> = Vec::new();
    let mut gap_before: Option<u64> = None;
    for (seq, kind, gap_until) in kept {
        let seq = unsigned(seq).map_err(|error| database(&error))?;
        // A row occupies its number, a gap row its whole range.
        let end = match (kind, gap_until) {
            (3, Some(gap_until)) => unsigned(gap_until).map_err(|error| database(&error))?,
            _ => seq,
        };
        if seq > next {
            runs.push((next, seq - 1, gap_before));
        }
        if end.saturating_add(1) > next {
            next = end.saturating_add(1);
            gap_before = (kind == 3).then_some(seq);
        }
    }
    if next <= until {
        runs.push((next, until, gap_before));
    }
    for (start, end, extended) in runs {
        match extended {
            Some(gap) => connection.execute(
                "UPDATE messages SET gap_until = max(gap_until, ?3) \
                 WHERE conversation_id = ?1 AND seq = ?2 AND kind = 3",
                params![conversation.as_bytes().as_slice(), int(gap), int(end)],
            ),
            None => connection.execute(
                "INSERT INTO messages (conversation_id, seq, sent_at_ms, body, kind, gap_until) \
                 VALUES (?1, ?2, ?3, x'', 3, ?4)",
                params![
                    conversation.as_bytes().as_slice(),
                    int(start),
                    int(now_ms),
                    int(end)
                ],
            ),
        }
        .map_err(|error| database(&error))?;
    }
    Ok(())
}

/// A Welcome in the inbox.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct InboxEntry {
    pub(crate) welcome_id: Uuid,
    pub(crate) conversation: Uuid,
    /// The commit that added this device (gateway minor 9): its cursor.
    pub(crate) joined_seq: u64,
    /// The Welcome; `None` once processed, dropped or stale.
    pub(crate) payload: Option<Vec<u8>>,
    pub(crate) acked: bool,
    /// When it came: the messages after it wait on the instance for the
    /// retention from then (issue #13).
    pub(crate) received_at_ms: u64,
}

/// What putting a Welcome in the inbox did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Received {
    /// A Welcome not seen before (else: already there, nothing written).
    pub(crate) new: bool,
    /// The conversations of the oldest Welcomes dropped to stay within
    /// [`INBOX_LIMIT`]: to recover by a resync.
    pub(crate) dropped: Vec<Uuid>,
}

/// Puts a Welcome in the inbox, deduplicated by its id.
pub(crate) fn receive_welcome(
    connection: &Connection,
    welcome_id: Uuid,
    conversation: Uuid,
    joined_seq: u64,
    payload: &[u8],
    now_ms: u64,
) -> Result<Received, LocalStoreError> {
    let inserted = connection
        .execute(
            "INSERT INTO inbox (welcome_id, conversation_id, joined_seq, payload, acked, \
                 received_at_ms) VALUES (?1, ?2, ?3, ?4, 0, ?5) \
             ON CONFLICT (welcome_id) DO NOTHING",
            params![
                welcome_id.as_bytes().as_slice(),
                conversation.as_bytes().as_slice(),
                int(joined_seq),
                payload,
                int(now_ms),
            ],
        )
        .map_err(|error| database(&error))?;
    if inserted == 0 {
        return Ok(Received {
            new: false,
            dropped: Vec::new(),
        });
    }
    let mut statement = connection
        .prepare(
            "SELECT welcome_id, conversation_id FROM inbox WHERE payload IS NOT NULL \
             ORDER BY received_at_ms DESC, rowid DESC LIMIT -1 OFFSET ?1",
        )
        .map_err(|error| database(&error))?;
    let over: Vec<(Vec<u8>, Vec<u8>)> = statement
        .query_map([i64::try_from(INBOX_LIMIT).unwrap_or(i64::MAX)], |row| {
            Ok((row.get(0)?, row.get(1)?))
        })
        .map_err(|error| database(&error))?
        .collect::<Result<_, _>>()
        .map_err(|error| database(&error))?;
    let mut dropped = Vec::with_capacity(over.len());
    for (welcome, conversation) in over {
        settle_welcome_bytes(connection, &welcome)?;
        let conversation = uuid(&conversation).map_err(|error| database(&error))?;
        if !dropped.contains(&conversation) {
            dropped.push(conversation);
        }
    }
    Ok(Received { new: true, dropped })
}

/// The Welcome `welcome_id`, if the inbox has it.
#[cfg(test)]
pub(crate) fn welcome(
    connection: &Connection,
    welcome_id: Uuid,
) -> Result<Option<InboxEntry>, LocalStoreError> {
    connection
        .query_row(
            "SELECT welcome_id, conversation_id, joined_seq, payload, acked, received_at_ms FROM inbox \
             WHERE welcome_id = ?1",
            [welcome_id.as_bytes().as_slice()],
            inbox_row,
        )
        .optional()
        .map_err(|error| database(&error))
}

fn inbox_row(row: &Row<'_>) -> rusqlite::Result<InboxEntry> {
    let welcome: Vec<u8> = row.get(0)?;
    let conversation: Vec<u8> = row.get(1)?;
    Ok(InboxEntry {
        welcome_id: uuid(&welcome)?,
        conversation: uuid(&conversation)?,
        joined_seq: unsigned(row.get(2)?)?,
        payload: row.get(3)?,
        acked: row.get(4)?,
        received_at_ms: unsigned(row.get(5)?)?,
    })
}

/// The Welcomes waiting to be processed, oldest first.
pub(crate) fn waiting_welcomes(
    connection: &Connection,
) -> Result<Vec<InboxEntry>, LocalStoreError> {
    let mut statement = connection
        .prepare(
            "SELECT welcome_id, conversation_id, joined_seq, payload, acked, received_at_ms FROM inbox \
             WHERE payload IS NOT NULL ORDER BY received_at_ms, rowid",
        )
        .map_err(|error| database(&error))?;
    statement
        .query_map([], inbox_row)
        .map_err(|error| database(&error))?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|error| database(&error))
}

/// The ids of the Welcomes not acknowledged yet, oldest first.
pub(crate) fn unacknowledged_welcomes(
    connection: &Connection,
) -> Result<Vec<Uuid>, LocalStoreError> {
    let mut statement = connection
        .prepare("SELECT welcome_id FROM inbox WHERE acked = 0 ORDER BY received_at_ms, rowid")
        .map_err(|error| database(&error))?;
    statement
        .query_map([], |row| uuid(&row.get::<_, Vec<u8>>(0)?))
        .map_err(|error| database(&error))?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|error| database(&error))
}

/// The instance confirmed `AckWelcome` (or answered `NOT_FOUND`): the row
/// goes once the Welcome is settled too.
pub(crate) fn welcome_acknowledged(
    connection: &Connection,
    welcome_id: Uuid,
) -> Result<(), LocalStoreError> {
    let id = welcome_id.as_bytes().as_slice();
    connection
        .execute("UPDATE inbox SET acked = 1 WHERE welcome_id = ?1", [id])
        .map_err(|error| database(&error))?;
    connection
        .execute(
            "DELETE FROM inbox WHERE welcome_id = ?1 AND payload IS NULL",
            [id],
        )
        .map(|_| ())
        .map_err(|error| database(&error))
}

/// The Welcome `welcome_id` was processed, dropped or found stale: its
/// bytes are erased (`secure_delete`; the caller erases the journal after
/// the transaction), its row kept until acknowledged.
pub(crate) fn settle_welcome(
    connection: &Connection,
    welcome_id: Uuid,
) -> Result<(), LocalStoreError> {
    settle_welcome_bytes(connection, welcome_id.as_bytes())
}

fn settle_welcome_bytes(connection: &Connection, welcome_id: &[u8]) -> Result<(), LocalStoreError> {
    connection
        .execute(
            "DELETE FROM inbox WHERE welcome_id = ?1 AND acked = 1",
            [welcome_id],
        )
        .map_err(|error| database(&error))?;
    connection
        .execute(
            "UPDATE inbox SET payload = NULL WHERE welcome_id = ?1",
            [welcome_id],
        )
        .map(|_| ())
        .map_err(|error| database(&error))
}

/// What raised an alarm (ADR 0019, section 11).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum AlarmCause {
    /// A leaf that is not a verified device of a participant.
    Leaf,
    /// A commit that breaks Tavern's policy.
    Policy,
    /// A commit that refers to a proposal this device does not have.
    UnknownProposal,
    /// A commit the server should have refused.
    InvalidCommit,
    /// A device seen before shows up with another key (task 11, P).
    DeviceChanged,
    /// A user's identity key is served differently from the one pinned, or
    /// a leaf is certified by such a key (task 11, I).
    IdentityChanged,
    /// This account's own identity key is served differently from the one
    /// pinned at the unlock of the root secret (task 11, S): an alarm of the
    /// account, never of a conversation.
    OwnIdentityChanged,
}

impl AlarmCause {
    fn code(self) -> i64 {
        match self {
            Self::Leaf => 1,
            Self::Policy => 2,
            Self::UnknownProposal => 3,
            Self::InvalidCommit => 4,
            Self::DeviceChanged => 5,
            Self::IdentityChanged => 6,
            Self::OwnIdentityChanged => 7,
        }
    }

    /// Whether only keeping the pinned key lifts it (task 11, D3').
    pub(crate) fn kept_only(self) -> bool {
        matches!(self, Self::DeviceChanged | Self::IdentityChanged)
    }

    fn from_code(code: i64) -> Option<Self> {
        Some(match code {
            1 => Self::Leaf,
            2 => Self::Policy,
            3 => Self::UnknownProposal,
            4 => Self::InvalidCommit,
            5 => Self::DeviceChanged,
            6 => Self::IdentityChanged,
            7 => Self::OwnIdentityChanged,
            _ => return None,
        })
    }
}

/// An alarm as kept: what raised it, who, when, and whether the user lifted
/// it. No transition erases it; a broken conversation is its consequence.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct AlarmRecord {
    pub(crate) cause: AlarmCause,
    /// The sender of the message that raised it, when known.
    pub(crate) device: Option<Uuid>,
    /// Its user, when known.
    pub(crate) user: Option<Uuid>,
    pub(crate) at_ms: u64,
    pub(crate) lifted: bool,
}

/// Records an alarm of `conversation` (`None`: of the account), in the
/// transaction of the transition it causes, unless one of the same cause,
/// user and device is open there already (task 11, I1 and Im3). An alarm
/// about an identity key names no device. Returns whether it is new.
pub(crate) fn record_alarm(
    connection: &Connection,
    conversation: Option<Uuid>,
    alarm: &AlarmRecord,
) -> Result<bool, LocalStoreError> {
    let device = match alarm.cause {
        AlarmCause::IdentityChanged | AlarmCause::OwnIdentityChanged => None,
        _ => alarm.device,
    };
    connection
        .execute(
            "INSERT INTO alarms (conversation_id, cause, device_id, user_id, at_ms, lifted) \
             VALUES (?1, ?2, ?3, ?4, ?5, 0) ON CONFLICT DO NOTHING",
            params![
                conversation.map(|id| id.as_bytes().to_vec()),
                alarm.cause.code(),
                device.map(|device| device.as_bytes().to_vec()),
                alarm.user.map(|user| user.as_bytes().to_vec()),
                int(alarm.at_ms),
            ],
        )
        .map(|inserted| inserted == 1)
        .map_err(|error| database(&error))
}

/// The cause and user of each alarm of `conversation` not lifted.
pub(crate) fn open_alarms(
    connection: &Connection,
    conversation: Uuid,
) -> Result<Vec<(AlarmCause, Option<Uuid>)>, LocalStoreError> {
    let mut statement = connection
        .prepare(
            "SELECT cause, user_id FROM alarms WHERE conversation_id = ?1 AND lifted = 0 \
             ORDER BY id",
        )
        .map_err(|error| database(&error))?;
    statement
        .query_map([conversation.as_bytes().as_slice()], |row| {
            let user: Option<Vec<u8>> = row.get(1)?;
            Ok((
                AlarmCause::from_code(row.get(0)?).ok_or(rusqlite::Error::InvalidQuery)?,
                user.as_deref().map(uuid).transpose()?,
            ))
        })
        .map_err(|error| database(&error))?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|error| database(&error))
}

/// Lifts the alarms of `conversation` that a plain lifting lifts (task 11,
/// D3'): every one not lifted whose cause is not lifted by keeping the
/// pinned key alone. Returns their ids.
pub(crate) fn lift_alarms(
    connection: &Connection,
    conversation: Uuid,
    now_ms: u64,
) -> Result<Vec<i64>, LocalStoreError> {
    let mut statement = connection
        .prepare(
            "UPDATE alarms SET lifted = 1, lifted_at_ms = ?2 \
             WHERE conversation_id = ?1 AND lifted = 0 AND cause IN (1, 2, 3, 4) RETURNING id",
        )
        .map_err(|error| database(&error))?;
    statement
        .query_map(
            params![conversation.as_bytes().as_slice(), int(now_ms)],
            |row| row.get(0),
        )
        .map_err(|error| database(&error))?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|error| database(&error))
}

/// The user keeps the pinned key of `user` for `cause` (task 11, C1;
/// review of plan v2, Im3): every change of that user's keys for that
/// cause not kept yet is kept (its identity key, or the keys of all its
/// devices), and the alarms of that user and cause in `conversation` are
/// lifted.
pub(crate) fn keep_pinned(
    connection: &Connection,
    conversation: Uuid,
    user: Uuid,
    cause: AlarmCause,
    now_ms: u64,
) -> Result<(), LocalStoreError> {
    let changes = match cause {
        AlarmCause::IdentityChanged => {
            "UPDATE identity_key_changes SET kept_at_ms = ?2 \
             WHERE user_id = ?1 AND kept_at_ms IS NULL"
        }
        AlarmCause::DeviceChanged => {
            "UPDATE device_key_changes SET kept_at_ms = ?2 \
             WHERE user_id = ?1 AND kept_at_ms IS NULL"
        }
        _ => return Ok(()),
    };
    connection
        .execute(changes, params![user.as_bytes().as_slice(), int(now_ms)])
        .map_err(|error| database(&error))?;
    connection
        .execute(
            "UPDATE alarms SET lifted = 1, lifted_at_ms = ?4 \
             WHERE conversation_id = ?1 AND user_id = ?2 AND cause = ?3 AND lifted = 0",
            params![
                conversation.as_bytes().as_slice(),
                user.as_bytes().as_slice(),
                cause.code(),
                int(now_ms),
            ],
        )
        .map(|_| ())
        .map_err(|error| database(&error))
}

/// What this device holds about a user's identity key (task 11, V): the
/// key pinned and when, the key served last, the key the user marked
/// verified, and whether the user waits on a change of key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct UserTrust {
    pub(crate) pinned: Vec<u8>,
    pub(crate) pinned_at_ms: u64,
    pub(crate) served: Option<Vec<u8>>,
    pub(crate) verified: Option<Vec<u8>>,
    pub(crate) pending: bool,
}

/// What this device holds about `user`'s identity key; `None` before it
/// pinned one.
pub(crate) fn user_trust(
    connection: &Connection,
    user: Uuid,
) -> Result<Option<UserTrust>, LocalStoreError> {
    let Some(mut trust) = connection
        .query_row(
            "SELECT identity_key, pinned_at_ms, served_key, verified_key \
             FROM identity_keys WHERE user_id = ?1",
            [user.as_bytes().as_slice()],
            |row| {
                Ok(UserTrust {
                    pinned: row.get(0)?,
                    pinned_at_ms: unsigned(row.get(1)?)?,
                    served: row.get(2)?,
                    verified: row.get(3)?,
                    pending: false,
                })
            },
        )
        .optional()
        .map_err(|error| database(&error))?
    else {
        return Ok(None);
    };
    trust.pending = identity_pending(connection, user)?;
    Ok(Some(trust))
}

/// The user compared the safety numbers with `user` (task 11, D5): the key
/// pinned for `user` is marked verified on this device, with its date. Returns
/// whether a key is pinned for `user`.
pub(crate) fn mark_verified(
    connection: &Connection,
    user: Uuid,
    now_ms: u64,
) -> Result<bool, LocalStoreError> {
    connection
        .execute(
            "UPDATE identity_keys SET verified_key = identity_key, verified_at_ms = ?2 \
             WHERE user_id = ?1",
            params![user.as_bytes().as_slice(), int(now_ms)],
        )
        .map(|updated| updated == 1)
        .map_err(|error| database(&error))
}

/// The user lifts the alarm of the account (task 11, m3): only once the
/// instance serves `me`'s pinned identity key again (or never served
/// another one). Returns whether it was lifted; `false` while the key
/// served last differs from the pinned one, and nothing changes.
pub(crate) fn lift_own_alarm(
    connection: &Connection,
    me: Uuid,
    now_ms: u64,
) -> Result<bool, LocalStoreError> {
    let served_right: bool = connection
        .query_row(
            "SELECT EXISTS (SELECT 1 FROM identity_keys WHERE user_id = ?1 \
                 AND (served_key IS NULL OR served_key = identity_key))",
            [me.as_bytes().as_slice()],
            |row| row.get(0),
        )
        .map_err(|error| database(&error))?;
    if !served_right {
        return Ok(false);
    }
    connection
        .execute(
            "UPDATE alarms SET lifted = 1, lifted_at_ms = ?1 \
             WHERE conversation_id IS NULL AND cause = 7 AND lifted = 0",
            [int(now_ms)],
        )
        .map_err(|error| database(&error))?;
    Ok(true)
}

/// The name, in `client_state`, of the version of the client that ran last
/// (issue #13, D6).
const CLIENT_VERSION: &str = "client_version";

/// Records `version` as the client's that runs now, and gives the
/// conversations waiting for an update if it is another one than the
/// client's that ran last.
pub(crate) fn client_changed(
    connection: &Connection,
    version: u64,
) -> Result<Vec<Uuid>, LocalStoreError> {
    let before: Option<i64> = connection
        .query_row(
            "SELECT value FROM client_state WHERE name = ?1",
            [CLIENT_VERSION],
            |row| row.get(0),
        )
        .optional()
        .map_err(|error| database(&error))?;
    if before == Some(int(version)) {
        return Ok(Vec::new());
    }
    connection
        .execute(
            "INSERT INTO client_state (name, value) VALUES (?1, ?2) \
             ON CONFLICT (name) DO UPDATE SET value = excluded.value",
            params![CLIENT_VERSION, int(version)],
        )
        .map_err(|error| database(&error))?;
    let mut statement = connection
        .prepare(
            "SELECT conversation_id FROM conversations \
             WHERE client_outdated_since_ms IS NOT NULL",
        )
        .map_err(|error| database(&error))?;
    statement
        .query_map([], |row| uuid(&row.get::<_, Vec<u8>>(0)?))
        .map_err(|error| database(&error))?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|error| database(&error))
}

/// The name, in `client_state`, of when this device's store last replaced
/// one it had (task 11, T).
const STORE_RESET_AT: &str = "store_reset_at_ms";

/// Records that this store replaced one this device had: erased (a key
/// that no longer opened it), gone, or set aside unreadable.
pub(crate) fn mark_store_reset(
    connection: &Connection,
    now_ms: u64,
) -> Result<(), LocalStoreError> {
    connection
        .execute(
            "INSERT INTO client_state (name, value) VALUES (?1, ?2) \
             ON CONFLICT (name) DO UPDATE SET value = excluded.value",
            params![STORE_RESET_AT, int(now_ms)],
        )
        .map(|_| ())
        .map_err(|error| database(&error))
}

/// When this device's store last replaced one it had, if ever.
pub(crate) fn store_reset_at(connection: &Connection) -> Result<Option<u64>, LocalStoreError> {
    connection
        .query_row(
            "SELECT value FROM client_state WHERE name = ?1",
            [STORE_RESET_AT],
            |row| row.get::<_, i64>(0),
        )
        .optional()
        .map_err(|error| database(&error))?
        .map(|value| unsigned(value).map_err(|error| database(&error)))
        .transpose()
}

/// The name, in `client_state`, of the store reset the user acknowledged
/// last (task 12): its banner shows while a later reset is kept.
const STORE_RESET_SEEN: &str = "store_reset_seen_at_ms";

/// The store reset to tell the user: when it happened, if no later
/// acknowledgement covers it.
pub(crate) fn store_reset_unseen(connection: &Connection) -> Result<Option<u64>, LocalStoreError> {
    let Some(reset) = store_reset_at(connection)? else {
        return Ok(None);
    };
    let seen = connection
        .query_row(
            "SELECT value FROM client_state WHERE name = ?1",
            [STORE_RESET_SEEN],
            |row| row.get::<_, i64>(0),
        )
        .optional()
        .map_err(|error| database(&error))?
        .map(|value| unsigned(value).map_err(|error| database(&error)))
        .transpose()?;
    Ok(match seen {
        Some(seen) if seen >= reset => None,
        _ => Some(reset),
    })
}

/// The user acknowledged the store reset: the one recorded, read in the
/// same transaction, never a date the interface gives (mid-way review,
/// minor 3: a date too late would hide every later reset).
pub(crate) fn acknowledge_store_reset(connection: &Connection) -> Result<(), LocalStoreError> {
    let Some(reset_at_ms) = store_reset_at(connection)? else {
        return Ok(());
    };
    connection
        .execute(
            "INSERT INTO client_state (name, value) VALUES (?1, ?2) \
             ON CONFLICT (name) DO UPDATE SET value = max(value, excluded.value)",
            params![STORE_RESET_SEEN, int(reset_at_ms)],
        )
        .map(|_| ())
        .map_err(|error| database(&error))
}

/// A device of a user, as pinned on this device (task 12, trust screen).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct PinnedDevice {
    pub(crate) device_id: Uuid,
    pub(crate) pinned_at_ms: u64,
    /// When another key was seen for it, each once, oldest first.
    pub(crate) changes_seen_at_ms: Vec<u64>,
}

/// The devices pinned for `user`, oldest pin first.
pub(crate) fn pinned_devices(
    connection: &Connection,
    user: Uuid,
) -> Result<Vec<PinnedDevice>, LocalStoreError> {
    let mut statement = connection
        .prepare(
            "SELECT device_id, pinned_at_ms FROM device_keys WHERE user_id = ?1 \
             ORDER BY pinned_at_ms, device_id",
        )
        .map_err(|error| database(&error))?;
    let devices = statement
        .query_map([user.as_bytes().as_slice()], |row| {
            let device: Vec<u8> = row.get(0)?;
            Ok((uuid(&device)?, unsigned(row.get(1)?)?))
        })
        .map_err(|error| database(&error))?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|error| database(&error))?;
    let mut changes = connection
        .prepare(
            "SELECT seen_at_ms FROM device_key_changes WHERE user_id = ?1 AND device_id = ?2 \
             ORDER BY seen_at_ms",
        )
        .map_err(|error| database(&error))?;
    devices
        .into_iter()
        .map(|(device_id, pinned_at_ms)| {
            let changes_seen_at_ms = changes
                .query_map(
                    params![user.as_bytes().as_slice(), device_id.as_bytes().as_slice()],
                    |row| unsigned(row.get(0)?),
                )
                .map_err(|error| database(&error))?
                .collect::<Result<Vec<_>, _>>()
                .map_err(|error| database(&error))?;
            Ok(PinnedDevice {
                device_id,
                pinned_at_ms,
                changes_seen_at_ms,
            })
        })
        .collect()
}

/// An event of trust with a user, as kept on this device.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum TrustEvent {
    /// The user's identity key was pinned.
    IdentityPinned,
    /// The safety numbers were compared on this device (the current mark
    /// only: an earlier one is replaced).
    Verified,
    /// The instance served another identity key, not accepted.
    IdentityChangeSeen,
    /// The user kept the pinned identity key against that change.
    IdentityChangeKept,
    /// A device of the user showed up with another key.
    DeviceChangeSeen { device: Uuid },
    /// The user kept the device's pinned key against that change.
    DeviceChangeKept { device: Uuid },
    /// A device of the user was pinned.
    DevicePinned { device: Uuid },
}

/// The events of trust with `user`, latest first (task 12, trust screen):
/// read from what this device keeps, never erased.
pub(crate) fn trust_history(
    connection: &Connection,
    user: Uuid,
) -> Result<Vec<(u64, TrustEvent)>, LocalStoreError> {
    let mut events: Vec<(u64, TrustEvent)> = Vec::new();
    if let Some((pinned, verified)) = connection
        .query_row(
            "SELECT pinned_at_ms, verified_at_ms FROM identity_keys WHERE user_id = ?1",
            [user.as_bytes().as_slice()],
            |row| Ok((row.get::<_, i64>(0)?, row.get::<_, Option<i64>>(1)?)),
        )
        .optional()
        .map_err(|error| database(&error))?
    {
        events.push((
            unsigned(pinned).map_err(|error| database(&error))?,
            TrustEvent::IdentityPinned,
        ));
        if let Some(verified) = verified {
            events.push((
                unsigned(verified).map_err(|error| database(&error))?,
                TrustEvent::Verified,
            ));
        }
    }
    let mut statement = connection
        .prepare("SELECT seen_at_ms, kept_at_ms FROM identity_key_changes WHERE user_id = ?1")
        .map_err(|error| database(&error))?;
    let changes = statement
        .query_map([user.as_bytes().as_slice()], |row| {
            Ok((unsigned(row.get(0)?)?, row.get::<_, Option<i64>>(1)?))
        })
        .map_err(|error| database(&error))?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|error| database(&error))?;
    for (seen, kept) in changes {
        events.push((seen, TrustEvent::IdentityChangeSeen));
        if let Some(kept) = kept {
            events.push((
                unsigned(kept).map_err(|error| database(&error))?,
                TrustEvent::IdentityChangeKept,
            ));
        }
    }
    let mut statement = connection
        .prepare(
            "SELECT device_id, seen_at_ms, kept_at_ms FROM device_key_changes WHERE user_id = ?1",
        )
        .map_err(|error| database(&error))?;
    let changes = statement
        .query_map([user.as_bytes().as_slice()], |row| {
            let device: Vec<u8> = row.get(0)?;
            Ok((
                uuid(&device)?,
                unsigned(row.get(1)?)?,
                row.get::<_, Option<i64>>(2)?,
            ))
        })
        .map_err(|error| database(&error))?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|error| database(&error))?;
    for (device, seen, kept) in changes {
        events.push((seen, TrustEvent::DeviceChangeSeen { device }));
        if let Some(kept) = kept {
            events.push((
                unsigned(kept).map_err(|error| database(&error))?,
                TrustEvent::DeviceChangeKept { device },
            ));
        }
    }
    for device in pinned_devices(connection, user)? {
        events.push((
            device.pinned_at_ms,
            TrustEvent::DevicePinned {
                device: device.device_id,
            },
        ));
    }
    // Latest first; at the same time, in the order of the list above.
    events.sort_by_key(|event| std::cmp::Reverse(event.0));
    Ok(events)
}

/// The alarms of `conversation` (`None`: of the account), oldest first.
pub(crate) fn alarms(
    connection: &Connection,
    conversation: impl Into<Option<Uuid>>,
) -> Result<Vec<AlarmRecord>, LocalStoreError> {
    let conversation: Option<Uuid> = conversation.into();
    let mut statement = connection
        .prepare(
            "SELECT cause, device_id, user_id, at_ms, lifted FROM alarms \
             WHERE conversation_id IS ?1 ORDER BY id",
        )
        .map_err(|error| database(&error))?;
    statement
        .query_map([conversation.map(|id| id.as_bytes().to_vec())], |row| {
            let device: Option<Vec<u8>> = row.get(1)?;
            let user: Option<Vec<u8>> = row.get(2)?;
            Ok(AlarmRecord {
                cause: AlarmCause::from_code(row.get(0)?).ok_or(rusqlite::Error::InvalidQuery)?,
                device: device.as_deref().map(uuid).transpose()?,
                user: user.as_deref().map(uuid).transpose()?,
                at_ms: unsigned(row.get(3)?)?,
                lifted: row.get(4)?,
            })
        })
        .map_err(|error| database(&error))?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|error| database(&error))
}

/// The outbox entry `id`, if it is still there.
pub(crate) fn outbox_entry(
    connection: &Connection,
    id: i64,
) -> Result<Option<OutboxEntry>, LocalStoreError> {
    connection
        .query_row(
            &format!("SELECT {OUTBOX_COLUMNS} FROM outbox WHERE id = ?1"),
            [id],
            outbox_row,
        )
        .optional()
        .map_err(|error| database(&error))
}

/// What a row of a conversation is (the kinds of `messages`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum MessageKind {
    /// A message, its text.
    Text(Vec<u8>),
    /// A message that could not be decrypted.
    Unreadable,
    /// Numbers missed, from the row's up to this one.
    Gap { until: u64 },
    /// The line of a generation the conversation entered (task 10c).
    Generation {
        generation: u64,
        cause: Option<RecreationCause>,
        backup_taken_at_ms: Option<u64>,
    },
}

/// A row of a conversation, as the application shows it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct MessageRow {
    pub(crate) seq: u64,
    pub(crate) sender_device: Option<Uuid>,
    pub(crate) sent_at_ms: u64,
    pub(crate) kind: MessageKind,
    /// The local id of this device's own message.
    pub(crate) outbox_id: Option<i64>,
    /// The user who sent it, from the credential the engine verified (this
    /// account for its own); `None` when unknown.
    pub(crate) sender_user: Option<Uuid>,
}

/// Which rows of a conversation to read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Page {
    /// The latest rows numbered before this one (all if `None`).
    Before(Option<u64>),
    /// The first rows numbered after this one (task 12, I3): what follows a
    /// window whose end was let go.
    After(u64),
}

/// The rows of `conversation` of `page`, at most `limit` of them, in order:
/// the history, page by page, with the line of each generation entered at
/// its number.
pub(crate) fn messages(
    connection: &Connection,
    conversation: Uuid,
    page: Page,
    limit: u32,
) -> Result<Vec<MessageRow>, LocalStoreError> {
    let (filter, order, bound) = match page {
        Page::Before(before) => ("seq < ?2", "DESC", before.map_or(i64::MAX, int)),
        Page::After(after) => ("seq > ?2", "ASC", int(after)),
    };
    let mut statement = connection
        .prepare(&format!(
            "SELECT seq, sender_device_id, sent_at_ms, body, kind, gap_until, outbox_id, \
                    NULL, NULL, NULL, sender_user \
             FROM messages WHERE conversation_id = ?1 AND {filter} \
             UNION ALL \
             SELECT seq, NULL, written_at_ms, NULL, 4, NULL, NULL, \
                    generation, cause, backup_taken_at_ms, NULL \
             FROM generation_lines WHERE conversation_id = ?1 AND {filter} \
             ORDER BY 1 {order}, 5 {order} LIMIT ?3"
        ))
        .map_err(|error| database(&error))?;
    let mut rows = statement
        .query_map(
            params![conversation.as_bytes().as_slice(), bound, i64::from(limit)],
            |row| {
                let sender: Option<Vec<u8>> = row.get(1)?;
                let kind = match (row.get::<_, i64>(4)?, row.get::<_, Option<i64>>(5)?) {
                    (1, _) => MessageKind::Text(row.get(3)?),
                    (2, _) => MessageKind::Unreadable,
                    (3, Some(until)) => MessageKind::Gap {
                        until: unsigned(until)?,
                    },
                    (4, _) => MessageKind::Generation {
                        generation: unsigned(row.get(7)?)?,
                        cause: row
                            .get::<_, Option<i64>>(8)?
                            .map(|code| {
                                RecreationCause::from_code(code)
                                    .ok_or(rusqlite::Error::InvalidQuery)
                            })
                            .transpose()?,
                        backup_taken_at_ms: row
                            .get::<_, Option<i64>>(9)?
                            .map(unsigned)
                            .transpose()?,
                    },
                    _ => return Err(rusqlite::Error::InvalidQuery),
                };
                let sender_user: Option<Vec<u8>> = row.get(10)?;
                Ok(MessageRow {
                    seq: unsigned(row.get(0)?)?,
                    sender_device: sender.as_deref().map(uuid).transpose()?,
                    sent_at_ms: unsigned(row.get(2)?)?,
                    kind,
                    outbox_id: row.get(6)?,
                    sender_user: sender_user.as_deref().map(uuid).transpose()?,
                })
            },
        )
        .map_err(|error| database(&error))?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|error| database(&error))?;
    if matches!(page, Page::Before(_)) {
        rows.reverse();
    }
    Ok(rows)
}

/// The number of messages of `conversation` the user has not read on this
/// device (task 12, I4): the rows after its read cursor, counted (never a
/// difference of numbers), messages and unreadable ones only, without this
/// account's own (its sender, or an outbox entry's row).
pub(crate) fn unread(
    connection: &Connection,
    conversation: Uuid,
    me: Uuid,
) -> Result<u64, LocalStoreError> {
    connection
        .query_row(
            "SELECT count(*) FROM messages m \
             WHERE m.conversation_id = ?1 AND m.kind IN (1, 2) AND m.outbox_id IS NULL \
               AND (m.sender_user IS NULL OR m.sender_user != ?2) \
               AND (m.sender_device_id IS NULL \
                    OR m.sender_device_id != (SELECT device_id FROM store_info WHERE id = 1)) \
               AND m.seq > coalesce((SELECT read_up_to_seq FROM conversations c \
                                     WHERE c.conversation_id = ?1), 0)",
            params![conversation.as_bytes().as_slice(), me.as_bytes().as_slice()],
            |row| row.get::<_, i64>(0),
        )
        .map_err(|error| database(&error))
        .and_then(|count| unsigned(count).map_err(|error| database(&error)))
}

/// The user read `conversation` up to `seq` on this device: its read cursor
/// moves there, never back, and never past its last row.
/// Returns whether it moved.
pub(crate) fn mark_read(
    connection: &Connection,
    conversation: Uuid,
    seq: u64,
) -> Result<bool, LocalStoreError> {
    let target = "min(?2, coalesce((SELECT max(coalesce(m.gap_until, m.seq)) FROM messages m \
                  WHERE m.conversation_id = ?1), 0))";
    connection
        .execute(
            &format!(
                "UPDATE conversations SET read_up_to_seq = {target} \
                 WHERE conversation_id = ?1 AND read_up_to_seq < {target}"
            ),
            params![conversation.as_bytes().as_slice(), int(seq)],
        )
        .map(|changed| changed > 0)
        .map_err(|error| database(&error))
}

/// The last row of `conversation` (a message, an unreadable one, a gap's
/// end, a generation's line): its number and when it came.
pub(crate) fn last_activity(
    connection: &Connection,
    conversation: Uuid,
) -> Result<Option<MessageRow>, LocalStoreError> {
    Ok(messages(connection, conversation, Page::Before(None), 1)?
        .into_iter()
        .next())
}

/// A user's name and handle as the friend list last showed them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct UserName {
    pub(crate) user_id: Uuid,
    pub(crate) handle: String,
    pub(crate) display_name: String,
}

/// Keeps the names the friend list shows (task 12, D2a): for display only.
pub(crate) fn see_user_names(
    connection: &Connection,
    names: &[UserName],
    now_ms: u64,
) -> Result<(), LocalStoreError> {
    for name in names {
        connection
            .execute(
                "INSERT INTO user_names (user_id, handle, display_name, seen_at_ms) \
                 VALUES (?1, ?2, ?3, ?4) \
                 ON CONFLICT (user_id) DO UPDATE SET handle = excluded.handle, \
                     display_name = excluded.display_name, seen_at_ms = excluded.seen_at_ms",
                params![
                    name.user_id.as_bytes().as_slice(),
                    name.handle,
                    name.display_name,
                    int(now_ms)
                ],
            )
            .map_err(|error| database(&error))?;
    }
    Ok(())
}

/// The name kept for `user`, if the friend list ever showed them.
pub(crate) fn user_name(
    connection: &Connection,
    user: Uuid,
) -> Result<Option<UserName>, LocalStoreError> {
    connection
        .query_row(
            "SELECT handle, display_name FROM user_names WHERE user_id = ?1",
            [user.as_bytes().as_slice()],
            |row| {
                Ok(UserName {
                    user_id: user,
                    handle: row.get(0)?,
                    display_name: row.get(1)?,
                })
            },
        )
        .optional()
        .map_err(|error| database(&error))
}

/// The other user of the DM `conversation`, if kept.
pub(crate) fn dm_peer(
    connection: &Connection,
    conversation: Uuid,
) -> Result<Option<Uuid>, LocalStoreError> {
    let peer: Option<Vec<u8>> = connection
        .query_row(
            "SELECT peer FROM dm_peers WHERE conversation_id = ?1",
            [conversation.as_bytes().as_slice()],
            |row| row.get(0),
        )
        .optional()
        .map_err(|error| database(&error))?;
    peer.as_deref()
        .map(uuid)
        .transpose()
        .map_err(|error| database(&error))
}

/// The identity keys pinned for `users`, those this device has.
pub(crate) fn pinned_identity_keys(
    connection: &Connection,
    users: &[Uuid],
) -> Result<Vec<(Uuid, Vec<u8>)>, LocalStoreError> {
    let mut statement = connection
        .prepare("SELECT identity_key FROM identity_keys WHERE user_id = ?1")
        .map_err(|error| database(&error))?;
    let mut found = Vec::new();
    for user in users {
        let key: Option<Vec<u8>> = statement
            .query_row([user.as_bytes().as_slice()], |row| row.get(0))
            .optional()
            .map_err(|error| database(&error))?;
        if let Some(key) = key {
            found.push((*user, key));
        }
    }
    Ok(found)
}

/// Pins `key` for `user` on first use; a key already pinned is never
/// replaced. Returns whether the pinned key is `key`.
pub(crate) fn pin_identity_key(
    connection: &Connection,
    user: Uuid,
    key: &[u8],
    now_ms: u64,
) -> Result<bool, LocalStoreError> {
    connection
        .execute(
            "INSERT INTO identity_keys (user_id, identity_key, pinned_at_ms) VALUES (?1, ?2, ?3) \
             ON CONFLICT (user_id) DO NOTHING",
            params![user.as_bytes().as_slice(), key, int(now_ms)],
        )
        .map_err(|error| database(&error))?;
    let pinned: Vec<u8> = connection
        .query_row(
            "SELECT identity_key FROM identity_keys WHERE user_id = ?1",
            [user.as_bytes().as_slice()],
            |row| row.get(0),
        )
        .map_err(|error| database(&error))?;
    Ok(pinned == key)
}

/// What reading a user's served identity key found (task 11, I and S).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) struct Served {
    /// The served key was inserted as a change just now: the alarm is
    /// raised (review of plan v2, Im2: the one insertion of the path of the
    /// keys).
    pub(crate) inserted: bool,
    /// The user waits on a change: the key served last differs from the
    /// one pinned and was not kept (Cr1).
    pub(crate) pending: bool,
    /// The key served is the pinned one again, after another one: a change
    /// of circumstances (Im6).
    pub(crate) restored: bool,
}

/// Records `served`, the identity key the instance serves now for `user`
/// (task 11, Cr1): pinned on first use, never replaced; the key served
/// last kept with its date, and a key other than the pinned one recorded
/// as a change, once.
pub(crate) fn see_identity_key(
    connection: &Connection,
    user: Uuid,
    served: &[u8],
    now_ms: u64,
) -> Result<Served, LocalStoreError> {
    let before: Option<(Vec<u8>, Option<Vec<u8>>)> = connection
        .query_row(
            "SELECT identity_key, served_key FROM identity_keys WHERE user_id = ?1",
            [user.as_bytes().as_slice()],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .optional()
        .map_err(|error| database(&error))?;
    connection
        .execute(
            "INSERT INTO identity_keys \
                 (user_id, identity_key, pinned_at_ms, served_key, served_at_ms) \
             VALUES (?1, ?2, ?3, ?2, ?3) \
             ON CONFLICT (user_id) DO UPDATE SET \
                 served_key = excluded.served_key, served_at_ms = excluded.served_at_ms",
            params![user.as_bytes().as_slice(), served, int(now_ms)],
        )
        .map_err(|error| database(&error))?;
    let Some((pinned, last)) = before else {
        return Ok(Served::default());
    };
    if pinned == served {
        return Ok(Served {
            restored: last.is_some_and(|last| last != pinned),
            ..Served::default()
        });
    }
    let inserted = connection
        .execute(
            "INSERT INTO identity_key_changes (user_id, served_key, seen_at_ms) \
             VALUES (?1, ?2, ?3) ON CONFLICT DO NOTHING",
            params![user.as_bytes().as_slice(), served, int(now_ms)],
        )
        .map_err(|error| database(&error))?
        == 1;
    Ok(Served {
        inserted,
        pending: identity_pending(connection, user)?,
        restored: false,
    })
}

/// Whether `user` waits on a change of identity key (task 11, Cr1): the
/// key served last differs from the pinned one, and it was not kept.
pub(crate) fn identity_pending(
    connection: &Connection,
    user: Uuid,
) -> Result<bool, LocalStoreError> {
    connection
        .query_row(
            "SELECT EXISTS (SELECT 1 FROM identity_keys k \
                 JOIN identity_key_changes c \
                     ON c.user_id = k.user_id AND c.served_key = k.served_key \
                 WHERE k.user_id = ?1 AND k.served_key != k.identity_key \
                     AND c.kept_at_ms IS NULL)",
            [user.as_bytes().as_slice()],
            |row| row.get(0),
        )
        .map_err(|error| database(&error))
}

/// What the client's roster checks beyond the pinned identity keys (task
/// 11): the other identity keys recorded for each user, and the key pinned
/// for each device with the other keys seen for it.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct Pins {
    pub(crate) recorded: Vec<(Uuid, Vec<u8>)>,
    pub(crate) devices: Vec<(Uuid, Uuid, Vec<u8>)>,
    pub(crate) device_changes: Vec<(Uuid, Uuid, Vec<u8>)>,
}

/// The pins of `users` (task 11). `me`, this device's user, has no
/// recorded identity key here: its changes only raise the alarm of the
/// account (review of plan v2, Cr1).
pub(crate) fn pins(
    connection: &Connection,
    users: &[Uuid],
    me: Uuid,
) -> Result<Pins, LocalStoreError> {
    let mut pins = Pins::default();
    let mut recorded = connection
        .prepare("SELECT served_key FROM identity_key_changes WHERE user_id = ?1")
        .map_err(|error| database(&error))?;
    let mut devices = connection
        .prepare("SELECT device_id, signature_key FROM device_keys WHERE user_id = ?1")
        .map_err(|error| database(&error))?;
    let mut changes = connection
        .prepare("SELECT device_id, served_key FROM device_key_changes WHERE user_id = ?1")
        .map_err(|error| database(&error))?;
    for user in users {
        let id = user.as_bytes().as_slice();
        if *user != me {
            for key in recorded
                .query_map([id], |row| row.get::<_, Vec<u8>>(0))
                .map_err(|error| database(&error))?
            {
                pins.recorded
                    .push((*user, key.map_err(|error| database(&error))?));
            }
        }
        for (statement, into) in [
            (&mut devices, &mut pins.devices),
            (&mut changes, &mut pins.device_changes),
        ] {
            for row in statement
                .query_map([id], |row| {
                    Ok((uuid(&row.get::<_, Vec<u8>>(0)?)?, row.get::<_, Vec<u8>>(1)?))
                })
                .map_err(|error| database(&error))?
            {
                let (device, key) = row.map_err(|error| database(&error))?;
                into.push((*user, device, key));
            }
        }
    }
    Ok(pins)
}

/// Pins the key of each device of `seen` on first sight, in the
/// transaction of the MLS operation that shows it (task 11, P and
/// invariant 10); a key pinned already is never replaced.
pub(crate) fn pin_devices(
    connection: &Connection,
    seen: &[(Uuid, Uuid, Vec<u8>)],
    now_ms: u64,
) -> Result<(), LocalStoreError> {
    let mut statement = connection
        .prepare(
            "INSERT INTO device_keys (user_id, device_id, signature_key, pinned_at_ms) \
             VALUES (?1, ?2, ?3, ?4) ON CONFLICT DO NOTHING",
        )
        .map_err(|error| database(&error))?;
    for (user, device, key) in seen {
        statement
            .execute(params![
                user.as_bytes().as_slice(),
                device.as_bytes().as_slice(),
                key,
                int(now_ms)
            ])
            .map_err(|error| database(&error))?;
    }
    Ok(())
}

/// Records `key`, seen for `device` of `user` instead of its pinned key
/// (task 11, P), once.
pub(crate) fn record_device_change(
    connection: &Connection,
    user: Uuid,
    device: Uuid,
    key: &[u8],
    now_ms: u64,
) -> Result<(), LocalStoreError> {
    connection
        .execute(
            "INSERT INTO device_key_changes (user_id, device_id, served_key, seen_at_ms) \
             VALUES (?1, ?2, ?3, ?4) ON CONFLICT DO NOTHING",
            params![
                user.as_bytes().as_slice(),
                device.as_bytes().as_slice(),
                key,
                int(now_ms)
            ],
        )
        .map(|_| ())
        .map_err(|error| database(&error))
}

/// At the start of the engine: a report marked sent whose answer never came
/// (the client stopped, or crashed, in between) is to send again; its sends
/// stay counted (at most two in all).
pub(crate) fn unanswered_reports_to_send(
    connection: &Connection,
) -> Result<usize, LocalStoreError> {
    connection
        .execute("UPDATE conversations SET report = 1 WHERE report = 2", [])
        .map_err(|error| database(&error))
}

/// This device's own commit with a path merged in `conversation`: its
/// leaf is new (decision 3 of task 10c, m4).
pub(crate) fn leaf_updated(
    connection: &Connection,
    conversation: Uuid,
    now_ms: u64,
) -> Result<(), LocalStoreError> {
    connection
        .execute(
            "UPDATE conversations SET leaf_updated_at_ms = ?2, sent_since_update = 0 \
             WHERE conversation_id = ?1",
            params![conversation.as_bytes().as_slice(), int(now_ms)],
        )
        .map(|_| ())
        .map_err(|error| database(&error))
}

// --- Continued DMs (task 10c, L) ---

/// The name, in `client_state`, of the instance generation of a restore
/// whose missing DMs are still to create again (L); none without a restore,
/// when a missing DM is only logged.
pub(crate) const MISSING_DMS_DUE: &str = "missing_dms_due";

/// Whether the DMs missing from the list are to be created again (a
/// restore handled since they were last all there); done once `none_left`.
pub(crate) fn missing_dms_due(
    connection: &Connection,
    none_left: bool,
) -> Result<bool, LocalStoreError> {
    let due = connection
        .query_row(
            "SELECT value FROM client_state WHERE name = ?1",
            [MISSING_DMS_DUE],
            |row| row.get::<_, i64>(0),
        )
        .optional()
        .map_err(|error| database(&error))?
        .is_some();
    if due && none_left {
        connection
            .execute(
                "DELETE FROM client_state WHERE name = ?1",
                [MISSING_DMS_DUE],
            )
            .map_err(|error| database(&error))?;
    }
    Ok(due)
}

/// Records `peer` as the other user of the DM `conversation`, from the list.
pub(crate) fn put_dm_peer(
    connection: &Connection,
    conversation: Uuid,
    peer: Uuid,
) -> Result<(), LocalStoreError> {
    connection
        .execute(
            "INSERT INTO dm_peers (conversation_id, peer) VALUES (?1, ?2) \
             ON CONFLICT (conversation_id) DO UPDATE SET peer = excluded.peer",
            params![
                conversation.as_bytes().as_slice(),
                peer.as_bytes().as_slice()
            ],
        )
        .map(|_| ())
        .map_err(|error| database(&error))
}

/// The DM that continues `conversation`, if one does.
pub(crate) fn continued_by(
    connection: &Connection,
    conversation: Uuid,
) -> Result<Option<Uuid>, LocalStoreError> {
    connection
        .query_row(
            "SELECT conversation_id FROM conversations WHERE continuation_of = ?1",
            [conversation.as_bytes().as_slice()],
            |row| row.get::<_, Vec<u8>>(0),
        )
        .optional()
        .map_err(|error| database(&error))?
        .map(|bytes| uuid(&bytes).map_err(|error| database(&error)))
        .transpose()
}

/// The DMs this device keeps that `listed` lacks and no other continues,
/// with their other user: DMs the instance no longer has.
pub(crate) fn dms_missing(
    connection: &Connection,
    listed: &[Uuid],
) -> Result<Vec<(Uuid, Uuid)>, LocalStoreError> {
    let mut statement = connection
        .prepare(
            "SELECT peers.conversation_id, peers.peer FROM dm_peers AS peers \
             WHERE NOT EXISTS (SELECT 1 FROM conversations AS next \
                 WHERE next.continuation_of = peers.conversation_id) \
             ORDER BY peers.conversation_id",
        )
        .map_err(|error| database(&error))?;
    let rows = statement
        .query_map([], |row| {
            Ok((row.get::<_, Vec<u8>>(0)?, row.get::<_, Vec<u8>>(1)?))
        })
        .map_err(|error| database(&error))?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|error| database(&error))?;
    let mut missing = Vec::new();
    for (conversation, peer) in rows {
        let conversation = uuid(&conversation).map_err(|error| database(&error))?;
        let peer = uuid(&peer).map_err(|error| database(&error))?;
        if !listed.contains(&conversation) {
            missing.push((conversation, peer));
        }
    }
    Ok(missing)
}

/// Links the DM `next` to `earlier`, the DM of the same pair it continues
/// (I7): its row made with the link, or, kept already without a link (its
/// Welcome came before the list: review of 361a116..c5b2ee7, I1), linked
/// now; then the messages of `earlier` not sent (waiting or failed, minor
/// 3) moved to it, to be encrypted for its group (M4), with new ids (the
/// instance's idempotence is per id). Idempotent: nothing when `next` is
/// linked already, or `earlier` continued by another DM.
pub(crate) fn link_continuation(
    connection: &Connection,
    next: Uuid,
    earlier: Uuid,
    now_ms: u64,
) -> Result<bool, LocalStoreError> {
    if next == earlier || continued_by(connection, earlier)?.is_some() {
        return Ok(false);
    }
    let row = match conversation(connection, next)? {
        Some(row) if row.continuation_of.is_some() => return Ok(false),
        Some(mut row) => {
            row.continuation_of = Some(earlier);
            row
        }
        None => {
            let mut row = Conversation::new(next, State::NoGroup, now_ms);
            row.continuation_of = Some(earlier);
            row
        }
    };
    put_conversation(connection, &row, now_ms)?;
    move_outbox(connection, earlier, next)?;
    Ok(true)
}

/// Moves the messages of `from` not sent (waiting or failed) to `to`, in
/// their order, to be encrypted again there, with new ids.
fn move_outbox(connection: &Connection, from: Uuid, to: Uuid) -> Result<(), LocalStoreError> {
    let unsent: Vec<i64> = connection
        .prepare(
            "SELECT id FROM outbox WHERE conversation_id = ?1 AND status IN (1, 2) ORDER BY id",
        )
        .map_err(|error| database(&error))?
        .query_map([from.as_bytes().as_slice()], |row| row.get(0))
        .map_err(|error| database(&error))?
        .collect::<Result<_, _>>()
        .map_err(|error| database(&error))?;
    for id in unsent {
        connection
            .execute(
                "UPDATE outbox SET conversation_id = ?2, client_message_id = ?3, \
                     ciphertext = NULL, generation = NULL, epoch = NULL \
                 WHERE id = ?1",
                params![
                    id,
                    to.as_bytes().as_slice(),
                    Uuid::new_v4().as_bytes().as_slice()
                ],
            )
            .map_err(|error| database(&error))?;
    }
    Ok(())
}

/// Minor 4 of the review of the plan of 10c: `earlier` is listed again
/// while the DM that continued it is not: the link is lost, and the
/// messages not sent there come back to `earlier` (review of
/// 361a116..c5b2ee7, minor 2): the continuation, no longer listed, would
/// never send them.
pub(crate) fn unlink_continuation(
    connection: &Connection,
    earlier: Uuid,
    listed: &[Uuid],
) -> Result<bool, LocalStoreError> {
    let Some(next) = continued_by(connection, earlier)? else {
        return Ok(false);
    };
    if listed.contains(&next) {
        return Ok(false);
    }
    connection
        .execute(
            "UPDATE conversations SET continuation_of = NULL WHERE conversation_id = ?1",
            [next.as_bytes().as_slice()],
        )
        .map_err(|error| database(&error))?;
    move_outbox(connection, next, earlier)?;
    Ok(true)
}
