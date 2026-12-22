// SPDX-License-Identifier: AGPL-3.0-or-later

//! Schema of the local store, versioned with `PRAGMA user_version`.
//!
//! `MIGRATIONS[n]` takes a store from version `n` to version `n + 1`. A
//! migration is never edited once released: a change is a new migration.
//! Each one runs in its own transaction, so a store is always at a version
//! that exists. A store newer than this client is refused, never opened: an
//! older client could misread what it does not know.
//!
//! The tables of each feature arrive with that feature (MLS state, contacts,
//! messages, the search index of M5).

use rusqlite::{Connection, TransactionBehavior};

use super::{Binding, LocalStoreError, database};

/// Version 1: what the store is.
const V1_STORE_INFO: &str = "
    -- The account and device this store belongs to, checked at every
    -- opening, and when it was created.
    CREATE TABLE store_info (
        id            INTEGER PRIMARY KEY CHECK (id = 1),
        user_id       BLOB    NOT NULL CHECK (length(user_id) = 16),
        device_id     BLOB    NOT NULL CHECK (length(device_id) = 16),
        created_at_ms INTEGER NOT NULL
    ) STRICT;
";

const V2_MLS: &str = "
    -- The MLS state of this device, as OpenMLS stores it (ADR 0019,
    -- section 13; local::mls). What OpenMLS deletes is deleted.
    CREATE TABLE mls_state (
        label TEXT NOT NULL,
        key   BLOB NOT NULL,
        value BLOB NOT NULL,
        PRIMARY KEY (label, key)
    ) STRICT, WITHOUT ROWID;

    -- The KeyPackages this device built (ADR 0019, section 3): their
    -- private parts are in mls_state until used or forgotten, the public
    -- package here until the instance confirmed the upload (sent again
    -- otherwise). A replaced last-resort package is kept for a grace period;
    -- a one-time package, until its lifetime ends.
    CREATE TABLE key_packages (
        reference      BLOB    PRIMARY KEY,
        last_resort    INTEGER NOT NULL CHECK (last_resort IN (0, 1)),
        package        BLOB,
        created_at_ms  INTEGER NOT NULL,
        replaced_at_ms INTEGER
    ) STRICT;

    -- This device's certificate, as it enrolled: its KeyPackages carry it.
    CREATE TABLE device_certificate (
        id          INTEGER PRIMARY KEY CHECK (id = 1),
        certificate BLOB    NOT NULL
    ) STRICT;

    -- The plaintext of conversations, by the number of their sequence.
    CREATE TABLE messages (
        conversation_id  BLOB    NOT NULL CHECK (length(conversation_id) = 16),
        seq              INTEGER NOT NULL CHECK (seq > 0),
        sender_device_id BLOB    CHECK (length(sender_device_id) = 16),
        sent_at_ms       INTEGER NOT NULL,
        body             BLOB    NOT NULL,
        PRIMARY KEY (conversation_id, seq)
    ) STRICT;
";

const V3_KEY_PACKAGE_UPLOADS: &str = "
    -- Whether a KeyPackage was sent to the instance at least once: then
    -- the instance may hold it, even if a later send was refused, and its
    -- private parts are kept until it can no longer be used.
    ALTER TABLE key_packages ADD COLUMN sent INTEGER NOT NULL DEFAULT 0 CHECK (sent IN (0, 1));

    -- Small values of this device's state, by name.
    CREATE TABLE client_state (
        name  TEXT    PRIMARY KEY,
        value INTEGER NOT NULL
    ) STRICT;
";

const V4_STORE_SCOPE: &str = "
    -- The identity of the profile the store belongs to: the profile's name
    -- (NULL for the default one) and the instance; with the account and the
    -- device above. Recorded at the first opening, checked at every one
    -- after (ADR 0018). No path: the store may move with its profile.
    ALTER TABLE store_info ADD COLUMN scope_recorded INTEGER NOT NULL DEFAULT 0
        CHECK (scope_recorded IN (0, 1));
    ALTER TABLE store_info ADD COLUMN profile TEXT;
    ALTER TABLE store_info ADD COLUMN instance TEXT;
";

const V5_SYNC: &str = "
    -- What the sync engine keeps of each conversation (ADR 0019, task 10b;
    -- local::sync). Each change is written in the transaction of the MLS
    -- operation that causes it. `state`: 1 no group, 2 creating, 3 awaiting
    -- a Welcome, 4 joined, 5 resyncing, 6 joining, 7 outside, 8 being
    -- removed (up to `removal_seq`), 9 unjoinable, 10 needs recreation,
    -- 11 broken (for `broken_cause`: 1 alarm, 2 resync bounds). `cursor`: the last number of the sequence processed;
    -- `acked_seq`: the last one acknowledged to the instance. `report`: 0
    -- none, 1 to send, 2 sent, 3 to send again at `report_retry_at_ms`, 4
    -- done.
    CREATE TABLE conversations (
        conversation_id    BLOB    PRIMARY KEY CHECK (length(conversation_id) = 16),
        state              INTEGER NOT NULL CHECK (state BETWEEN 1 AND 11),
        removal_seq        INTEGER CHECK (removal_seq > 0),
        broken_cause       INTEGER CHECK (broken_cause BETWEEN 1 AND 2),
        generation         INTEGER NOT NULL CHECK (generation >= 0),
        cursor             INTEGER NOT NULL CHECK (cursor >= 0),
        acked_seq          INTEGER NOT NULL CHECK (acked_seq >= 0 AND acked_seq <= cursor),
        read_only          INTEGER NOT NULL CHECK (read_only IN (0, 1)),
        failed_epoch       INTEGER CHECK (failed_epoch >= 0),
        tries_epoch        INTEGER CHECK (tries_epoch >= 0),
        tries              INTEGER NOT NULL CHECK (tries >= 0),
        creations_refused  INTEGER NOT NULL CHECK (creations_refused >= 0),
        leaf_updated_at_ms INTEGER,
        report             INTEGER NOT NULL CHECK (report BETWEEN 0 AND 4),
        report_sends       INTEGER NOT NULL CHECK (report_sends BETWEEN 0 AND 2),
        report_retry_at_ms INTEGER,
        created_at_ms      INTEGER NOT NULL,
        updated_at_ms      INTEGER NOT NULL,
        CHECK ((state = 8) = (removal_seq IS NOT NULL)),
        CHECK ((state = 11) = (broken_cause IS NOT NULL)),
        CHECK ((report = 3) = (report_retry_at_ms IS NOT NULL)),
        CHECK ((tries_epoch IS NULL) = (tries = 0))
    ) STRICT;

    -- The one commit of a conversation waiting for its outcome (task 10b,
    -- invariant 4): sent again as the same bytes until the instance answers.
    -- `kind`: 1 creation, 2 member's commit, 3 external commit that joins,
    -- 4 external commit that resyncs. `seq` once acknowledged. Never sent
    -- again past the retention since its first send, counted with the
    -- smaller of `retention_days`, announced then, and the current one.
    CREATE TABLE pending_commits (
        conversation_id  BLOB    PRIMARY KEY
                         REFERENCES conversations (conversation_id) ON DELETE CASCADE,
        kind             INTEGER NOT NULL CHECK (kind BETWEEN 1 AND 4),
        generation       INTEGER NOT NULL CHECK (generation >= 0),
        epoch            INTEGER NOT NULL CHECK (epoch >= 0),
        mls_commit       BLOB    NOT NULL,
        commit_hash      BLOB    NOT NULL CHECK (length(commit_hash) = 32),
        mls_welcome      BLOB,
        mls_group_info   BLOB    NOT NULL,
        seq              INTEGER CHECK (seq > 0),
        first_sent_at_ms INTEGER,
        retention_days   INTEGER CHECK (retention_days > 0),
        created_at_ms    INTEGER NOT NULL,
        CHECK ((first_sent_at_ms IS NULL) = (retention_days IS NULL))
    ) STRICT;

    -- When each resync caused by `OutOfSync` happened: the bounds count
    -- these alone (a second within 24 hours, a fourth within 30 days).
    CREATE TABLE resyncs (
        conversation_id BLOB    NOT NULL
                        REFERENCES conversations (conversation_id) ON DELETE CASCADE,
        at_ms           INTEGER NOT NULL
    ) STRICT;
    CREATE INDEX resyncs_conversation_idx ON resyncs (conversation_id, at_ms);

    -- Messages written on this device and not yet in the sequence. `id` is
    -- the message's local id and its display order. The ciphertext, once
    -- encrypted, is sent again as it is until the instance answers; the
    -- text stays to be encrypted again for a later epoch or group.
    -- `status`: 1 waiting, 2 failed (refused for good, or three transient
    -- failures), 3 not sent (past the retention since its first send,
    -- counted with the smaller of `retention_days`, announced then, and the
    -- current one).
    CREATE TABLE outbox (
        id                 INTEGER PRIMARY KEY AUTOINCREMENT,
        conversation_id    BLOB    NOT NULL CHECK (length(conversation_id) = 16),
        client_message_id  BLOB    NOT NULL UNIQUE CHECK (length(client_message_id) = 16),
        body               BLOB    NOT NULL,
        ciphertext         BLOB,
        generation         INTEGER CHECK (generation >= 0),
        epoch              INTEGER CHECK (epoch >= 0),
        status             INTEGER NOT NULL CHECK (status BETWEEN 1 AND 3),
        failures           INTEGER NOT NULL CHECK (failures BETWEEN 0 AND 3),
        next_attempt_at_ms INTEGER,
        first_sent_at_ms   INTEGER,
        retention_days     INTEGER CHECK (retention_days > 0),
        created_at_ms      INTEGER NOT NULL,
        CHECK ((ciphertext IS NULL) = (epoch IS NULL)),
        CHECK ((epoch IS NULL) = (generation IS NULL)),
        CHECK ((first_sent_at_ms IS NULL) = (retention_days IS NULL))
    ) STRICT;
    CREATE INDEX outbox_conversation_idx ON outbox (conversation_id, id);

    -- Welcomes received, deduplicated by their id (at most 500 waiting).
    -- `payload` is erased once the Welcome is processed, dropped or stale;
    -- the row stays until the instance confirmed `AckWelcome`, so that a
    -- Welcome replayed meanwhile is recognised.
    CREATE TABLE inbox (
        welcome_id      BLOB    PRIMARY KEY CHECK (length(welcome_id) = 16),
        conversation_id BLOB    NOT NULL CHECK (length(conversation_id) = 16),
        joined_seq      INTEGER NOT NULL CHECK (joined_seq >= 0),
        payload         BLOB,
        acked           INTEGER NOT NULL CHECK (acked IN (0, 1)),
        received_at_ms  INTEGER NOT NULL
    ) STRICT;
    CREATE INDEX inbox_waiting_idx ON inbox (received_at_ms) WHERE payload IS NOT NULL;

    -- A row of a conversation is a message (`kind` 1), a message that could
    -- not be decrypted (2, no body), or numbers missed (3, from `seq` to
    -- `gap_until`, no body). `outbox_id`: the local id of this device's own
    -- message, kept from its outbox entry.
    ALTER TABLE messages ADD COLUMN kind INTEGER NOT NULL DEFAULT 1 CHECK (kind BETWEEN 1 AND 3);
    ALTER TABLE messages ADD COLUMN gap_until INTEGER CHECK (gap_until > 0);
    ALTER TABLE messages ADD COLUMN outbox_id INTEGER;
";

const V6_ALARMS: &str = "
    -- Alarms (ADR 0019, section 11; review of a19dd6d..a8b802d, 2): kept
    -- apart from the conversation's state, which is only their consequence,
    -- and never erased by a transition. `cause`: 1 a leaf that is not a
    -- verified device of a participant, 2 a commit that breaks the policy,
    -- 3 a commit that refers to a proposal this device does not have, 4 a
    -- commit the server should have refused. `device_id`: the sender of the
    -- message that raised it, when known; `user_id`, its user when known.
    -- `lifted`: set by the user only (task 11).
    CREATE TABLE alarms (
        id              INTEGER PRIMARY KEY AUTOINCREMENT,
        conversation_id BLOB    NOT NULL CHECK (length(conversation_id) = 16),
        cause           INTEGER NOT NULL CHECK (cause BETWEEN 1 AND 4),
        device_id       BLOB    CHECK (length(device_id) = 16),
        user_id         BLOB    CHECK (length(user_id) = 16),
        at_ms           INTEGER NOT NULL,
        lifted          INTEGER NOT NULL CHECK (lifted IN (0, 1))
    ) STRICT;
    CREATE INDEX alarms_conversation_idx ON alarms (conversation_id, id);

    -- A recreation asked for while an alarm holds the conversation: applied
    -- only once the user lifted the alarm (task 11). `creations_reset_at_ms`:
    -- when the count of refused creations was last set back to zero by a
    -- change of circumstances (at most once a day).
    ALTER TABLE conversations ADD COLUMN recreation_requested INTEGER NOT NULL DEFAULT 0
        CHECK (recreation_requested IN (0, 1));
    ALTER TABLE conversations ADD COLUMN creations_reset_at_ms INTEGER;
";

const V7_IDENTITY_KEYS: &str = "
    -- The identity key of each user this device trusts (ADR 0019, section
    -- 10; task 10b, commit 6a): pinned on first use, a friend's from the
    -- friend list, this account's own from the instance, and never
    -- replaced by what the instance serves later. The sync engine checks
    -- every leaf against them; a key that changed is the warning of task 11.
    CREATE TABLE identity_keys (
        user_id      BLOB    PRIMARY KEY CHECK (length(user_id) = 16),
        identity_key BLOB    NOT NULL CHECK (length(identity_key) = 32),
        pinned_at_ms INTEGER NOT NULL
    ) STRICT, WITHOUT ROWID;
";

const V8_RECREATIONS: &str = "
    -- Recreations of a conversation's group (ADR 0019, task 10c). The
    -- `generation` column stays the generation of the group this device
    -- holds; the generation a recreation aims at lives in
    -- `recreation_target` alone. `recreation_cause`: 1 a restored backup, 2 a
    -- dead group, 3 the user's request. `recreation_not_before_ms`: when this
    -- device, by its rank, may claim KeyPackages for it;
    -- `recreation_old_read`: the old group's sequence read to its end.
    -- `resync_retry`: 0 none, 1 the user's retry of a conversation broken by
    -- its resyncs under way, 2 that retry failed (the recreation is then
    -- offered). `sent_since_update`: messages this device sent since it last
    -- updated its leaf. `continuation_of`: the earlier DM of the same pair
    -- this one continues, after a restored backup (its history stays under
    -- its own id). `left_generation` and `left_cause`: the generation this
    -- device left for a later one, and why if known, until the line of the
    -- new generation is written.
    ALTER TABLE conversations ADD COLUMN recreation_target INTEGER
        CHECK (recreation_target >= 0);
    ALTER TABLE conversations ADD COLUMN recreation_cause INTEGER
        CHECK (recreation_cause BETWEEN 1 AND 3);
    ALTER TABLE conversations ADD COLUMN recreation_not_before_ms INTEGER;
    ALTER TABLE conversations ADD COLUMN recreation_old_read INTEGER NOT NULL DEFAULT 0
        CHECK (recreation_old_read IN (0, 1));
    ALTER TABLE conversations ADD COLUMN resync_retry INTEGER NOT NULL DEFAULT 0
        CHECK (resync_retry BETWEEN 0 AND 2);
    ALTER TABLE conversations ADD COLUMN sent_since_update INTEGER NOT NULL DEFAULT 0
        CHECK (sent_since_update >= 0);
    ALTER TABLE conversations ADD COLUMN continuation_of BLOB
        CHECK (length(continuation_of) = 16);
    ALTER TABLE conversations ADD COLUMN left_generation INTEGER
        CHECK (left_generation >= 0);
    ALTER TABLE conversations ADD COLUMN left_cause INTEGER
        CHECK (left_cause BETWEEN 1 AND 3);
    CREATE UNIQUE INDEX conversations_continuation_idx ON conversations (continuation_of)
        WHERE continuation_of IS NOT NULL;

    -- One visible line per generation a conversation entered on this device
    -- after an earlier one (decision 5 of task 10c), at the number where the
    -- device entered it: its recreation's acknowledgement, its Welcome's
    -- `joined_seq`, or its external commit's number. `cause` as
    -- `recreation_cause` when known; `backup_taken_at_ms` for a restore.
    CREATE TABLE generation_lines (
        conversation_id    BLOB    NOT NULL CHECK (length(conversation_id) = 16),
        generation         INTEGER NOT NULL CHECK (generation >= 0),
        seq                INTEGER NOT NULL CHECK (seq > 0),
        cause              INTEGER CHECK (cause BETWEEN 1 AND 3),
        backup_taken_at_ms INTEGER,
        written_at_ms      INTEGER NOT NULL,
        PRIMARY KEY (conversation_id, generation)
    ) STRICT, WITHOUT ROWID;
";

const V9_DM_PEERS: &str = "
    -- The other user of each DM, as the list shows it (task 10c, L): a DM
    -- the instance no longer lists after a restore is found again by its
    -- pair, its continuation linked to it.
    CREATE TABLE dm_peers (
        conversation_id BLOB PRIMARY KEY CHECK (length(conversation_id) = 16),
        peer            BLOB NOT NULL CHECK (length(peer) = 16)
    ) STRICT, WITHOUT ROWID;
";

const V10_TRUST: &str = "
    -- Trust between users and its alarms (ADR 0019, task 11).
    --
    -- `alarms` rebuilt: a CHECK is not widened by ALTER. Causes 5 a device
    -- seen before with another key, 6 a user's identity key served
    -- differently from the one pinned, 7 this account's own identity key
    -- served differently (an alarm of the account: no conversation).
    -- `lifted_at_ms`: when the user lifted it. At most one alarm not lifted
    -- by conversation, cause, user and device, NULL included (an alarm about
    -- an identity key names no device). The duplicates not lifted that
    -- versions 6 to 9 could keep are merged into their oldest row, `merged`
    -- their number: no alarm is lost.
    CREATE TABLE alarms_v10 (
        id              INTEGER PRIMARY KEY AUTOINCREMENT,
        conversation_id BLOB    CHECK (length(conversation_id) = 16),
        cause           INTEGER NOT NULL CHECK (cause BETWEEN 1 AND 7),
        device_id       BLOB    CHECK (length(device_id) = 16),
        user_id         BLOB    CHECK (length(user_id) = 16),
        at_ms           INTEGER NOT NULL,
        lifted          INTEGER NOT NULL CHECK (lifted IN (0, 1)),
        lifted_at_ms    INTEGER,
        merged          INTEGER NOT NULL DEFAULT 1 CHECK (merged >= 1),
        CHECK ((cause = 7) = (conversation_id IS NULL)),
        CHECK (cause NOT IN (6, 7) OR device_id IS NULL),
        CHECK (cause NOT IN (5, 6, 7) OR user_id IS NOT NULL),
        CHECK (lifted = 1 OR lifted_at_ms IS NULL)
    ) STRICT;
    INSERT INTO alarms_v10 (id, conversation_id, cause, device_id, user_id, at_ms, lifted, merged)
        SELECT id, conversation_id, cause, device_id, user_id, at_ms, 1, 1
        FROM alarms WHERE lifted = 1;
    INSERT INTO alarms_v10 (id, conversation_id, cause, device_id, user_id, at_ms, lifted, merged)
        SELECT min(id), conversation_id, cause, device_id, user_id, min(at_ms), 0, count(*)
        FROM alarms WHERE lifted = 0
        GROUP BY conversation_id, cause, device_id, user_id;
    DROP TABLE alarms;
    ALTER TABLE alarms_v10 RENAME TO alarms;
    CREATE INDEX alarms_conversation_idx ON alarms (conversation_id, id);
    CREATE UNIQUE INDEX alarms_open_idx ON alarms (
        ifnull(conversation_id, x''), cause, ifnull(user_id, x''), ifnull(device_id, x'')
    ) WHERE lifted = 0;

    -- The identity key the instance served last for each user, and when
    -- (review of plan v2, Cr1): the user is waiting on a change while it
    -- differs from the pinned key and is not kept. `verified_key`: the key
    -- the user confirmed by comparing safety numbers on this device.
    ALTER TABLE identity_keys ADD COLUMN served_key BLOB CHECK (length(served_key) = 32);
    ALTER TABLE identity_keys ADD COLUMN served_at_ms INTEGER
        CHECK ((served_at_ms IS NULL) = (served_key IS NULL));
    ALTER TABLE identity_keys ADD COLUMN verified_key BLOB CHECK (length(verified_key) = 32);
    ALTER TABLE identity_keys ADD COLUMN verified_at_ms INTEGER
        CHECK ((verified_at_ms IS NULL) = (verified_key IS NULL));

    -- Each identity key the instance served for a user other than the one
    -- pinned, once. `kept_at_ms`: when the user chose to keep the pinned
    -- key (the only decision: a changed key is never accepted).
    CREATE TABLE identity_key_changes (
        user_id    BLOB    NOT NULL CHECK (length(user_id) = 16),
        served_key BLOB    NOT NULL CHECK (length(served_key) = 32),
        seen_at_ms INTEGER NOT NULL,
        kept_at_ms INTEGER,
        PRIMARY KEY (user_id, served_key)
    ) STRICT, WITHOUT ROWID;

    -- The key of each device this device has seen in a leaf or a claimed
    -- KeyPackage, pinned on first sight, from one group to another (ADR
    -- 0019, section 2), and each other key seen for it since.
    CREATE TABLE device_keys (
        user_id       BLOB    NOT NULL CHECK (length(user_id) = 16),
        device_id     BLOB    NOT NULL CHECK (length(device_id) = 16),
        signature_key BLOB    NOT NULL CHECK (length(signature_key) = 32),
        pinned_at_ms  INTEGER NOT NULL,
        PRIMARY KEY (user_id, device_id)
    ) STRICT, WITHOUT ROWID;
    CREATE TABLE device_key_changes (
        user_id    BLOB    NOT NULL CHECK (length(user_id) = 16),
        device_id  BLOB    NOT NULL CHECK (length(device_id) = 16),
        served_key BLOB    NOT NULL CHECK (length(served_key) = 32),
        seen_at_ms INTEGER NOT NULL,
        kept_at_ms INTEGER,
        PRIMARY KEY (user_id, device_id, served_key)
    ) STRICT, WITHOUT ROWID;

    -- A certificate of a later version than this client reads (issue #13):
    -- the conversation waits for an update of the client, since this time;
    -- `client_outdated_from_ms`, the time the first message it cannot read
    -- was sent (or its Welcome received): the instance keeps it for the
    -- retention from then. `recreate_pinned`: the user kept the pinned keys
    -- (task 11, C1) while this device held `alarm_generation`; no generation
    -- up to it is joined again, a later one or a recreation clears it.
    ALTER TABLE conversations ADD COLUMN client_outdated_since_ms INTEGER;
    ALTER TABLE conversations ADD COLUMN client_outdated_from_ms INTEGER
        CHECK (client_outdated_from_ms IS NULL OR client_outdated_since_ms IS NOT NULL);
    ALTER TABLE conversations ADD COLUMN recreate_pinned INTEGER NOT NULL DEFAULT 0
        CHECK (recreate_pinned IN (0, 1));
    ALTER TABLE conversations ADD COLUMN alarm_generation INTEGER
        CHECK (alarm_generation >= 0 AND (alarm_generation IS NOT NULL) = (recreate_pinned = 1));

    -- Created last, on the final tables (review of task 11's plan, I6): no
    -- alarm and no change of a key is ever deleted, and each changes only by
    -- its lifting or by the user keeping the pinned key; a pinned key is
    -- never deleted nor replaced, only what was served and verified moves.
    -- `recursive_triggers` (set at every opening) makes a REPLACE fire them.
    CREATE TRIGGER alarms_never_deleted BEFORE DELETE ON alarms
    BEGIN SELECT RAISE(ABORT, 'an alarm is never deleted'); END;
    CREATE TRIGGER alarms_only_lifted BEFORE UPDATE ON alarms
    WHEN NOT (OLD.lifted = 0 AND NEW.lifted = 1 AND NEW.lifted_at_ms IS NOT NULL
              AND NEW.id IS OLD.id AND NEW.conversation_id IS OLD.conversation_id
              AND NEW.cause IS OLD.cause AND NEW.device_id IS OLD.device_id
              AND NEW.user_id IS OLD.user_id AND NEW.at_ms IS OLD.at_ms
              AND NEW.merged IS OLD.merged)
    BEGIN SELECT RAISE(ABORT, 'an alarm changes only when lifted'); END;
    CREATE TRIGGER identity_key_changes_never_deleted BEFORE DELETE ON identity_key_changes
    BEGIN SELECT RAISE(ABORT, 'a change of key is never deleted'); END;
    CREATE TRIGGER identity_key_changes_only_kept BEFORE UPDATE ON identity_key_changes
    WHEN NOT (OLD.kept_at_ms IS NULL AND NEW.kept_at_ms IS NOT NULL
              AND NEW.user_id IS OLD.user_id AND NEW.served_key IS OLD.served_key
              AND NEW.seen_at_ms IS OLD.seen_at_ms)
    BEGIN SELECT RAISE(ABORT, 'a change of key changes only when kept'); END;
    CREATE TRIGGER device_key_changes_never_deleted BEFORE DELETE ON device_key_changes
    BEGIN SELECT RAISE(ABORT, 'a change of key is never deleted'); END;
    CREATE TRIGGER device_key_changes_only_kept BEFORE UPDATE ON device_key_changes
    WHEN NOT (OLD.kept_at_ms IS NULL AND NEW.kept_at_ms IS NOT NULL
              AND NEW.user_id IS OLD.user_id AND NEW.device_id IS OLD.device_id
              AND NEW.served_key IS OLD.served_key AND NEW.seen_at_ms IS OLD.seen_at_ms)
    BEGIN SELECT RAISE(ABORT, 'a change of key changes only when kept'); END;
    CREATE TRIGGER identity_keys_never_deleted BEFORE DELETE ON identity_keys
    BEGIN SELECT RAISE(ABORT, 'a pinned key is never deleted'); END;
    CREATE TRIGGER identity_keys_never_replaced
    BEFORE UPDATE OF user_id, identity_key, pinned_at_ms ON identity_keys
    BEGIN SELECT RAISE(ABORT, 'a pinned key is never replaced'); END;
    CREATE TRIGGER device_keys_never_deleted BEFORE DELETE ON device_keys
    BEGIN SELECT RAISE(ABORT, 'a pinned key is never deleted'); END;
    CREATE TRIGGER device_keys_never_replaced
    BEFORE UPDATE OF user_id, device_id, signature_key, pinned_at_ms ON device_keys
    BEGIN SELECT RAISE(ABORT, 'a pinned key is never replaced'); END;
";

const V11_INTERFACE: &str = "
    -- What the messaging screens read (task 12). `read_up_to_seq`: the
    -- number up to which the user read the conversation on this device;
    -- the unread messages are the rows after it, counted (never a
    -- difference of numbers: a restore skips 2^32 of them, a gap covers
    -- several). Starts at the last row there: nothing shows as unread
    -- after the upgrade.
    ALTER TABLE conversations ADD COLUMN read_up_to_seq INTEGER NOT NULL DEFAULT 0
        CHECK (read_up_to_seq >= 0);
    UPDATE conversations SET read_up_to_seq = coalesce(
        (SELECT max(coalesce(m.gap_until, m.seq)) FROM messages m
         WHERE m.conversation_id = conversations.conversation_id), 0);

    -- The user who sent each message, from the credential the engine
    -- verified (this account for its own messages, found by their
    -- acknowledgement or in the sequence). Earlier rows: this account's
    -- own (this device's, or an outbox entry's), else the user a pinned
    -- device belongs to; else unknown.
    ALTER TABLE messages ADD COLUMN sender_user BLOB CHECK (length(sender_user) = 16);
    UPDATE messages SET sender_user = (SELECT user_id FROM store_info WHERE id = 1)
        WHERE kind IN (1, 2) AND (outbox_id IS NOT NULL
            OR sender_device_id = (SELECT device_id FROM store_info WHERE id = 1));
    UPDATE messages SET sender_user = (
            SELECT d.user_id FROM device_keys d
            WHERE d.device_id = messages.sender_device_id LIMIT 1)
        WHERE sender_user IS NULL AND kind IN (1, 2) AND sender_device_id IS NOT NULL;

    -- Why an outbox entry failed: 1 refused for good, 2 three transient
    -- failures. NULL otherwise, and for the failures of earlier versions.
    ALTER TABLE outbox ADD COLUMN failure INTEGER CHECK (failure IN (1, 2));

    -- The name and handle of each user the friend list showed, last seen:
    -- to name a former friend's DM. For display only, never for trust.
    CREATE TABLE user_names (
        user_id      BLOB    PRIMARY KEY CHECK (length(user_id) = 16),
        handle       TEXT    NOT NULL,
        display_name TEXT    NOT NULL,
        seen_at_ms   INTEGER NOT NULL
    ) STRICT, WITHOUT ROWID;
";

const V12_HISTORY_FROM: &str = "
    -- The number from which this device holds a conversation it joined
    -- after its start without having read it before (a device added
    -- later): the messages before it are not available here, which the
    -- view says. 0 otherwise, and for every conversation joined before.
    ALTER TABLE conversations ADD COLUMN history_from_seq INTEGER NOT NULL DEFAULT 0
        CHECK (history_from_seq >= 0);
";

const V13_RECREATE_CAUSE: &str = "
    -- Why the user kept the pinned keys (`recreate_pinned`): a device's key
    -- changed (5) or an identity key (6), the causes of `alarms`. The alarm
    -- is lifted by the same decision, so it no longer tells. Unknown (NULL)
    -- for a decision made before this version.
    ALTER TABLE conversations ADD COLUMN recreate_cause INTEGER
        CHECK (recreate_cause IS NULL OR (recreate_pinned = 1 AND recreate_cause IN (5, 6)));
";

pub(super) const MIGRATIONS: &[&str] = &[
    V1_STORE_INFO,
    V2_MLS,
    V3_KEY_PACKAGE_UPLOADS,
    V4_STORE_SCOPE,
    V5_SYNC,
    V6_ALARMS,
    V7_IDENTITY_KEYS,
    V8_RECREATIONS,
    V9_DM_PEERS,
    V10_TRUST,
    V11_INTERFACE,
    V12_HISTORY_FROM,
    V13_RECREATE_CAUSE,
];

/// The schema version this client writes.
pub const LATEST_VERSION: u32 = MIGRATIONS.len() as u32;

pub(super) fn version(connection: &Connection) -> Result<u32, LocalStoreError> {
    connection
        .pragma_query_value(None, "user_version", |row| row.get::<_, u32>(0))
        .map_err(|error| database(&error))
}

/// Creates the schema of a new store, or upgrades an existing one.
pub(super) fn bring_up_to_date(
    connection: &mut Connection,
    binding: Binding,
    now_ms: u64,
) -> Result<(), LocalStoreError> {
    let found = version(connection)?;
    if found > LATEST_VERSION {
        return Err(LocalStoreError::TooNew {
            found,
            known: LATEST_VERSION,
        });
    }
    if found == 0 {
        return create(connection, binding, now_ms);
    }
    upgrade(connection, found, LATEST_VERSION)
}

/// A new store: every migration and its identity, in one transaction.
fn create(
    connection: &mut Connection,
    binding: Binding,
    now_ms: u64,
) -> Result<(), LocalStoreError> {
    let transaction = connection
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(|error| database(&error))?;
    let tables: i64 = transaction
        // SQLite's own tables (`sqlite_sequence`, which outlives the tables
        // that made it) say nothing of who created the file.
        .query_row(
            "SELECT count(*) FROM sqlite_master WHERE name NOT LIKE 'sqlite\\_%' ESCAPE '\\'",
            [],
            |row| row.get(0),
        )
        .map_err(|error| database(&error))?;
    if tables != 0 {
        // Version 0 with tables: not a store this client created.
        return Err(LocalStoreError::OtherDevice);
    }
    for migration in MIGRATIONS {
        transaction
            .execute_batch(migration)
            .map_err(|error| database(&error))?;
    }
    transaction
        .execute(
            "INSERT INTO store_info (id, user_id, device_id, created_at_ms) VALUES (1, ?1, ?2, ?3)",
            (
                binding.user_id.as_bytes().as_slice(),
                binding.device_id.as_bytes().as_slice(),
                i64::try_from(now_ms).unwrap_or(i64::MAX),
            ),
        )
        .map_err(|error| database(&error))?;
    transaction
        .pragma_update(None, "user_version", LATEST_VERSION)
        .map_err(|error| database(&error))?;
    transaction.commit().map_err(|error| database(&error))
}

/// Applies the migrations from `from` to `to`, one transaction each.
pub(super) fn upgrade(
    connection: &mut Connection,
    from: u32,
    to: u32,
) -> Result<(), LocalStoreError> {
    for target in from + 1..=to {
        let Some(migration) = usize::try_from(target - 1)
            .ok()
            .and_then(|index| MIGRATIONS.get(index))
        else {
            return Err(LocalStoreError::TooNew {
                found: target,
                known: LATEST_VERSION,
            });
        };
        let transaction = connection
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|error| database(&error))?;
        transaction
            .execute_batch(migration)
            .map_err(|error| database(&error))?;
        transaction
            .pragma_update(None, "user_version", target)
            .map_err(|error| database(&error))?;
        transaction.commit().map_err(|error| database(&error))?;
    }
    Ok(())
}
