-- SPDX-License-Identifier: AGPL-3.0-or-later

-- The commits each device had accepted, by the SHA-256 of their bytes: the
-- same bytes sent again by the same device get the original acknowledgement,
-- whatever the commit (a group's creation, a member's commit, an external
-- commit), so that a device whose answer was lost learns that its commit
-- won (ADR 0019, task 10b; gateway minor 9). Kept twice the retention, as
-- `sent_messages`.
CREATE TABLE submitted_commits (
    device_id       uuid NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
    commit_hash     bytea NOT NULL CHECK (length(commit_hash) = 32),
    conversation_id uuid NOT NULL REFERENCES conversations(id) ON DELETE CASCADE,
    seq             bigint NOT NULL,
    new_epoch       bigint NOT NULL,
    accepted_at     timestamptz NOT NULL,
    expires_at      timestamptz NOT NULL,
    PRIMARY KEY (device_id, commit_hash)
);
CREATE INDEX submitted_commits_expiry_idx ON submitted_commits (expires_at);
CREATE TRIGGER instance_changed AFTER INSERT OR UPDATE OR DELETE OR TRUNCATE ON submitted_commits
    FOR EACH STATEMENT EXECUTE FUNCTION instance_changed();
