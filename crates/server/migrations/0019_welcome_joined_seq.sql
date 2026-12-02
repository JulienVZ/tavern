-- SPDX-License-Identifier: AGPL-3.0-or-later

-- The sequence number of the commit that added the Welcome's recipient
-- (gateway minor 9): the device writes it as its cursor in the transaction
-- that joins, and reads the sequence after it. Welcomes stored before this
-- migration take it from conversation_devices, where the same commit set it;
-- a Welcome whose device has no row there cannot be used, and is dropped.
ALTER TABLE welcomes ADD COLUMN joined_seq bigint;
UPDATE welcomes w SET joined_seq = d.joined_seq
    FROM conversation_devices d
    WHERE d.conversation_id = w.conversation_id AND d.device_id = w.recipient_device_id;
DELETE FROM welcomes WHERE joined_seq IS NULL;
ALTER TABLE welcomes ALTER COLUMN joined_seq SET NOT NULL;
ALTER TABLE welcomes ADD CONSTRAINT welcomes_joined_seq_check CHECK (joined_seq >= 1);
