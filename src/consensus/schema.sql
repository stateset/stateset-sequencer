-- Private to a validator database. Height zero pins this database to genesis.
CREATE TABLE IF NOT EXISTS ves_consensus_blocks (
    height BIGINT PRIMARY KEY CHECK (height >= 0),
    digest BYTEA UNIQUE NOT NULL CHECK (octet_length(digest) = 32),
    block BYTEA NOT NULL
);
-- A pruned row retains the 180-byte V1 header. Offsets are relative to the
-- first block frame, so a newer archive with the same prefix can take over.
ALTER TABLE ves_consensus_blocks ADD COLUMN IF NOT EXISTS archive_offset BIGINT
    CHECK ((archive_offset IS NULL AND octet_length(block) > 180) OR
           (archive_offset IS NOT NULL AND height > 0 AND archive_offset >= 0 AND octet_length(block) = 180));
CREATE INDEX IF NOT EXISTS ves_consensus_cold_heights ON ves_consensus_blocks(height)
    WHERE archive_offset IS NOT NULL;
-- Revalidate this finalization under the pinned committee on every restart.
CREATE TABLE IF NOT EXISTS ves_consensus_restore (
    singleton BOOLEAN PRIMARY KEY DEFAULT TRUE CHECK (singleton),
    height BIGINT NOT NULL REFERENCES ves_consensus_blocks CHECK (height > 0),
    certificate TEXT NOT NULL CHECK (length(certificate) BETWEEN 1 AND 16384)
);
CREATE TABLE IF NOT EXISTS ves_consensus_outcomes (
    event_id UUID PRIMARY KEY,
    height BIGINT NOT NULL REFERENCES ves_consensus_blocks,
    position INTEGER NOT NULL CHECK (position >= 0),
    outcome JSONB NOT NULL,
    UNIQUE (height, position)
);

-- Node-local durable inbox. Position is a FIFO hint, never a VES sequence.
CREATE TABLE IF NOT EXISTS ves_consensus_pending (
    event_id UUID PRIMARY KEY,
    position BIGSERIAL UNIQUE NOT NULL,
    envelope BYTEA NOT NULL CHECK (octet_length(envelope) BETWEEN 1 AND 524288)
);

-- At most one approved request can be pending for this validator. The
-- boundary transaction clears it even if a different proposal finalized.
CREATE TABLE IF NOT EXISTS ves_consensus_pending_change (
    singleton BOOLEAN PRIMARY KEY DEFAULT TRUE CHECK (singleton),
    ballot BYTEA NOT NULL CHECK (octet_length(ballot) BETWEEN 1 AND 16384)
);

-- One anchor destination per projection. Never reconcile transactions from a
-- previous registry against a different contract after a configuration change.
CREATE TABLE IF NOT EXISTS ves_consensus_anchor_target (
    singleton BOOLEAN PRIMARY KEY DEFAULT TRUE CHECK (singleton),
    chain_id INTEGER NOT NULL CHECK (chain_id > 0),
    registry BYTEA NOT NULL CHECK (octet_length(registry) = 20)
);
