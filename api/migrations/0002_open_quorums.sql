-- Open quorums tracked when the RPC omits innerInstructions, so subsequent
-- VERIFY transactions can reconstruct Finalized events across restarts.
CREATE TABLE open_quorums (
    quorum TEXT PRIMARY KEY,
    slot BIGINT NOT NULL,
    epoch BIGINT NOT NULL,
    message BYTEA NOT NULL,
    ranks INTEGER[] NOT NULL DEFAULT '{}'
);
