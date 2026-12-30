-- afterglow-api: one database per network. Pubkeys and signatures base58.

-- Every transaction applied, for idempotency.
CREATE TABLE txs (
    signature TEXT PRIMARY KEY,
    slot BIGINT NOT NULL
);

-- The gap fill's resume point (one row).
CREATE TABLE cursor (
    id BOOLEAN PRIMARY KEY DEFAULT TRUE CHECK (id),
    slot BIGINT NOT NULL,
    signature TEXT NOT NULL
);

-- One row per finalization event (the program finalizes one quorum per slot).
CREATE TABLE checkpoints (
    slot BIGINT PRIMARY KEY,
    quorum TEXT NOT NULL UNIQUE,
    message BYTEA NOT NULL,
    epoch BIGINT NOT NULL,
    signed_stake BIGINT NOT NULL,
    total_stake BIGINT NOT NULL,
    finalized_tx TEXT NOT NULL,
    signer_count INTEGER NOT NULL DEFAULT 0,
    -- Derived by the indexer (NULL until derived, or when unknown).
    locked_stake BIGINT,
    unknown_stake BIGINT,
    pq_final BOOLEAN,
    -- Something that changes the derived values happened since.
    dirty BOOLEAN NOT NULL DEFAULT TRUE
);
CREATE INDEX checkpoints_epoch ON checkpoints (epoch);
CREATE INDEX checkpoints_dirty ON checkpoints (slot) WHERE dirty;
CREATE INDEX checkpoints_pq_final ON checkpoints (slot) WHERE pq_final;

-- Signer ranks per quorum: the finalized bitmap plus later Signed events.
CREATE TABLE quorum_signers (
    quorum TEXT NOT NULL,
    rank INTEGER NOT NULL,
    PRIMARY KEY (quorum, rank)
);

-- Signed events per quorum (they may be indexed before the finalization).
CREATE TABLE quorum_updates (
    quorum TEXT NOT NULL,
    tx TEXT NOT NULL,
    slot BIGINT NOT NULL,
    signed_stake BIGINT NOT NULL,
    PRIMARY KEY (quorum, tx)
);

-- Falcon key changes, keyed by the FalconKey PDA, in program order:
-- (slot, transaction index in the block, instruction index); `id` breaks
-- ties only when RPC gave no transaction index.
CREATE TABLE key_events (
    id BIGSERIAL PRIMARY KEY,
    key TEXT NOT NULL,
    vote TEXT,
    slot BIGINT NOT NULL,
    tx_index BIGINT NOT NULL,
    ix_index BIGINT NOT NULL,
    tx TEXT,
    change JSONB NOT NULL
);
CREATE INDEX key_events_key_order ON key_events (key, slot, tx_index, ix_index, id);

-- Epoch stake sets, as published by the epoch-stakes program.
CREATE TABLE stake_sets (
    epoch BIGINT NOT NULL,
    rank INTEGER NOT NULL,
    vote TEXT NOT NULL,
    stake BIGINT NOT NULL,
    PRIMARY KEY (epoch, rank)
);
CREATE INDEX stake_sets_vote ON stake_sets (epoch, vote);

-- Newest checkpoint slot each vote signed.
CREATE TABLE last_signed (
    vote TEXT PRIMARY KEY,
    slot BIGINT NOT NULL
);
