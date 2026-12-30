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
    finalized_tx TEXT NOT NULL
);
CREATE INDEX checkpoints_epoch ON checkpoints (epoch);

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

-- Falcon key changes, keyed by the FalconKey PDA. `id` orders same-slot events.
CREATE TABLE key_events (
    id BIGSERIAL PRIMARY KEY,
    key TEXT NOT NULL,
    vote TEXT,
    slot BIGINT NOT NULL,
    tx TEXT,
    change JSONB NOT NULL
);
CREATE INDEX key_events_key_slot ON key_events (key, slot, id);

-- Epoch stake sets, as published by the epoch-stakes program.
CREATE TABLE stake_sets (
    epoch BIGINT NOT NULL,
    rank INTEGER NOT NULL,
    vote TEXT NOT NULL,
    stake BIGINT NOT NULL,
    PRIMARY KEY (epoch, rank)
);

-- Newest checkpoint slot each vote signed.
CREATE TABLE last_signed (
    vote TEXT PRIMARY KEY,
    slot BIGINT NOT NULL
);
