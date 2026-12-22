CREATE TABLE registrations (
  id BIGSERIAL PRIMARY KEY, identity BYTEA NOT NULL, mldsa44_public_key BYTEA NOT NULL,
  message TEXT NOT NULL, identity_signature BYTEA NOT NULL, timestamp BIGINT NOT NULL,
  received_at TIMESTAMPTZ NOT NULL DEFAULT now());
CREATE INDEX registrations_identity ON registrations (identity, id DESC);
CREATE TABLE epochs (epoch BIGINT PRIMARY KEY, total_stake BIGINT NOT NULL, fetched_at TIMESTAMPTZ NOT NULL DEFAULT now());
CREATE TABLE epoch_stakes (epoch BIGINT NOT NULL REFERENCES epochs, identity BYTEA NOT NULL, stake BIGINT NOT NULL, PRIMARY KEY (epoch, identity));
CREATE TABLE registry_entries (
  epoch BIGINT NOT NULL REFERENCES epochs, idx INTEGER NOT NULL, registration_id BIGINT NOT NULL REFERENCES registrations,
  stake BIGINT NOT NULL, hash_after BYTEA NOT NULL, PRIMARY KEY (epoch, idx), UNIQUE (epoch, registration_id));
CREATE TABLE attestations (
  id BIGSERIAL PRIMARY KEY, identity BYTEA NOT NULL, registration_id BIGINT NOT NULL REFERENCES registrations,
  slot BIGINT NOT NULL, epoch BIGINT NOT NULL, block_id BYTEA NOT NULL, bank_hash BYTEA NOT NULL,
  signature BYTEA NOT NULL, sig_sha256 BYTEA NOT NULL, state SMALLINT NOT NULL DEFAULT 0,  -- 0 pending, 1 valid
  signer_index INTEGER, in_bundle BOOLEAN NOT NULL DEFAULT false, received_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  UNIQUE (slot, identity, block_id, bank_hash, sig_sha256));
CREATE INDEX attestations_pending ON attestations (id) WHERE state = 0;
CREATE INDEX attestations_slot ON attestations (slot);
CREATE INDEX attestations_received ON attestations (received_at);
CREATE TABLE slots (
  slot BIGINT PRIMARY KEY, epoch BIGINT NOT NULL, status SMALLINT NOT NULL,  -- 0 pending, 1 finalized, 2 conflicting, 3 no_stake_snapshot
  reason TEXT, block_id BYTEA, bank_hash BYTEA, bundle_sha256 BYTEA, bundle_signed_stake BIGINT,
  frozen_at TIMESTAMPTZ, updated_at TIMESTAMPTZ NOT NULL DEFAULT now());
CREATE INDEX slots_finalized ON slots (slot) WHERE status = 1;
CREATE TABLE slot_messages (slot BIGINT NOT NULL REFERENCES slots, block_id BYTEA NOT NULL, bank_hash BYTEA NOT NULL,
  signed_stake BIGINT NOT NULL, signers INTEGER NOT NULL, PRIMARY KEY (slot, block_id, bank_hash));
CREATE TABLE equivocations (slot BIGINT NOT NULL, identity BYTEA NOT NULL, PRIMARY KEY (slot, identity));
CREATE TABLE validator_stats (identity BYTEA PRIMARY KEY, invalid_signatures BIGINT NOT NULL DEFAULT 0, last_invalid_slot BIGINT);
