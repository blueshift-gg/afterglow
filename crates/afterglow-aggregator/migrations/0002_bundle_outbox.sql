-- Bundles frozen by the worker, waiting for the uploader to write them to the
-- object store. A row is deleted once its object exists with identical bytes.
-- A failed upload backs off: the row is not retried before next_attempt_at.
CREATE TABLE bundle_outbox (
  slot BIGINT NOT NULL, sha256 BYTEA NOT NULL, bytes BYTEA NOT NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(), attempts INTEGER NOT NULL DEFAULT 0, last_error TEXT,
  next_attempt_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  PRIMARY KEY (slot, sha256));
-- Bundles are mostly ML-DSA signatures, which do not compress: store out of
-- line without trying.
ALTER TABLE bundle_outbox ALTER COLUMN bytes SET STORAGE EXTERNAL;
-- The uploader's batch order (rows with fewer failures first, then oldest).
CREATE INDEX bundle_outbox_order ON bundle_outbox (attempts, created_at, slot);
