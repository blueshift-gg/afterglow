-- Bundles frozen by the worker, waiting for the uploader to write them to the
-- object store. A row is deleted once its object exists with identical bytes.
CREATE TABLE bundle_outbox (
  slot BIGINT NOT NULL, sha256 BYTEA NOT NULL, bytes BYTEA NOT NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(), attempts INTEGER NOT NULL DEFAULT 0, last_error TEXT,
  PRIMARY KEY (slot, sha256));
CREATE INDEX bundle_outbox_created ON bundle_outbox (created_at);
