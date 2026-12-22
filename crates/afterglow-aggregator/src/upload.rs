//! Bundle uploader: drains `bundle_outbox` into the object store.
//!
//! The worker freezes a bundle by writing it to `bundle_outbox` in its batch
//! transaction; it never touches the store. This task writes each row to its
//! content-addressed object (`blobs::bundle_key(slot, sha256)`) with
//! `put_once` and deletes the row once the object holds exactly those bytes.
//! Until then the read API serves the bundle from the row.
//!
//! - Created, or already present with identical bytes (a pass that crashed
//!   between the put and the delete): the row is deleted.
//! - A different object at the content address: never overwritten; the row is
//!   kept (and keeps being served) with `last_error` set.
//! - Store error: the row is kept with `attempts` and `last_error` updated and
//!   retried on a later pass.
//! - A row whose bytes do not hash to its `sha256` is never uploaded or deleted.
//!
//! Rows are taken fewest failed attempts first, then oldest, so rows that
//! keep failing never block newer ones. Rows are read without locks: one
//! aggregator instance runs one uploader. Two uploaders racing on a row are
//! still safe, since `put_once` never overwrites.

use std::time::Duration;

use anyhow::Context;
use bytes::Bytes;
use sha2::{Digest, Sha256};
use tokio_util::sync::CancellationToken;

use crate::blobs::{self, PutOutcome};
use crate::state::AppState;

/// Rows per pass.
const BATCH: i64 = 64;
const MISMATCH: &str = "different object at content address";

/// What one pass did, one count per row it found.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct UploadStats {
    /// Uploaded and removed from the outbox.
    pub created: u64,
    /// The identical object already existed; removed from the outbox.
    pub already_present: u64,
    /// Kept: a different object at the content address, or the row's bytes
    /// do not hash to its `sha256`.
    pub mismatch: u64,
    /// Kept: the store failed; retried on a later pass.
    pub error: u64,
}

impl UploadStats {
    fn rows(&self) -> u64 {
        self.created + self.already_present + self.mismatch + self.error
    }

    fn removed(&self) -> u64 {
        self.created + self.already_present
    }
}

/// Upload until `shutdown` is cancelled. After a full pass that removed rows
/// the next starts at once; otherwise it waits `upload_interval_ms`. A put in
/// flight when `shutdown` fires is finished, then the task stops.
pub async fn run(state: AppState, shutdown: CancellationToken) {
    let idle = Duration::from_millis(state.config.upload_interval_ms.max(1));
    loop {
        if shutdown.is_cancelled() {
            return;
        }
        let more = match pass(&state, &shutdown).await {
            // A full pass of only failures sleeps too, so a failing store is
            // not retried in a tight loop.
            Ok(s) => s.rows() == BATCH as u64 && s.removed() > 0,
            Err(e) => {
                tracing::error!(error = %format!("{e:#}"), "bundle upload failed");
                false
            }
        };
        if !more {
            tokio::select! {
                _ = shutdown.cancelled() => return,
                _ = tokio::time::sleep(idle) => {}
            }
        }
    }
}

/// One pass over [`BATCH`] outbox rows: fewest failed attempts first, then
/// oldest.
pub async fn run_once(state: &AppState) -> anyhow::Result<UploadStats> {
    pass(state, &CancellationToken::new()).await
}

type OutboxRow = (i64, Vec<u8>, Vec<u8>);

async fn pass(state: &AppState, shutdown: &CancellationToken) -> anyhow::Result<UploadStats> {
    let rows: Vec<OutboxRow> = sqlx::query_as(
        // Fewest failed attempts first: rows that keep failing (a mismatch
        // never succeeds) sink behind newer rows instead of blocking them.
        "SELECT slot, sha256, bytes FROM bundle_outbox
         ORDER BY attempts, created_at, slot LIMIT $1",
    )
    .bind(BATCH)
    .fetch_all(&state.db)
    .await
    .context("selecting outbox rows")?;
    let mut stats = UploadStats::default();
    for (slot, sha, bytes) in rows {
        if shutdown.is_cancelled() {
            break;
        }
        let result = upload_row(state, slot, &sha, bytes).await?;
        let counter = match result {
            Outcome::Created => {
                stats.created += 1;
                "created"
            }
            Outcome::AlreadyPresent => {
                stats.already_present += 1;
                "already_present"
            }
            Outcome::Mismatch => {
                stats.mismatch += 1;
                "mismatch"
            }
            Outcome::Error => {
                stats.error += 1;
                "error"
            }
        };
        metrics::counter!("afterglow_bundle_uploads_total", "result" => counter).increment(1);
    }
    update_gauge(state).await;
    Ok(stats)
}

enum Outcome {
    Created,
    AlreadyPresent,
    Mismatch,
    Error,
}

/// Upload one row. Only database errors are returned; store errors and
/// mismatches are recorded on the row.
async fn upload_row(
    state: &AppState,
    slot: i64,
    sha: &[u8],
    bytes: Vec<u8>,
) -> anyhow::Result<Outcome> {
    let digest: [u8; 32] = Sha256::digest(&bytes).into();
    let slot_u = u64::try_from(slot).ok();
    let Some(slot_u) = slot_u.filter(|_| digest.as_slice() == sha) else {
        tracing::error!(
            slot,
            sha256 = hex::encode(sha),
            "outbox row's bytes do not match its sha256; not uploading"
        );
        record_failure(state, slot, sha, "bytes do not match sha256").await?;
        return Ok(Outcome::Mismatch);
    };
    let key = blobs::bundle_key(slot_u, &digest);
    let bytes = Bytes::from(bytes);
    match blobs::put_once(state.store.as_ref(), &key, bytes.clone()).await {
        Ok(PutOutcome::Created) => {
            delete_row(state, slot, sha).await?;
            Ok(Outcome::Created)
        }
        Ok(PutOutcome::AlreadyExists(existing)) if existing == bytes => {
            tracing::info!(slot, %key, "bundle object already present");
            delete_row(state, slot, sha).await?;
            Ok(Outcome::AlreadyPresent)
        }
        Ok(PutOutcome::AlreadyExists(_)) => {
            tracing::error!(
                slot,
                %key,
                "existing bundle object does not match its content address; \
                 keeping the outbox row"
            );
            record_failure(state, slot, sha, MISMATCH).await?;
            Ok(Outcome::Mismatch)
        }
        Err(e) => {
            let msg = format!("{e:#}");
            tracing::warn!(slot, %key, error = %msg, "uploading bundle failed");
            record_failure(state, slot, sha, &msg).await?;
            Ok(Outcome::Error)
        }
    }
}

async fn delete_row(state: &AppState, slot: i64, sha: &[u8]) -> anyhow::Result<()> {
    sqlx::query("DELETE FROM bundle_outbox WHERE slot = $1 AND sha256 = $2")
        .bind(slot)
        .bind(sha)
        .execute(&state.db)
        .await
        .context("deleting uploaded outbox row")?;
    Ok(())
}

async fn record_failure(state: &AppState, slot: i64, sha: &[u8], err: &str) -> anyhow::Result<()> {
    sqlx::query(
        "UPDATE bundle_outbox SET attempts = attempts + 1, last_error = $3
         WHERE slot = $1 AND sha256 = $2",
    )
    .bind(slot)
    .bind(sha)
    .bind(err)
    .execute(&state.db)
    .await
    .context("recording outbox upload failure")?;
    Ok(())
}

async fn update_gauge(state: &AppState) {
    match sqlx::query_scalar::<_, i64>("SELECT count(*) FROM bundle_outbox")
        .fetch_one(&state.db)
        .await
    {
        Ok(n) => metrics::gauge!("afterglow_bundle_outbox_rows").set(n as f64),
        Err(e) => tracing::warn!(error = %e, "counting outbox rows failed"),
    }
}
