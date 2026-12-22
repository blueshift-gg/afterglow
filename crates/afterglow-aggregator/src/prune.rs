//! Hot-window pruning. Raw ML-DSA signatures live in `attestations` only for
//! `hot_window_secs`. Past that, verified signatures that nothing else keeps are
//! archived to the object store, then every processed row is deleted:
//!
//! - verified, not-in-bundle rows of finalized slots: `late/{epoch}/{max_id}-{hash}.bin`
//! - verified rows of conflicting slots: `evidence/{slot}/{max_id}-{hash}.bin`
//! - everything else (bundled, unverified, pending or `no_stake_snapshot` slots,
//!   rows without a `slots` row) is deleted without an archive.
//!
//! `slots`, `slot_messages` and `equivocations` are kept forever. Objects are
//! written before the delete, so a crash in between only repeats a `put_once`
//! of the same key, which counts as success.

use std::collections::BTreeMap;
use std::time::Duration;

use afterglow_core::archive::{self, ArchiveRecord};
use anyhow::{Context, anyhow};
use bytes::Bytes;
use chrono::{DateTime, Utc};
use object_store::path::Path;
use sha2::{Digest, Sha256};
use sqlx::Row;
use tokio_util::sync::CancellationToken;

use crate::blobs;
use crate::state::AppState;

const CHUNK: i64 = 10_000;
const STATUS_FINALIZED: i16 = 1;
const STATUS_CONFLICTING: i16 = 2;

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct PruneStats {
    pub archived_late: u64,
    pub archived_evidence: u64,
    pub deleted: u64,
}

/// Prune every `prune_interval_secs` until `shutdown` is cancelled.
pub async fn run(state: AppState, shutdown: CancellationToken) {
    let every = Duration::from_secs(state.config.prune_interval_secs.max(1));
    loop {
        match run_once(&state, Utc::now()).await {
            Ok(s) => tracing::info!(
                archived_late = s.archived_late,
                archived_evidence = s.archived_evidence,
                deleted = s.deleted,
                "prune finished"
            ),
            Err(e) => tracing::error!(error = %format!("{e:#}"), "prune failed"),
        }
        tokio::select! {
            _ = shutdown.cancelled() => return,
            _ = tokio::time::sleep(every) => {}
        }
    }
}

fn arr32(v: Vec<u8>, what: &str) -> anyhow::Result<[u8; 32]> {
    v.try_into()
        .map_err(|_| anyhow!("stored {what} is not 32 bytes"))
}

/// Archive and delete every row received before `now - hot_window_secs`.
pub async fn run_once(state: &AppState, now: DateTime<Utc>) -> anyhow::Result<PruneStats> {
    let window = i64::try_from(state.config.hot_window_secs)
        .ok()
        .and_then(chrono::Duration::try_seconds);
    let Some(cutoff) = window.and_then(|w| now.checked_sub_signed(w)) else {
        return Ok(PruneStats::default());
    };
    let mut stats = PruneStats::default();
    loop {
        let rows = sqlx::query(
            "SELECT a.id, a.slot, a.epoch, a.block_id, a.bank_hash, a.identity, s.status,
                    CASE WHEN a.state = 1 AND (s.status = 2 OR (s.status = 1 AND NOT a.in_bundle))
                         THEN a.signature END AS signature,
                    CASE WHEN a.state = 1 AND (s.status = 2 OR (s.status = 1 AND NOT a.in_bundle))
                         THEN r.mldsa44_public_key END AS pk
             FROM attestations a
             JOIN registrations r ON r.id = a.registration_id
             LEFT JOIN slots s ON s.slot = a.slot
             WHERE a.received_at < $1
             ORDER BY a.id
             LIMIT $2",
        )
        .bind(cutoff)
        .bind(CHUNK)
        .fetch_all(&state.db)
        .await
        .context("selecting rows past the hot window")?;
        if rows.is_empty() {
            return Ok(stats);
        }

        let mut ids = Vec::with_capacity(rows.len());
        // Each group: (max id, records ordered by id).
        let mut late: BTreeMap<i64, (i64, Vec<ArchiveRecord>)> = BTreeMap::new();
        let mut evidence: BTreeMap<i64, (i64, Vec<ArchiveRecord>)> = BTreeMap::new();
        for row in &rows {
            let id: i64 = row.try_get("id")?;
            ids.push(id);
            let (Some(signature), Some(pk)) = (
                row.try_get::<Option<Vec<u8>>, _>("signature")?,
                row.try_get::<Option<Vec<u8>>, _>("pk")?,
            ) else {
                continue;
            };
            let slot: i64 = row.try_get("slot")?;
            let rec = ArchiveRecord {
                slot: u64::try_from(slot).context("stored slot is negative")?,
                block_id: arr32(row.try_get("block_id")?, "block_id")?,
                bank_hash: arr32(row.try_get("bank_hash")?, "bank_hash")?,
                identity: arr32(row.try_get("identity")?, "identity")?,
                mldsa44_public_key: pk,
                signature,
            };
            let (group, key) = match row.try_get::<Option<i16>, _>("status")? {
                Some(STATUS_FINALIZED) => (&mut late, row.try_get("epoch")?),
                Some(STATUS_CONFLICTING) => (&mut evidence, slot),
                _ => continue,
            };
            let e = group.entry(key).or_insert((id, Vec::new()));
            e.0 = e.0.max(id);
            e.1.push(rec);
        }

        let mut archived_late = 0;
        let mut archived_evidence = 0;
        for (epoch, (max_id, recs)) in &late {
            put(state, format!("late/{epoch:010}/{max_id:020}"), recs).await?;
            archived_late += recs.len() as u64;
        }
        for (slot, (max_id, recs)) in &evidence {
            put(state, format!("evidence/{slot:020}/{max_id:020}"), recs).await?;
            archived_evidence += recs.len() as u64;
        }

        let deleted = sqlx::query("DELETE FROM attestations WHERE id = ANY($1)")
            .bind(&ids)
            .execute(&state.db)
            .await
            .context("deleting pruned rows")?
            .rows_affected();
        stats.archived_late += archived_late;
        stats.archived_evidence += archived_evidence;
        stats.deleted += deleted;
    }
}

/// Write one archive object at `{prefix}-{h}.bin`, where `h` is the first 16 hex
/// chars of the SHA-256 of the object bytes. The key therefore identifies the
/// content: `AlreadyExists` only ever means identical bytes are already stored
/// (a previous run that crashed before its delete), never a different record set.
async fn put(state: &AppState, prefix: String, recs: &[ArchiveRecord]) -> anyhow::Result<()> {
    let bytes = archive::encode(recs);
    let h = hex::encode(&Sha256::digest(&bytes)[..8]);
    let key = format!("{prefix}-{h}.bin");
    blobs::put_once(
        state.store.as_ref(),
        &Path::from(key.as_str()),
        Bytes::from(bytes),
    )
    .await
    .with_context(|| format!("archiving {key}"))?;
    Ok(())
}
