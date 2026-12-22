//! Per-epoch stake snapshots and the registry built from them.

use std::time::Duration;

use anyhow::anyhow;
use sqlx::PgPool;
use tokio_util::sync::CancellationToken;

use crate::{epoch::ChainView, registry, rpc::RpcClient};

/// Snapshot the current epoch if it has not been snapshotted yet.
/// Returns `Some(epoch)` when a snapshot was written.
pub async fn snapshot_current(
    db: &PgPool,
    rpc: &RpcClient,
    chain: &ChainView,
    genesis: &[u8; 32],
) -> anyhow::Result<Option<u64>> {
    let epoch = rpc.get_epoch_info().await?.epoch;
    chain.set_current(epoch);
    let epoch_i = i64::try_from(epoch).map_err(|_| anyhow!("epoch {epoch} exceeds i64::MAX"))?;
    let exists: bool = sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM epochs WHERE epoch = $1)")
        .bind(epoch_i)
        .fetch_one(db)
        .await?;
    if exists {
        metrics::gauge!("afterglow_stake_snapshot_epoch").set(epoch as f64);
        return Ok(None);
    }
    let (stakes, total) = rpc.get_stakes_by_identity().await?;
    if rpc.get_epoch_info().await?.epoch != epoch {
        tracing::warn!(
            epoch,
            "epoch changed during stake fetch; discarding snapshot"
        );
        return Ok(None);
    }
    let total_i = i64::try_from(total).map_err(|_| anyhow!("total stake exceeds i64::MAX"))?;

    let mut ids: Vec<([u8; 32], u64)> = stakes.into_iter().collect();
    ids.sort_unstable_by_key(|(id, _)| *id);

    let mut tx = db.begin().await?;
    sqlx::query("SELECT pg_advisory_xact_lock(1)")
        .execute(&mut *tx)
        .await?;
    let inserted = sqlx::query(
        "INSERT INTO epochs (epoch, total_stake) VALUES ($1, $2) ON CONFLICT DO NOTHING",
    )
    .bind(epoch_i)
    .bind(total_i)
    .execute(&mut *tx)
    .await?
    .rows_affected();
    if inserted == 0 {
        return Ok(None);
    }
    let id_bytes: Vec<Vec<u8>> = ids.iter().map(|(id, _)| id.to_vec()).collect();
    let stake_vals: Vec<i64> = ids
        .iter()
        .map(|(_, s)| i64::try_from(*s).map_err(|_| anyhow!("stake exceeds i64::MAX")))
        .collect::<Result<_, _>>()?;
    sqlx::query(
        "INSERT INTO epoch_stakes (epoch, identity, stake)
         SELECT $1, * FROM UNNEST($2::bytea[], $3::bigint[])",
    )
    .bind(epoch_i)
    .bind(&id_bytes)
    .bind(&stake_vals)
    .execute(&mut *tx)
    .await?;

    let latest: Vec<(Vec<u8>, i64)> = sqlx::query_as(
        "SELECT DISTINCT ON (identity) identity, id FROM registrations
         WHERE identity = ANY($1) ORDER BY identity, id DESC",
    )
    .bind(&id_bytes)
    .fetch_all(&mut *tx)
    .await?;
    // `ids` is sorted by identity bytes; DISTINCT ON output is sorted by the
    // same bytewise bytea order, but sort again so correctness is local.
    let mut by_identity = latest;
    by_identity.sort_unstable();
    for (identity, reg_id) in by_identity {
        let stake = ids
            .binary_search_by(|(id, _)| id.as_slice().cmp(identity.as_slice()))
            .map(|i| ids[i].1)
            .map_err(|_| anyhow!("registered identity missing from stake list"))?;
        if stake == 0 {
            continue;
        }
        registry::append(&mut tx, genesis, epoch, reg_id, stake).await?;
    }
    tx.commit().await?;
    metrics::gauge!("afterglow_stake_snapshot_epoch").set(epoch as f64);
    Ok(Some(epoch))
}

/// Poll for new epochs every `interval` until `shutdown` is cancelled.
/// Errors are logged, never fatal.
pub async fn run_poller(
    db: PgPool,
    rpc: RpcClient,
    chain: std::sync::Arc<ChainView>,
    genesis: [u8; 32],
    interval: Duration,
    shutdown: CancellationToken,
) {
    loop {
        match snapshot_current(&db, &rpc, &chain, &genesis).await {
            Ok(Some(epoch)) => tracing::info!(epoch, "stake snapshot written"),
            Ok(None) => {}
            Err(e) => tracing::error!("stake snapshot failed: {e:#}"),
        }
        tokio::select! {
            _ = shutdown.cancelled() => return,
            _ = tokio::time::sleep(interval) => {}
        }
    }
}
