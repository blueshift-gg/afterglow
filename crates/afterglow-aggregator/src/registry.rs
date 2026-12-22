//! Per-epoch registry stored in Postgres, chained with `afterglow_core::registry`.

use afterglow_core::registry::{RegistryEntry, chain, registry_root};
use anyhow::{Context, anyhow};
use sqlx::{PgConnection, PgPool, Row};

fn to_i64(v: u64, what: &str) -> anyhow::Result<i64> {
    i64::try_from(v).map_err(|_| anyhow!("{what} {v} exceeds i64::MAX"))
}

/// Append the registration to `epoch`'s registry and return its index.
/// The caller must hold `pg_advisory_xact_lock(1)` in this transaction.
pub async fn append(
    tx: &mut PgConnection,
    genesis: &[u8; 32],
    epoch: u64,
    registration_id: i64,
    stake: u64,
) -> anyhow::Result<u32> {
    let epoch_i = to_i64(epoch, "epoch")?;
    let stake_i = to_i64(stake, "stake")?;
    let idx: i64 = sqlx::query_scalar("SELECT count(*) FROM registry_entries WHERE epoch = $1")
        .bind(epoch_i)
        .fetch_one(&mut *tx)
        .await?;
    let index = u32::try_from(idx).context("registry index overflow")?;
    let prev: [u8; 32] = if index == 0 {
        registry_root(genesis, epoch)
    } else {
        let h: Vec<u8> = sqlx::query_scalar(
            "SELECT hash_after FROM registry_entries WHERE epoch = $1 AND idx = $2",
        )
        .bind(epoch_i)
        .bind(i64::from(index - 1))
        .fetch_one(&mut *tx)
        .await?;
        h.try_into()
            .map_err(|_| anyhow!("stored hash_after is not 32 bytes"))?
    };
    let row = sqlx::query(
        "SELECT identity, mldsa44_public_key, message, identity_signature
         FROM registrations WHERE id = $1",
    )
    .bind(registration_id)
    .fetch_one(&mut *tx)
    .await
    .with_context(|| format!("loading registration {registration_id}"))?;
    let entry = entry_from_row(index, stake, &row)?;
    let hash = chain(&prev, &entry);
    sqlx::query(
        "INSERT INTO registry_entries (epoch, idx, registration_id, stake, hash_after)
         VALUES ($1, $2, $3, $4, $5)",
    )
    .bind(epoch_i)
    .bind(i32::try_from(index)?)
    .bind(registration_id)
    .bind(stake_i)
    .bind(hash.to_vec())
    .execute(&mut *tx)
    .await?;
    Ok(index)
}

fn entry_from_row(
    index: u32,
    stake: u64,
    row: &sqlx::postgres::PgRow,
) -> anyhow::Result<RegistryEntry> {
    let identity: Vec<u8> = row.try_get("identity")?;
    let sig: Vec<u8> = row.try_get("identity_signature")?;
    Ok(RegistryEntry {
        index,
        identity: identity
            .try_into()
            .map_err(|_| anyhow!("identity is not 32 bytes"))?,
        stake,
        mldsa44_public_key: row.try_get("mldsa44_public_key")?,
        registration_message: row.try_get("message")?,
        identity_signature: sig
            .try_into()
            .map_err(|_| anyhow!("identity_signature is not 64 bytes"))?,
    })
}

/// All entries of `epoch` ordered by index, with their registration ids.
pub async fn load(db: &PgPool, epoch: u64) -> anyhow::Result<Vec<(RegistryEntry, i64)>> {
    Ok(load_with_hashes(db, epoch)
        .await?
        .into_iter()
        .map(|(e, id, _)| (e, id))
        .collect())
}

/// Like [`load`], plus each entry's `hash_after`, all from one query. The last
/// entry's `hash_after` is the registry hash.
pub async fn load_with_hashes(
    db: &PgPool,
    epoch: u64,
) -> anyhow::Result<Vec<(RegistryEntry, i64, [u8; 32])>> {
    let rows = sqlx::query(
        "SELECT e.idx, e.registration_id, e.stake, e.hash_after, r.identity,
                r.mldsa44_public_key, r.message, r.identity_signature
         FROM registry_entries e JOIN registrations r ON r.id = e.registration_id
         WHERE e.epoch = $1 ORDER BY e.idx",
    )
    .bind(to_i64(epoch, "epoch")?)
    .fetch_all(db)
    .await?;
    rows.iter()
        .map(|row| {
            let idx: i32 = row.try_get("idx")?;
            let stake: i64 = row.try_get("stake")?;
            let e = entry_from_row(u32::try_from(idx)?, u64::try_from(stake)?, row)?;
            let hash: Vec<u8> = row.try_get("hash_after")?;
            let hash = hash
                .try_into()
                .map_err(|_| anyhow!("stored hash_after is not 32 bytes"))?;
            Ok((e, row.try_get("registration_id")?, hash))
        })
        .collect()
}

/// `(idx, stake)` of a registration in `epoch`'s registry, if present.
pub async fn lookup(
    tx: &mut PgConnection,
    epoch: u64,
    registration_id: i64,
) -> anyhow::Result<Option<(u32, u64)>> {
    let row: Option<(i32, i64)> = sqlx::query_as(
        "SELECT idx, stake FROM registry_entries WHERE epoch = $1 AND registration_id = $2",
    )
    .bind(to_i64(epoch, "epoch")?)
    .bind(registration_id)
    .fetch_optional(&mut *tx)
    .await?;
    row.map(|(i, s)| Ok((u32::try_from(i)?, u64::try_from(s)?)))
        .transpose()
}
