//! Verification worker: claims pending attestations, verifies them with ML-DSA-44,
//! tallies each slot and freezes a bundle when a slot reaches the threshold.
//! Every pass that brings new rows for a slot re-evaluates it, so an
//! equivocator found later can rebuild a finalized slot's bundle without it or
//! resolve a conflict it caused. Bundle objects are content-addressed and never
//! rewritten.
//!
//! Everything from claim to commit happens in one transaction. Slots are processed
//! in ascending order so concurrent workers lock `slots` rows in the same order.

use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;
use std::time::Duration;

use afterglow_core::bundle::Bundle;
use afterglow_core::crypto::verify_attestation;
use afterglow_core::message::Attestation;
use anyhow::{Context, anyhow, bail};
use bytes::Bytes;
use rayon::prelude::*;
use sha2::{Digest, Sha256};
use sqlx::{PgConnection, Row};
use tokio_util::sync::CancellationToken;

use crate::blobs::{self, PutOutcome};
use crate::slots::{
    Current, Decision, EQUIVOCATION_AFTER_FINALIZATION, Message, SlotStatus, Tally, Vote, decide,
    tally,
};
use crate::state::AppState;

const IDLE: Duration = Duration::from_millis(200);
const BACKOFF: Duration = Duration::from_secs(1);
const GAUGE_EVERY: Duration = Duration::from_secs(10);

/// Loop `run_once` until `shutdown` is cancelled.
pub async fn run(state: AppState, shutdown: CancellationToken) {
    loop {
        if shutdown.is_cancelled() {
            return;
        }
        let result = run_once(&state).await;
        let pause = match result {
            Ok(0) => Some(IDLE),
            Ok(_) => None,
            Err(e) => {
                tracing::error!(error = %format!("{e:#}"), "verification worker failed");
                Some(BACKOFF)
            }
        };
        if let Some(d) = pause {
            tokio::select! {
                _ = shutdown.cancelled() => return,
                _ = tokio::time::sleep(d) => {}
            }
        }
    }
}

/// Refresh `afterglow_pending_rows` every [`GAUGE_EVERY`] until `shutdown` is
/// cancelled. One task per process, so the `count(*)` runs once per interval
/// rather than on every worker pass.
pub async fn run_pending_gauge(state: AppState, shutdown: CancellationToken) {
    loop {
        update_pending_gauge(&state).await;
        tokio::select! {
            _ = shutdown.cancelled() => return,
            _ = tokio::time::sleep(GAUGE_EVERY) => {}
        }
    }
}

async fn update_pending_gauge(state: &AppState) {
    match sqlx::query_scalar::<_, i64>("SELECT count(*) FROM attestations WHERE state = 0")
        .fetch_one(&state.db)
        .await
    {
        Ok(n) => metrics::gauge!("afterglow_pending_rows").set(n as f64),
        Err(e) => tracing::warn!(error = %e, "counting pending rows failed"),
    }
}

/// What a slot's processing changed, counted only after the transaction commits.
#[derive(Default)]
struct SlotOutcome {
    finalized: bool,
    conflicting: bool,
}

struct Claimed {
    id: i64,
    identity: [u8; 32],
    registration_id: i64,
    slot: u64,
    epoch: u64,
    block_id: [u8; 32],
    bank_hash: [u8; 32],
    signature: Vec<u8>,
}

fn arr32(v: Vec<u8>, what: &str) -> anyhow::Result<[u8; 32]> {
    v.try_into()
        .map_err(|_| anyhow!("stored {what} is not 32 bytes"))
}

fn to_u64(v: i64, what: &str) -> anyhow::Result<u64> {
    u64::try_from(v).map_err(|_| anyhow!("stored {what} {v} is negative"))
}

fn to_i64(v: u64, what: &str) -> anyhow::Result<i64> {
    i64::try_from(v).map_err(|_| anyhow!("{what} {v} exceeds i64::MAX"))
}

/// Process one claim of pending rows. Returns how many rows were handled.
pub async fn run_once(state: &AppState) -> anyhow::Result<usize> {
    let mut tx = state.db.begin().await?;
    let rows = claim(&mut tx, state).await?;
    if rows.is_empty() {
        return Ok(0);
    }
    let handled = rows.len();
    let (valid, invalid) = verify(&mut tx, state, rows).await?;
    let (n_valid, n_invalid) = (valid.len() as u64, invalid.len() as u64);
    record_invalid(&mut tx, invalid).await?;

    let mut by_slot: BTreeMap<u64, Vec<Claimed>> = BTreeMap::new();
    for r in valid {
        by_slot.entry(r.slot).or_default().push(r);
    }
    let (mut finalized, mut conflicting) = (0u64, 0u64);
    for (slot, rows) in by_slot {
        let o = process_slot(&mut tx, state, slot, &rows)
            .await
            .with_context(|| format!("processing slot {slot}"))?;
        finalized += u64::from(o.finalized);
        conflicting += u64::from(o.conflicting);
    }
    tx.commit().await?;
    metrics::counter!("afterglow_signatures_valid_total").increment(n_valid);
    metrics::counter!("afterglow_signatures_invalid_total").increment(n_invalid);
    metrics::counter!("afterglow_slots_finalized_total").increment(finalized);
    metrics::counter!("afterglow_slots_conflicting_total").increment(conflicting);
    Ok(handled)
}

async fn claim(tx: &mut PgConnection, state: &AppState) -> anyhow::Result<Vec<Claimed>> {
    const CLAIM_WITH_CURRENT: &str =
        "SELECT id, identity, registration_id, slot, epoch, block_id, bank_hash, signature
         FROM attestations
         WHERE state = 0 AND (epoch IN (SELECT epoch FROM epochs) OR epoch < $1)
         ORDER BY id LIMIT $2 FOR UPDATE SKIP LOCKED";
    const CLAIM_SNAPSHOT_ONLY: &str =
        "SELECT id, identity, registration_id, slot, epoch, block_id, bank_hash, signature
         FROM attestations
         WHERE state = 0 AND epoch IN (SELECT epoch FROM epochs)
         ORDER BY id LIMIT $1 FOR UPDATE SKIP LOCKED";
    let limit = i64::from(state.config.claim_batch);
    let rows = match state.chain.current() {
        Some(current) => {
            sqlx::query(CLAIM_WITH_CURRENT)
                .bind(to_i64(current, "current epoch")?)
                .bind(limit)
                .fetch_all(&mut *tx)
                .await?
        }
        None => {
            sqlx::query(CLAIM_SNAPSHOT_ONLY)
                .bind(limit)
                .fetch_all(&mut *tx)
                .await?
        }
    };
    rows.iter()
        .map(|r| {
            Ok(Claimed {
                id: r.try_get("id")?,
                identity: arr32(r.try_get("identity")?, "identity")?,
                registration_id: r.try_get("registration_id")?,
                slot: to_u64(r.try_get("slot")?, "slot")?,
                epoch: to_u64(r.try_get("epoch")?, "epoch")?,
                block_id: arr32(r.try_get("block_id")?, "block_id")?,
                bank_hash: arr32(r.try_get("bank_hash")?, "bank_hash")?,
                signature: r.try_get("signature")?,
            })
        })
        .collect()
}

/// Split rows into (valid, invalid) by ML-DSA-44 verification on the blocking pool.
///
/// A registration missing from the in-process cache (e.g. written by another
/// instance during an overlapping deploy) is loaded from Postgres. Only a
/// registration id that does not exist at all makes its rows invalid.
async fn verify(
    tx: &mut PgConnection,
    state: &AppState,
    rows: Vec<Claimed>,
) -> anyhow::Result<(Vec<Claimed>, Vec<Claimed>)> {
    let mut missing: Vec<i64> = rows
        .iter()
        .map(|r| r.registration_id)
        .filter(|id| state.keys.key_for(*id).is_none())
        .collect();
    missing.sort_unstable();
    missing.dedup();
    if !missing.is_empty() {
        let loaded: Vec<(i64, Vec<u8>)> =
            sqlx::query_as("SELECT id, mldsa44_public_key FROM registrations WHERE id = ANY($1)")
                .bind(&missing)
                .fetch_all(&mut *tx)
                .await?;
        for (id, pk) in loaded {
            tracing::info!(registration_id = id, "loaded key missing from cache");
            state.keys.insert_by_id(id, Arc::new(pk));
        }
    }
    let keys: Vec<Option<Arc<Vec<u8>>>> = rows
        .iter()
        .map(|r| {
            let k = state.keys.key_for(r.registration_id);
            if k.is_none() {
                tracing::warn!(
                    id = r.id,
                    registration_id = r.registration_id,
                    "registration does not exist; treating attestation as invalid"
                );
            }
            k
        })
        .collect();
    let genesis = state.config.genesis_hash;
    let (rows, ok) = tokio::task::spawn_blocking(move || {
        let ok: Vec<bool> = rows
            .par_iter()
            .zip(keys.par_iter())
            .map(|(r, k)| {
                k.as_ref().is_some_and(|pk| {
                    let a = Attestation {
                        slot: r.slot,
                        block_id: r.block_id,
                        bank_hash: r.bank_hash,
                    };
                    verify_attestation(pk, &a, &genesis, &r.signature)
                })
            })
            .collect();
        (rows, ok)
    })
    .await
    .context("verification task panicked")?;
    let (valid, invalid): (Vec<_>, Vec<_>) = rows.into_iter().zip(ok).partition(|(_, ok)| *ok);
    Ok((
        valid.into_iter().map(|(r, _)| r).collect(),
        invalid.into_iter().map(|(r, _)| r).collect(),
    ))
}

/// Delete invalid rows and count them against their identity.
async fn record_invalid(tx: &mut PgConnection, mut invalid: Vec<Claimed>) -> anyhow::Result<()> {
    if invalid.is_empty() {
        return Ok(());
    }
    // Stable lock order on validator_stats across workers.
    invalid.sort_by_key(|r| (r.identity, r.id));
    let ids: Vec<i64> = invalid.iter().map(|r| r.id).collect();
    sqlx::query("DELETE FROM attestations WHERE id = ANY($1)")
        .bind(&ids)
        .execute(&mut *tx)
        .await?;
    for r in &invalid {
        tracing::warn!(id = r.id, slot = r.slot, "invalid attestation signature");
        sqlx::query(
            "INSERT INTO validator_stats (identity, invalid_signatures, last_invalid_slot)
             VALUES ($1, 1, $2)
             ON CONFLICT (identity) DO UPDATE
               SET invalid_signatures = validator_stats.invalid_signatures + 1,
                   last_invalid_slot = EXCLUDED.last_invalid_slot",
        )
        .bind(r.identity.to_vec())
        .bind(to_i64(r.slot, "slot")?)
        .execute(&mut *tx)
        .await?;
    }
    Ok(())
}

async fn process_slot(
    tx: &mut PgConnection,
    state: &AppState,
    slot: u64,
    rows: &[Claimed],
) -> anyhow::Result<SlotOutcome> {
    let slot_i = to_i64(slot, "slot")?;
    let epoch = rows[0].epoch;
    let epoch_i = to_i64(epoch, "epoch")?;
    sqlx::query(
        "INSERT INTO slots (slot, epoch, status) VALUES ($1, $2, 0) ON CONFLICT (slot) DO NOTHING",
    )
    .bind(slot_i)
    .bind(epoch_i)
    .execute(&mut *tx)
    .await?;
    let stored: StoredSlot = sqlx::query_as(
        "SELECT status, reason, block_id, bank_hash FROM slots WHERE slot = $1 FOR UPDATE",
    )
    .bind(slot_i)
    .fetch_one(&mut *tx)
    .await?;
    let (status, reason, frozen_block, frozen_bank) = stored;
    let status =
        SlotStatus::from_i16(status).ok_or_else(|| anyhow!("unknown slot status {status}"))?;
    let frozen = match (frozen_block, frozen_bank) {
        (Some(b), Some(h)) => Some((arr32(b, "block_id")?, arr32(h, "bank_hash")?)),
        _ => None,
    };

    let total: Option<i64> = sqlx::query_scalar("SELECT total_stake FROM epochs WHERE epoch = $1")
        .bind(epoch_i)
        .fetch_optional(&mut *tx)
        .await?;
    let ids: Vec<i64> = rows.iter().map(|r| r.id).collect();
    let Some(total) = total else {
        sqlx::query("UPDATE attestations SET state = 1 WHERE id = ANY($1)")
            .bind(&ids)
            .execute(&mut *tx)
            .await?;
        if status == SlotStatus::Pending {
            set_status(tx, slot_i, SlotStatus::NoStakeSnapshot, None).await?;
        }
        return Ok(SlotOutcome::default());
    };
    let total = to_u64(total, "total_stake")?;

    // One query for every registration in this slot's rows.
    let mut reg_ids: Vec<i64> = rows.iter().map(|r| r.registration_id).collect();
    reg_ids.sort_unstable();
    reg_ids.dedup();
    let index_of: HashMap<i64, i32> = sqlx::query_as(
        "SELECT registration_id, idx FROM registry_entries
         WHERE epoch = $1 AND registration_id = ANY($2)",
    )
    .bind(epoch_i)
    .bind(&reg_ids)
    .fetch_all(&mut *tx)
    .await?
    .into_iter()
    .collect();
    let indices: Vec<Option<i32>> = rows
        .iter()
        .map(|r| index_of.get(&r.registration_id).copied())
        .collect();
    sqlx::query(
        "UPDATE attestations a SET state = 1, signer_index = u.idx
         FROM UNNEST($1::bigint[], $2::int[]) AS u(id, idx) WHERE a.id = u.id",
    )
    .bind(&ids)
    .bind(&indices)
    .execute(&mut *tx)
    .await?;

    let votes = load_votes(tx, slot_i).await?;
    // Equivocations already recorded for the slot keep counting even if one of
    // the identity's messages is no longer among the rows.
    let known: Vec<Vec<u8>> =
        sqlx::query_scalar("SELECT identity FROM equivocations WHERE slot = $1")
            .bind(slot_i)
            .fetch_all(&mut *tx)
            .await?;
    let known = known
        .into_iter()
        .map(|id| arr32(id, "identity"))
        .collect::<anyhow::Result<Vec<_>>>()?;
    let (tallies, equivocators) = tally(&votes, &known);
    write_tallies(tx, slot_i, &tallies, &equivocators).await?;

    let bundle_tainted = status == SlotStatus::Finalized
        && bundle_has_equivocator(tx, slot_i, &equivocators).await?;
    let cur = Current {
        status,
        reason: reason.as_deref(),
        frozen,
        bundle_tainted,
    };
    let mut outcome = SlotOutcome::default();
    match decide(
        &cur,
        &tallies,
        total,
        state.config.threshold_bps,
        state.config.conflict_threshold_bps,
    ) {
        Decision::Stay => {}
        Decision::Conflict { reason } => {
            tracing::warn!(slot, reason, "slot is conflicting");
            set_status(tx, slot_i, SlotStatus::Conflicting, Some(reason)).await?;
            outcome.conflicting = status != SlotStatus::Conflicting;
        }
        Decision::Freeze { message } => {
            let t = tallies
                .iter()
                .find(|t| t.message == message)
                .ok_or_else(|| anyhow!("frozen message has no tally"))?;
            // A Freeze from Finalized replaces a tainted bundle: if it cannot be
            // stored, stop serving the old one rather than fail the whole pass.
            let rebuild = status == SlotStatus::Finalized;
            if freeze(tx, state, slot, epoch, total, t, &equivocators, rebuild).await? {
                match status {
                    SlotStatus::Finalized => {
                        tracing::info!(slot, "bundle rebuilt without equivocators");
                    }
                    SlotStatus::Conflicting => {
                        tracing::info!(slot, from = reason.as_deref(), "slot re-evaluated");
                    }
                    _ => {}
                }
                outcome.finalized = status != SlotStatus::Finalized;
            } else if rebuild {
                // The tainted bundle could not be replaced: stop serving it.
                // The next pass for the slot tries again (top == frozen).
                set_status(
                    tx,
                    slot_i,
                    SlotStatus::Conflicting,
                    Some(EQUIVOCATION_AFTER_FINALIZATION),
                )
                .await?;
                outcome.conflicting = true;
            }
        }
        Decision::Unfreeze => {
            tracing::info!(slot, from = reason.as_deref(), "slot re-evaluated");
            unfreeze(tx, slot_i).await?;
        }
    }
    Ok(outcome)
}

/// (status, reason, block_id, bank_hash)
type StoredSlot = (i16, Option<String>, Option<Vec<u8>>, Option<Vec<u8>>);

/// Whether a signer of the slot's current bundle (`in_bundle` rows) is in
/// `equivocators`.
async fn bundle_has_equivocator(
    tx: &mut PgConnection,
    slot: i64,
    equivocators: &[[u8; 32]],
) -> anyhow::Result<bool> {
    if equivocators.is_empty() {
        return Ok(false);
    }
    let ids: Vec<Vec<u8>> = equivocators.iter().map(|id| id.to_vec()).collect();
    let tainted: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM attestations
                        WHERE slot = $1 AND in_bundle AND identity = ANY($2))",
    )
    .bind(slot)
    .bind(&ids)
    .fetch_one(&mut *tx)
    .await?;
    Ok(tainted)
}

/// Back to pending: no frozen message, no bundle, no bundled rows.
async fn unfreeze(tx: &mut PgConnection, slot: i64) -> anyhow::Result<()> {
    sqlx::query(
        "UPDATE slots SET status = 0, reason = NULL, block_id = NULL, bank_hash = NULL,
                bundle_sha256 = NULL, bundle_signed_stake = NULL, frozen_at = NULL,
                updated_at = now()
         WHERE slot = $1",
    )
    .bind(slot)
    .execute(&mut *tx)
    .await?;
    clear_in_bundle(tx, slot).await
}

async fn clear_in_bundle(tx: &mut PgConnection, slot: i64) -> anyhow::Result<()> {
    sqlx::query("UPDATE attestations SET in_bundle = false WHERE slot = $1 AND in_bundle")
        .bind(slot)
        .execute(&mut *tx)
        .await?;
    Ok(())
}

async fn set_status(
    tx: &mut PgConnection,
    slot: i64,
    status: SlotStatus,
    reason: Option<&str>,
) -> anyhow::Result<()> {
    sqlx::query("UPDATE slots SET status = $2, reason = $3, updated_at = now() WHERE slot = $1")
        .bind(slot)
        .bind(status.as_i16())
        .bind(reason)
        .execute(&mut *tx)
        .await?;
    Ok(())
}

/// (identity, block_id, bank_hash, registry stake)
type VoteRow = (Vec<u8>, Vec<u8>, Vec<u8>, Option<i64>);

/// Every valid row of the slot (including earlier batches) as a vote.
async fn load_votes(tx: &mut PgConnection, slot: i64) -> anyhow::Result<Vec<Vote>> {
    let rows: Vec<VoteRow> = sqlx::query_as(
        "SELECT a.identity, a.block_id, a.bank_hash, e.stake
         FROM attestations a
         LEFT JOIN registry_entries e ON e.epoch = a.epoch AND e.idx = a.signer_index
         WHERE a.slot = $1 AND a.state = 1",
    )
    .bind(slot)
    .fetch_all(&mut *tx)
    .await?;
    rows.into_iter()
        .map(|(id, b, h, stake)| {
            Ok(Vote {
                identity: arr32(id, "identity")?,
                message: (arr32(b, "block_id")?, arr32(h, "bank_hash")?),
                stake: to_u64(stake.unwrap_or(0), "stake")?,
            })
        })
        .collect()
}

async fn write_tallies(
    tx: &mut PgConnection,
    slot: i64,
    tallies: &[Tally],
    equivocators: &[[u8; 32]],
) -> anyhow::Result<()> {
    sqlx::query("DELETE FROM slot_messages WHERE slot = $1")
        .bind(slot)
        .execute(&mut *tx)
        .await?;
    for t in tallies {
        sqlx::query(
            "INSERT INTO slot_messages (slot, block_id, bank_hash, signed_stake, signers)
             VALUES ($1, $2, $3, $4, $5)",
        )
        .bind(slot)
        .bind(t.message.0.to_vec())
        .bind(t.message.1.to_vec())
        .bind(to_i64(t.signed_stake, "signed_stake")?)
        .bind(i32::try_from(t.signers).unwrap_or(i32::MAX))
        .execute(&mut *tx)
        .await?;
    }
    for id in equivocators {
        sqlx::query(
            "INSERT INTO equivocations (slot, identity) VALUES ($1, $2) ON CONFLICT DO NOTHING",
        )
        .bind(slot)
        .bind(id.to_vec())
        .execute(&mut *tx)
        .await?;
    }
    Ok(())
}

/// Build and store a fresh bundle for `t.message`, then mark the slot finalized
/// with it and flag exactly its signers `in_bundle`. The object key is the
/// bundle's sha256, so an existing object at that key holds the same bytes
/// (e.g. written by a run that crashed before committing) and is adopted.
/// Returns whether the slot is now finalized with the new bundle. With
/// `fail_closed`, an object-store error is logged and returns false instead of
/// failing the pass.
#[allow(clippy::too_many_arguments)]
async fn freeze(
    tx: &mut PgConnection,
    state: &AppState,
    slot: u64,
    epoch: u64,
    total: u64,
    t: &Tally,
    equivocators: &[[u8; 32]],
    fail_closed: bool,
) -> anyhow::Result<bool> {
    let frozen = build_bundle(tx, state, slot, epoch, total, t, equivocators).await?;
    let bytes = Bytes::from(frozen.encode());
    let sha: [u8; 32] = Sha256::digest(&bytes).into();
    let key = blobs::bundle_key(slot, &sha);
    let put = match blobs::put_once(state.store.as_ref(), &key, bytes.clone()).await {
        Ok(put) => put,
        Err(e) if fail_closed => {
            tracing::error!(slot, error = %format!("{e:#}"), "storing rebuilt bundle failed");
            return Ok(false);
        }
        Err(e) => return Err(e),
    };
    match put {
        PutOutcome::Created => {}
        PutOutcome::AlreadyExists(existing) if existing == bytes => {
            tracing::info!(slot, "adopting existing bundle object");
        }
        PutOutcome::AlreadyExists(_) => {
            tracing::error!(
                slot,
                %key,
                "existing bundle object does not match its content address; not freezing"
            );
            return Ok(false);
        }
    }

    let slot_i = to_i64(slot, "slot")?;
    let (block_id, bank_hash) = t.message;
    sqlx::query(
        "UPDATE slots SET status = 1, reason = NULL, block_id = $2, bank_hash = $3,
                bundle_sha256 = $4, bundle_signed_stake = $5, frozen_at = now(), updated_at = now()
         WHERE slot = $1",
    )
    .bind(slot_i)
    .bind(block_id.to_vec())
    .bind(bank_hash.to_vec())
    .bind(sha.to_vec())
    .bind(to_i64(frozen.signed_stake, "signed_stake")?)
    .execute(&mut *tx)
    .await?;

    clear_in_bundle(tx, slot_i).await?;

    let idx: Vec<i32> = frozen
        .signers
        .iter()
        .map(|(i, _)| i32::try_from(*i))
        .collect::<Result<_, _>>()?;
    let sigs: Vec<Vec<u8>> = frozen.signers.iter().map(|(_, s)| s.clone()).collect();
    sqlx::query(
        "UPDATE attestations a SET in_bundle = true
         FROM UNNEST($4::int[], $5::bytea[]) AS u(idx, sig)
         WHERE a.slot = $1 AND a.state = 1 AND a.block_id = $2 AND a.bank_hash = $3
           AND a.signer_index = u.idx AND a.signature = u.sig",
    )
    .bind(slot_i)
    .bind(block_id.to_vec())
    .bind(bank_hash.to_vec())
    .bind(&idx)
    .bind(&sigs)
    .execute(&mut *tx)
    .await?;
    tracing::info!(slot, signed_stake = frozen.signed_stake, "slot finalized");
    Ok(true)
}

async fn build_bundle(
    tx: &mut PgConnection,
    state: &AppState,
    slot: u64,
    epoch: u64,
    total: u64,
    t: &Tally,
    equivocators: &[[u8; 32]],
) -> anyhow::Result<Bundle> {
    let epoch_i = to_i64(epoch, "epoch")?;
    let len: i64 = sqlx::query_scalar("SELECT count(*) FROM registry_entries WHERE epoch = $1")
        .bind(epoch_i)
        .fetch_one(&mut *tx)
        .await?;
    if len == 0 {
        bail!("epoch {epoch} has an empty registry");
    }
    // `idx` is bound as i64 on purpose: registry::append prepares this exact SQL
    // text with an i64, and the connection's statement cache is keyed by text.
    let registry_hash: Vec<u8> =
        sqlx::query_scalar("SELECT hash_after FROM registry_entries WHERE epoch = $1 AND idx = $2")
            .bind(epoch_i)
            .bind(len - 1)
            .fetch_one(&mut *tx)
            .await?;

    let message: Message = t.message;
    // One row per identity, lowest id wins.
    let rows: Vec<(Vec<u8>, i32, Vec<u8>)> = sqlx::query_as(
        "SELECT DISTINCT ON (identity) identity, signer_index, signature
         FROM attestations
         WHERE slot = $1 AND state = 1 AND block_id = $2 AND bank_hash = $3
           AND signer_index IS NOT NULL
         ORDER BY identity, id",
    )
    .bind(to_i64(slot, "slot")?)
    .bind(message.0.to_vec())
    .bind(message.1.to_vec())
    .fetch_all(&mut *tx)
    .await?;
    let mut signers = Vec::with_capacity(rows.len());
    for (identity, idx, sig) in rows {
        if equivocators
            .binary_search(&arr32(identity, "identity")?)
            .is_ok()
        {
            continue;
        }
        signers.push((u32::try_from(idx)?, sig));
    }
    signers.sort_by_key(|(i, _)| *i);

    Ok(Bundle {
        genesis_hash: state.config.genesis_hash,
        epoch,
        attestation: Attestation {
            slot,
            block_id: message.0,
            bank_hash: message.1,
        },
        threshold_bps: state.config.threshold_bps,
        total_stake: total,
        signed_stake: t.signed_stake,
        registry_len: u32::try_from(len)?,
        registry_hash: arr32(registry_hash, "hash_after")?,
        signers,
    })
}
