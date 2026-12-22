//! `POST /v1/attestations`.
//!
//! The caller must present the identity's current API token as a bearer token
//! before any per-item work is done. Every item is then checked against the
//! identity's current ML-DSA key before it is durably enqueued, so a third party
//! cannot store rows under an identity it does not hold the key for. The workers
//! verify again after the rows are committed, as defense in depth.
//!
//! Before verification, items are filtered against what the identity already
//! has stored: a message (slot, block_id, bank_hash) already stored is a
//! duplicate and costs nothing, and a third distinct message for one slot is
//! refused with `too_many_messages`. A second distinct message is kept so the
//! workers see the equivocation.
//!
//! A request with items left to verify then claims the identity's in-flight
//! slot (one such request per identity at a time, else 429
//! `concurrent_request`) and is charged one rate-limit token per item to verify,
//! before waiting for the verifier, whether the items later pass or fail. So a
//! token holder cannot send junk for free, nor race many requests past one
//! bucket check. If the verifier is busy the charge is refunded.

use std::collections::HashMap;
use std::time::{Duration, Instant};

use afterglow_core::api::{AttestationBatch, AttestationBatchResponse, Rejected};
use afterglow_core::crypto::verify_attestation;
use afterglow_core::message::Attestation;
use afterglow_core::token::{parse_bearer, token_sha256};
use axum::{
    Json,
    body::Bytes,
    extract::State,
    http::{HeaderMap, StatusCode, header},
};
use rayon::prelude::*;
use sha2::{Digest, Sha256};

use crate::http::ApiError;
use crate::state::AppState;

/// An item that passed the structural checks.
#[derive(Clone)]
struct Survivor {
    index: usize,
    epoch: u64,
    att: Attestation,
    sig: Vec<u8>,
    sig_sha256: [u8; 32],
}

/// Distinct messages one identity may have stored per slot.
const MAX_MESSAGES_PER_SLOT: usize = 2;

/// A message: (block_id, bank_hash).
type Message = (Vec<u8>, Vec<u8>);

/// Where a message already claimed in a slot came from.
#[derive(Clone, Copy)]
enum Origin {
    /// Stored before this request.
    Stored,
    /// An earlier item of this batch (its index).
    Batch(usize),
}

/// The result of the pre-verification filter.
struct Filtered {
    /// Items to verify, in batch order.
    to_verify: Vec<Survivor>,
    /// Duplicates of messages stored before this request; they count as queued.
    stored_dups: usize,
    /// `(index, first)`: duplicates of an earlier item `first` of this batch,
    /// reported with that item's outcome.
    batch_dups: Vec<(usize, usize)>,
    /// Indices refused with `too_many_messages`.
    too_many: Vec<usize>,
}

/// Drops duplicates and enforces the per-slot message cap before any
/// verification work. The view is only authoritative while the identity's
/// in-flight slot is held: `ingest` runs this once unguarded (so requests with
/// nothing to verify never contend for the slot) and, if anything is left to
/// verify, again under the slot. Since the slot is held until the rows are
/// committed, requests that verify are serialized per identity and each sees
/// every earlier one's rows, so the two-message cap and one row per message
/// hold even for hedged ML-DSA signatures (distinct bytes for the same
/// message), which the table's signature-hash constraint alone would not catch.
async fn filter_known(
    st: &AppState,
    identity: &[u8; 32],
    items: Vec<Survivor>,
) -> Result<Filtered, ApiError> {
    let mut out = Filtered {
        to_verify: Vec::with_capacity(items.len()),
        stored_dups: 0,
        batch_dups: Vec::new(),
        too_many: Vec::new(),
    };
    if items.is_empty() {
        return Ok(out);
    }
    let mut slots: Vec<i64> = items.iter().map(|s| s.att.slot as i64).collect();
    slots.sort_unstable();
    slots.dedup();
    let known: Vec<(i64, Vec<u8>, Vec<u8>)> = sqlx::query_as(
        "SELECT slot, block_id, bank_hash FROM attestations
         WHERE identity = $1 AND slot = ANY($2) GROUP BY slot, block_id, bank_hash",
    )
    .bind(identity.to_vec())
    .bind(&slots)
    .fetch_all(&st.db)
    .await
    .map_err(ApiError::internal)?;
    let mut claimed: HashMap<i64, HashMap<Message, Origin>> = HashMap::new();
    for (slot, block_id, bank_hash) in known {
        claimed
            .entry(slot)
            .or_default()
            .insert((block_id, bank_hash), Origin::Stored);
    }
    for s in items {
        let set = claimed.entry(s.att.slot as i64).or_default();
        let msg: Message = (s.att.block_id.to_vec(), s.att.bank_hash.to_vec());
        match set.get(&msg) {
            Some(Origin::Stored) => out.stored_dups += 1,
            Some(Origin::Batch(first)) => out.batch_dups.push((s.index, *first)),
            None if set.len() >= MAX_MESSAGES_PER_SLOT => out.too_many.push(s.index),
            None => {
                set.insert(msg, Origin::Batch(s.index));
                out.to_verify.push(s);
            }
        }
    }
    Ok(out)
}

pub async fn ingest(
    State(st): State<AppState>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<(StatusCode, Json<AttestationBatchResponse>), ApiError> {
    let batch: AttestationBatch = serde_json::from_slice(&body)
        .map_err(|e| ApiError::bad_request("bad_json", format!("invalid request body: {e}")))?;
    let n = batch.attestations.len();
    if n == 0 {
        return Err(ApiError::bad_request("empty_batch", "batch has no items"));
    }
    if n > st.config.max_batch_items as usize {
        return Err(ApiError::new(
            StatusCode::PAYLOAD_TOO_LARGE,
            "batch_too_large",
            format!("batch exceeds {} items", st.config.max_batch_items),
        ));
    }
    let key = st.keys.current(&batch.identity).ok_or_else(|| {
        metrics::counter!("afterglow_attestations_rejected_total", "reason" => "unregistered")
            .increment(n as u64);
        ApiError::new(
            StatusCode::FORBIDDEN,
            "unregistered",
            "identity is not registered",
        )
    })?;
    let authorized = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(parse_bearer)
        .is_some_and(|raw| token_sha256(&raw) == key.api_token_sha256);
    if !authorized {
        metrics::counter!("afterglow_attestations_rejected_total", "reason" => "unauthorized")
            .increment(n as u64);
        return Err(ApiError::new(
            StatusCode::UNAUTHORIZED,
            "unauthorized",
            "missing or invalid API token",
        ));
    }
    let current = st.chain.current().ok_or_else(|| {
        ApiError::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "not_ready",
            "aggregator has not learned the current epoch yet",
        )
    })?;
    // Refuse before any work if the identity's bucket is empty. The bucket is
    // charged below, before verification, for every item to verify.
    if !st.limiter.has_tokens(&batch.identity, Instant::now()) {
        metrics::counter!("afterglow_attestations_rejected_total", "reason" => "rate_limited")
            .increment(n as u64);
        return Err(ApiError::new(
            StatusCode::TOO_MANY_REQUESTS,
            "rate_limited",
            "rate limit exceeded",
        ));
    }

    // Pass 1: structural checks. Survivors carry their epoch.
    let mut rejected: Vec<Rejected> = Vec::new();
    let mut reject = |index: usize, reason: &str| {
        rejected.push(Rejected {
            index: index as u32,
            reason: reason.to_string(),
        });
    };
    let mut survivors: Vec<Survivor> = Vec::new();
    for (i, wire) in batch.attestations.iter().enumerate() {
        let Ok((att, sig)) = wire.decode() else {
            reject(i, "bad_signature_length");
            continue;
        };
        if i64::try_from(att.slot).is_err() {
            reject(i, "slot_out_of_range");
            continue;
        }
        let epoch = st.chain.clock.epoch_of(att.slot);
        if epoch + 1 < current || epoch > current.saturating_add(1) {
            reject(i, "slot_out_of_range");
            continue;
        }
        let sig_sha256 = Sha256::digest(&sig).into();
        survivors.push(Survivor {
            index: i,
            epoch,
            att,
            sig,
            sig_sha256,
        });
    }

    // Pass 2: stake. For each distinct epoch in the batch, the identity's stake in
    // the latest snapshot at or before that epoch (the epoch's own snapshot if it
    // exists). No such snapshot, or no positive stake in it, means `unstaked`.
    let mut epochs: Vec<i64> = survivors.iter().map(|s| s.epoch as i64).collect();
    epochs.sort_unstable();
    epochs.dedup();
    let rows: Vec<(i64, Option<i64>)> = sqlx::query_as(
        "SELECT u.epoch,
                (SELECT s.stake FROM epoch_stakes s
                 WHERE s.identity = $2
                   AND s.epoch = (SELECT max(e.epoch) FROM epochs e WHERE e.epoch <= u.epoch))
         FROM UNNEST($1::bigint[]) AS u(epoch)",
    )
    .bind(&epochs)
    .bind(batch.identity.to_vec())
    .fetch_all(&st.db)
    .await
    .map_err(ApiError::internal)?;
    let staked: HashMap<i64, bool> = rows
        .into_iter()
        .map(|(e, stake)| (e, stake.is_some_and(|s| s > 0)))
        .collect();
    let mut staked_items = Vec::with_capacity(survivors.len());
    for s in survivors {
        if staked.get(&(s.epoch as i64)).copied().unwrap_or(false) {
            staked_items.push(s);
        } else {
            reject(s.index, "unstaked");
        }
    }

    // Pass 3: drop messages already stored (or repeated in this batch) and
    // refuse a third distinct message per slot, before any verification cost.
    // If anything is left to verify, claim the identity's in-flight slot and
    // filter again under it (see `filter_known`). The slot is held until the
    // response, so the rows below are committed before another request of this
    // identity can filter.
    let pre = filter_known(&st, &batch.identity, staked_items.clone()).await?;
    let (filtered, _in_flight) = if pre.to_verify.is_empty() {
        (pre, None)
    } else {
        let Some(guard) = st.in_flight.try_acquire(batch.identity) else {
            metrics::counter!("afterglow_attestations_rejected_total", "reason" => "concurrent_request")
                .increment(n as u64);
            return Err(ApiError::new(
                StatusCode::TOO_MANY_REQUESTS,
                "concurrent_request",
                "another batch from this identity is being verified",
            ));
        };
        let fresh = filter_known(&st, &batch.identity, staked_items).await?;
        (fresh, Some(guard))
    };
    let Filtered {
        to_verify: staked_items,
        stored_dups,
        batch_dups,
        too_many,
    } = filtered;
    for i in too_many {
        reject(i, "too_many_messages");
    }

    // Pass 4: ML-DSA verification against the identity's current key, on the
    // blocking pool, with at most one batch per CPU in flight. Waiting for a
    // permit is bounded so a saturated verifier sheds load instead of queueing.
    let mut accepted = Vec::with_capacity(staked_items.len());
    // Per-item outcome of verified items, keyed by batch index (`None` = queued).
    let mut outcome: HashMap<usize, Option<&'static str>> = HashMap::new();
    if !staked_items.is_empty() {
        // Charge before verifying: atomic with the balance check, so concurrent
        // requests cannot all pass one check and then all verify.
        let cost = staked_items.len() as u64;
        if !st.limiter.try_charge(&batch.identity, cost, Instant::now()) {
            metrics::counter!("afterglow_attestations_rejected_total", "reason" => "rate_limited")
                .increment(n as u64);
            return Err(ApiError::new(
                StatusCode::TOO_MANY_REQUESTS,
                "rate_limited",
                "rate limit exceeded",
            ));
        }
        let wait = Duration::from_millis(st.config.verify_wait_ms);
        let permit =
            match tokio::time::timeout(wait, st.verify_permits.clone().acquire_owned()).await {
                Ok(p) => p.map_err(ApiError::internal)?,
                Err(_) => {
                    // Nothing was verified; the validator is not at fault.
                    st.limiter.refund(&batch.identity, cost, Instant::now());
                    metrics::counter!("afterglow_attestations_rejected_total", "reason" => "busy")
                        .increment(cost);
                    return Err(ApiError::new(
                        StatusCode::SERVICE_UNAVAILABLE,
                        "busy",
                        "verification capacity exhausted; retry",
                    ));
                }
            };
        let pk = key.public_key.clone();
        let genesis = st.config.genesis_hash;
        let (items, ok) = tokio::task::spawn_blocking(move || {
            let _permit = permit;
            let ok: Vec<bool> = staked_items
                .par_iter()
                .map(|s| verify_attestation(&pk, &s.att, &genesis, &s.sig))
                .collect();
            (staked_items, ok)
        })
        .await
        .map_err(ApiError::internal)?;
        for (s, ok) in items.into_iter().zip(ok) {
            if ok {
                outcome.insert(s.index, None);
                accepted.push(s);
            } else {
                outcome.insert(s.index, Some("bad_signature"));
                reject(s.index, "bad_signature");
            }
        }
    }
    // Same-batch duplicates take the outcome of their first occurrence, which
    // was verified. (Repeats of a stored message are all counted in `stored_dups`.)
    let mut dup_queued = stored_dups;
    for (index, first) in batch_dups {
        match outcome.get(&first).copied().flatten() {
            Some(reason) => reject(index, reason),
            None => dup_queued += 1,
        }
    }
    rejected.sort_by_key(|r| r.index);

    if !accepted.is_empty() {
        let identities = vec![batch.identity.to_vec(); accepted.len()];
        let reg_ids = vec![key.registration_id; accepted.len()];
        let mut slots = Vec::with_capacity(accepted.len());
        let mut ep = Vec::with_capacity(accepted.len());
        let mut block_ids = Vec::with_capacity(accepted.len());
        let mut bank_hashes = Vec::with_capacity(accepted.len());
        let mut sigs = Vec::with_capacity(accepted.len());
        let mut sig_hashes = Vec::with_capacity(accepted.len());
        for s in &accepted {
            slots.push(s.att.slot as i64);
            ep.push(s.epoch as i64);
            block_ids.push(s.att.block_id.to_vec());
            bank_hashes.push(s.att.bank_hash.to_vec());
            sig_hashes.push(s.sig_sha256.to_vec());
            sigs.push(s.sig.clone());
        }
        sqlx::query(
            "INSERT INTO attestations
               (identity, registration_id, slot, epoch, block_id, bank_hash, signature, sig_sha256)
             SELECT * FROM UNNEST($1::bytea[], $2::bigint[], $3::bigint[], $4::bigint[],
                                  $5::bytea[], $6::bytea[], $7::bytea[], $8::bytea[])
             ON CONFLICT DO NOTHING",
        )
        .bind(&identities)
        .bind(&reg_ids)
        .bind(&slots)
        .bind(&ep)
        .bind(&block_ids)
        .bind(&bank_hashes)
        .bind(&sigs)
        .bind(&sig_hashes)
        .execute(&st.db)
        .await
        .map_err(ApiError::internal)?;
    }

    metrics::counter!("afterglow_attestations_enqueued_total").increment(accepted.len() as u64);
    for r in &rejected {
        metrics::counter!("afterglow_attestations_rejected_total", "reason" => r.reason.clone())
            .increment(1);
    }
    Ok((
        StatusCode::ACCEPTED,
        Json(AttestationBatchResponse {
            queued: (accepted.len() + dup_queued) as u32,
            rejected,
        }),
    ))
}
