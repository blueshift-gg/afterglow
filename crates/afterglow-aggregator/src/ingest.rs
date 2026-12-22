//! `POST /v1/attestations`.
//!
//! The caller must present the identity's current API token as a bearer token
//! before any per-item work is done. Every item is then checked against the
//! identity's current ML-DSA key before it is durably enqueued, so a third party
//! cannot store rows under an identity it does not hold the key for. The workers
//! verify again after the rows are committed, as defense in depth.
//!
//! The rate limiter charges one token per item that reaches ML-DSA verification,
//! whether it passes or fails, so a token holder cannot send junk for free.

use std::collections::HashMap;
use std::time::Instant;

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
struct Survivor {
    index: usize,
    epoch: u64,
    att: Attestation,
    sig: Vec<u8>,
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
    // charged below for every item that reaches ML-DSA verification.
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
        survivors.push(Survivor {
            index: i,
            epoch,
            att,
            sig,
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

    // Pass 3: ML-DSA verification against the identity's current key, on the
    // blocking pool, with at most one batch per CPU in flight.
    let mut accepted = Vec::with_capacity(staked_items.len());
    if !staked_items.is_empty() {
        let permit = st
            .verify_permits
            .clone()
            .acquire_owned()
            .await
            .map_err(ApiError::internal)?;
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
        st.limiter
            .charge(&batch.identity, items.len() as u64, Instant::now());
        for (s, ok) in items.into_iter().zip(ok) {
            if ok {
                accepted.push(s);
            } else {
                reject(s.index, "bad_signature");
            }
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
            sig_hashes.push(Sha256::digest(&s.sig).to_vec());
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
            queued: accepted.len() as u32,
            rejected,
        }),
    ))
}
