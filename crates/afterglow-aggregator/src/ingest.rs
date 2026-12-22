//! `POST /v1/attestations`.
//!
//! Durable enqueue only: no ML-DSA work happens here. Verification is done by
//! the workers after the rows are committed.

use std::collections::HashMap;
use std::time::Instant;

use afterglow_core::api::{AttestationBatch, AttestationBatchResponse, Rejected};
use axum::{Json, body::Bytes, extract::State, http::StatusCode};
use sha2::{Digest, Sha256};

use crate::http::ApiError;
use crate::state::AppState;

pub async fn ingest(
    State(st): State<AppState>,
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
    let current = st.chain.current().ok_or_else(|| {
        ApiError::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "not_ready",
            "aggregator has not learned the current epoch yet",
        )
    })?;
    // n <= max_batch_items (u32), so this cannot truncate.
    if !st
        .limiter
        .try_take(&batch.identity, n as u32, Instant::now())
    {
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
    let mut survivors: Vec<(usize, u64, u64, Vec<u8>)> = Vec::new(); // (index, slot, epoch, sig)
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
        survivors.push((i, att.slot, epoch, sig));
    }

    // Pass 2: stake. One query for every distinct epoch in the batch.
    // Value: the identity's stake in that epoch, if a snapshot exists.
    let mut epochs: Vec<i64> = survivors.iter().map(|s| s.2 as i64).collect();
    epochs.sort_unstable();
    epochs.dedup();
    let rows: Vec<(i64, Option<i64>)> = sqlx::query_as(
        "SELECT e.epoch, s.stake FROM epochs e
         LEFT JOIN epoch_stakes s ON s.epoch = e.epoch AND s.identity = $2
         WHERE e.epoch = ANY($1)",
    )
    .bind(&epochs)
    .bind(batch.identity.to_vec())
    .fetch_all(&st.db)
    .await
    .map_err(ApiError::internal)?;
    let snapshots: HashMap<i64, Option<i64>> = rows.into_iter().collect();

    let mut accepted = Vec::with_capacity(survivors.len());
    for s in survivors {
        match snapshots.get(&(s.2 as i64)) {
            Some(stake) if stake.unwrap_or(0) <= 0 => reject(s.0, "unstaked"),
            _ => accepted.push(s),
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
        for (i, slot, epoch, sig) in &accepted {
            let w = &batch.attestations[*i];
            slots.push(*slot as i64);
            ep.push(*epoch as i64);
            block_ids.push(w.block_id.to_vec());
            bank_hashes.push(w.bank_hash.to_vec());
            sig_hashes.push(Sha256::digest(sig).to_vec());
            sigs.push(sig.clone());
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
