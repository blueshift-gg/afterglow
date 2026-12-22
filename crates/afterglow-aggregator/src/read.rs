//! Read-only HTTP handlers for slots, bundles, validators and epochs.

use std::collections::HashMap;

use afterglow_core::api::{
    BundleJson, BundleRef, FinalizedPage, FinalizedSlot, MessageTally, RegistryEntryJson,
    RegistryResponse, SlotStatusResponse, StakeEntry, StakesResponse, ValidatorInfo,
    ValidatorsResponse,
};
use afterglow_core::bundle::Bundle;
use afterglow_core::registry::registry_root;
use axum::{
    Json,
    body::Body,
    extract::{Path, Query, State},
    http::{HeaderMap, StatusCode, header},
    response::{IntoResponse, Response},
};
use bytes::Bytes;
use object_store::ObjectStoreExt;
use sha2::{Digest, Sha256};

use crate::blobs::bundle_key;
use crate::http::ApiError;
use crate::registry;
use crate::slots::SlotStatus;
use crate::state::AppState;

const DEFAULT_LIMIT: usize = 100;
const MAX_LIMIT: usize = 1000;

fn parse_slot(s: &str) -> Result<u64, ApiError> {
    s.parse()
        .map_err(|_| ApiError::bad_request("bad_slot", "slot must be an unsigned 64-bit integer"))
}

fn parse_epoch(s: &str) -> Result<u64, ApiError> {
    s.parse()
        .map_err(|_| ApiError::bad_request("bad_epoch", "epoch must be an unsigned 64-bit integer"))
}

fn unknown_slot() -> ApiError {
    ApiError::new(StatusCode::NOT_FOUND, "unknown_slot", "unknown slot")
}

fn unknown_epoch() -> ApiError {
    ApiError::new(
        StatusCode::NOT_FOUND,
        "unknown_epoch",
        "no stake snapshot for this epoch",
    )
}

fn to_arr<const N: usize>(v: Vec<u8>, what: &str) -> Result<[u8; N], ApiError> {
    v.try_into()
        .map_err(|_| ApiError::internal(format!("stored {what} has the wrong length")))
}

fn to_u64(v: i64, what: &str) -> Result<u64, ApiError> {
    u64::try_from(v).map_err(|_| ApiError::internal(format!("stored {what} is negative")))
}

type FinalizedRow = (i64, Vec<u8>, Vec<u8>, Vec<u8>);
/// identity, registration id, key, timestamp, invalid signatures
type ValidatorRow = (Vec<u8>, i64, Vec<u8>, i64, i64);

type SlotRow = (i64, i16, Option<String>, Option<Vec<u8>>, Option<i64>);

async fn load_slot(state: &AppState, slot: u64) -> Result<SlotRow, ApiError> {
    let slot_i = i64::try_from(slot).map_err(|_| unknown_slot())?;
    sqlx::query_as(
        "SELECT epoch, status, reason, bundle_sha256, bundle_signed_stake
         FROM slots WHERE slot = $1",
    )
    .bind(slot_i)
    .fetch_optional(&state.db)
    .await
    .map_err(ApiError::internal)?
    .ok_or_else(unknown_slot)
}

fn status_of(v: i16) -> Result<SlotStatus, ApiError> {
    SlotStatus::from_i16(v).ok_or_else(|| ApiError::internal(format!("unknown slot status {v}")))
}

pub async fn slot_status(
    State(state): State<AppState>,
    Path(slot): Path<String>,
) -> Result<Json<SlotStatusResponse>, ApiError> {
    let slot = parse_slot(&slot)?;
    let (epoch, status, reason, sha, signed) = load_slot(&state, slot).await?;
    let status = status_of(status)?;
    let slot_i = slot as i64; // load_slot succeeded, so slot <= i64::MAX

    let total_stake: Option<i64> =
        sqlx::query_scalar("SELECT total_stake FROM epochs WHERE epoch = $1")
            .bind(epoch)
            .fetch_optional(&state.db)
            .await
            .map_err(ApiError::internal)?;
    let rows: Vec<(Vec<u8>, Vec<u8>, i64, i32)> = sqlx::query_as(
        "SELECT block_id, bank_hash, signed_stake, signers FROM slot_messages
         WHERE slot = $1 ORDER BY signed_stake DESC, block_id, bank_hash",
    )
    .bind(slot_i)
    .fetch_all(&state.db)
    .await
    .map_err(ApiError::internal)?;
    let messages = rows
        .into_iter()
        .map(|(b, h, s, n)| {
            Ok(MessageTally {
                block_id: to_arr(b, "block_id")?,
                bank_hash: to_arr(h, "bank_hash")?,
                signed_stake: to_u64(s, "signed_stake")?,
                signers: u32::try_from(n)
                    .map_err(|_| ApiError::internal("stored signers is negative"))?,
            })
        })
        .collect::<Result<Vec<_>, ApiError>>()?;
    let equivocators: Vec<Vec<u8>> =
        sqlx::query_scalar("SELECT identity FROM equivocations WHERE slot = $1 ORDER BY identity")
            .bind(slot_i)
            .fetch_all(&state.db)
            .await
            .map_err(ApiError::internal)?;
    let equivocators = equivocators
        .into_iter()
        .map(|i| to_arr(i, "identity"))
        .collect::<Result<Vec<_>, _>>()?;

    let finalized = status == SlotStatus::Finalized;
    let bundle = match (finalized, sha, signed) {
        (true, Some(sha), Some(signed)) => Some(BundleRef {
            sha256: hex::encode(sha),
            signed_stake: to_u64(signed, "bundle_signed_stake")?,
            path: format!("/v1/slots/{slot}/bundle"),
        }),
        (true, _, _) => return Err(ApiError::internal("finalized slot without bundle metadata")),
        _ => None,
    };
    Ok(Json(SlotStatusResponse {
        slot,
        epoch: to_u64(epoch, "epoch")?,
        status: status.as_str().to_string(),
        reason,
        total_stake: total_stake.map(|t| to_u64(t, "total_stake")).transpose()?,
        threshold_bps: state.config.threshold_bps,
        disputed: finalized && messages.len() > 1,
        messages,
        equivocators,
        bundle,
    }))
}

pub async fn finalized(
    State(state): State<AppState>,
    Query(q): Query<HashMap<String, String>>,
) -> Result<Json<FinalizedPage>, ApiError> {
    let limit = match q.get("limit") {
        None => DEFAULT_LIMIT,
        Some(s) => s
            .parse::<usize>()
            .ok()
            .filter(|l| (1..=MAX_LIMIT).contains(l))
            .ok_or_else(|| {
                ApiError::bad_request("bad_limit", format!("limit must be 1..={MAX_LIMIT}"))
            })?,
    };
    let from = match q.get("from") {
        None => 0,
        Some(s) => s.parse::<u64>().map_err(|_| {
            ApiError::bad_request("bad_from", "from must be an unsigned 64-bit integer")
        })?,
    };
    let Ok(from_i) = i64::try_from(from) else {
        return Ok(Json(FinalizedPage {
            slots: vec![],
            next: None,
        }));
    };
    let rows: Vec<FinalizedRow> = sqlx::query_as(
        "SELECT slot, block_id, bank_hash, bundle_sha256 FROM slots
         WHERE status = 1 AND slot >= $1 ORDER BY slot LIMIT $2",
    )
    .bind(from_i)
    .bind(limit as i64)
    .fetch_all(&state.db)
    .await
    .map_err(ApiError::internal)?;
    let slots = rows
        .into_iter()
        .map(|(slot, b, h, sha)| {
            Ok(FinalizedSlot {
                slot: to_u64(slot, "slot")?,
                block_id: to_arr(b, "block_id")?,
                bank_hash: to_arr(h, "bank_hash")?,
                bundle_sha256: hex::encode(sha),
            })
        })
        .collect::<Result<Vec<_>, ApiError>>()?;
    let next = if slots.len() == limit {
        slots.last().map(|s| s.slot + 1)
    } else {
        None
    };
    Ok(Json(FinalizedPage { slots, next }))
}

pub async fn bundle(
    State(state): State<AppState>,
    Path(slot): Path<String>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let slot = parse_slot(&slot)?;
    let not_finalized = || {
        ApiError::new(
            StatusCode::NOT_FOUND,
            "not_finalized",
            "slot has no finalized bundle",
        )
    };
    let (_, status, reason, sha, _) = match load_slot(&state, slot).await {
        Ok(r) => r,
        Err(e) if e.code == "unknown_slot" => return Err(not_finalized()),
        Err(e) => return Err(e),
    };
    match status_of(status)? {
        SlotStatus::Finalized => {}
        SlotStatus::Conflicting => {
            return Err(ApiError::new(
                StatusCode::CONFLICT,
                "conflicting",
                format!(
                    "slot has conflicting attestations: {}",
                    reason.as_deref().unwrap_or("unknown")
                ),
            ));
        }
        _ => return Err(not_finalized()),
    }
    let sha: [u8; 32] = to_arr(
        sha.ok_or_else(|| ApiError::internal("finalized slot without bundle metadata"))?,
        "bundle_sha256",
    )?;
    // Not uploaded yet (or the store holds other bytes at its address): the
    // outbox row is the bundle. Otherwise the object at its content address.
    let queued: Option<Vec<u8>> =
        sqlx::query_scalar("SELECT bytes FROM bundle_outbox WHERE slot = $1 AND sha256 = $2")
            .bind(slot as i64) // load_slot succeeded, so slot <= i64::MAX
            .bind(sha.to_vec())
            .fetch_optional(&state.db)
            .await
            .map_err(ApiError::internal)?;
    let bytes = match queued {
        Some(b) if Sha256::digest(&b).as_slice() == sha => Bytes::from(b),
        Some(_) => {
            // Logged by ApiError::internal.
            return Err(ApiError::internal(format!(
                "outbox bundle for slot {slot} does not match its bundle_sha256"
            )));
        }
        None => state
            .store
            .get(&bundle_key(slot, &sha))
            .await
            .map_err(|e| ApiError::internal(format!("bundle object for slot {slot}: {e}")))?
            .bytes()
            .await
            .map_err(|e| ApiError::internal(format!("bundle object for slot {slot}: {e}")))?,
    };

    let wants_json = headers
        .get_all(header::ACCEPT)
        .iter()
        .any(|v| v.to_str().is_ok_and(|s| s.contains("application/json")));
    // The representation depends on Accept, so caches must key on it. A slot's
    // bundle can be rebuilt (a bundled signer equivocated), so caches revalidate;
    // the binary's ETag is its sha256, the content address consumers pin.
    if wants_json {
        let b = Bundle::decode(&bytes)
            .map_err(|e| ApiError::internal(format!("stored bundle for slot {slot}: {e}")))?;
        return Ok((
            [
                (header::VARY, "Accept"),
                (header::CACHE_CONTROL, "no-cache"),
            ],
            Json(BundleJson::from(&b)),
        )
            .into_response());
    }
    Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, "application/octet-stream")
        .header(header::VARY, "Accept")
        .header(header::CACHE_CONTROL, "no-cache")
        .header(header::ETAG, format!("\"{}\"", hex::encode(sha)))
        .body(Body::from(bytes))
        .map_err(ApiError::internal)
}

pub async fn validators(
    State(state): State<AppState>,
) -> Result<Json<ValidatorsResponse>, ApiError> {
    let rows: Vec<ValidatorRow> = sqlx::query_as(
        "SELECT DISTINCT ON (r.identity) r.identity, r.id, r.mldsa44_public_key, r.timestamp,
                COALESCE(v.invalid_signatures, 0)
         FROM registrations r LEFT JOIN validator_stats v ON v.identity = r.identity
         ORDER BY r.identity, r.id DESC",
    )
    .fetch_all(&state.db)
    .await
    .map_err(ApiError::internal)?;
    let validators = rows
        .into_iter()
        .map(|(identity, id, pk, ts, bad)| {
            Ok(ValidatorInfo {
                identity: to_arr(identity, "identity")?,
                registration_id: id,
                mldsa44_public_key: pk,
                timestamp: to_u64(ts, "timestamp")?,
                invalid_signatures: to_u64(bad, "invalid_signatures")?,
            })
        })
        .collect::<Result<Vec<_>, ApiError>>()?;
    Ok(Json(ValidatorsResponse { validators }))
}

/// The epoch's `total_stake`, or 404 when there is no snapshot.
async fn epoch_total(state: &AppState, epoch: u64) -> Result<(i64, u64), ApiError> {
    let epoch_i = i64::try_from(epoch).map_err(|_| unknown_epoch())?;
    let total: i64 = sqlx::query_scalar("SELECT total_stake FROM epochs WHERE epoch = $1")
        .bind(epoch_i)
        .fetch_optional(&state.db)
        .await
        .map_err(ApiError::internal)?
        .ok_or_else(unknown_epoch)?;
    Ok((epoch_i, to_u64(total, "total_stake")?))
}

pub async fn stakes(
    State(state): State<AppState>,
    Path(epoch): Path<String>,
) -> Result<Json<StakesResponse>, ApiError> {
    let epoch = parse_epoch(&epoch)?;
    let (epoch_i, total_stake) = epoch_total(&state, epoch).await?;
    let rows: Vec<(Vec<u8>, i64)> = sqlx::query_as(
        "SELECT identity, stake FROM epoch_stakes WHERE epoch = $1 ORDER BY identity",
    )
    .bind(epoch_i)
    .fetch_all(&state.db)
    .await
    .map_err(ApiError::internal)?;
    let stakes = rows
        .into_iter()
        .map(|(i, s)| {
            Ok(StakeEntry {
                identity: to_arr(i, "identity")?,
                stake: to_u64(s, "stake")?,
            })
        })
        .collect::<Result<Vec<_>, ApiError>>()?;
    Ok(Json(StakesResponse {
        epoch,
        total_stake,
        stakes,
    }))
}

pub async fn registry_of(
    State(state): State<AppState>,
    Path(epoch): Path<String>,
) -> Result<Json<RegistryResponse>, ApiError> {
    let epoch = parse_epoch(&epoch)?;
    epoch_total(&state, epoch).await?;
    // Entries and hash come from the same read, so they always agree.
    let entries = registry::load_with_hashes(&state.db, epoch)
        .await
        .map_err(ApiError::internal)?;
    let hash = match entries.last() {
        Some((_, _, h)) => *h,
        None => registry_root(&state.config.genesis_hash, epoch),
    };
    Ok(Json(RegistryResponse {
        epoch,
        genesis_hash: state.config.genesis_hash,
        hash,
        entries: entries
            .iter()
            .map(|(e, _, _)| RegistryEntryJson::from_entry(e))
            .collect(),
    }))
}
