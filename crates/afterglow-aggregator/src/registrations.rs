//! `POST /v1/registrations`.

use std::time::{SystemTime, UNIX_EPOCH};

use afterglow_core::api::{RegistrationAccepted, RegistrationRequest};
use afterglow_core::registration::{parse, verify_identity_signature};
use axum::{Json, body::Bytes, extract::State, http::StatusCode};
use sqlx::Row;
use std::sync::Arc;

use crate::http::ApiError;
use crate::registry;
use crate::state::AppState;

const MLDSA44_PK_LEN: usize = 1312;

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

pub async fn register(
    State(st): State<AppState>,
    body: Bytes,
) -> Result<Json<RegistrationAccepted>, ApiError> {
    let req: RegistrationRequest = serde_json::from_slice(&body)
        .map_err(|e| ApiError::bad_request("bad_json", format!("invalid request body: {e}")))?;
    if req.mldsa44_public_key.len() != MLDSA44_PK_LEN {
        return Err(ApiError::bad_request(
            "bad_public_key",
            format!("mldsa44_public_key must be {MLDSA44_PK_LEN} bytes"),
        ));
    }
    let reg = parse(&req.message, req.mldsa44_public_key.clone())
        .map_err(|e| ApiError::bad_request("bad_registration", e.to_string()))?;
    let ts = i64::try_from(reg.timestamp)
        .map_err(|_| ApiError::bad_request("bad_registration", "timestamp exceeds i64::MAX"))?;
    if reg.genesis_hash != st.config.genesis_hash {
        return Err(ApiError::bad_request(
            "wrong_genesis",
            "registration is for a different genesis hash",
        ));
    }
    if reg.timestamp > now_secs().saturating_add(st.config.max_clock_skew_secs) {
        return Err(ApiError::bad_request(
            "timestamp_in_future",
            "registration timestamp is too far in the future",
        ));
    }
    if !verify_identity_signature(&req.message, &reg.identity, &req.identity_signature) {
        return Err(ApiError::new(
            StatusCode::UNAUTHORIZED,
            "bad_identity_signature",
            "identity signature does not verify",
        ));
    }

    let mut tx = st.db.begin().await.map_err(ApiError::internal)?;
    sqlx::query("SELECT pg_advisory_xact_lock(1)")
        .execute(&mut *tx)
        .await
        .map_err(ApiError::internal)?;
    let latest = sqlx::query(
        "SELECT id, message, identity_signature, timestamp,
                received_at > now() - make_interval(secs => $2::float8) AS too_recent
         FROM registrations WHERE identity = $1 ORDER BY id DESC LIMIT 1",
    )
    .bind(reg.identity.to_vec())
    .bind(st.config.min_rotation_interval_secs as f64)
    .fetch_optional(&mut *tx)
    .await
    .map_err(ApiError::internal)?;

    let replaced = latest.is_some();
    if let Some(row) = &latest {
        let id: i64 = row.try_get("id").map_err(ApiError::internal)?;
        let message: String = row.try_get("message").map_err(ApiError::internal)?;
        let sig: Vec<u8> = row
            .try_get("identity_signature")
            .map_err(ApiError::internal)?;
        let latest_ts: i64 = row.try_get("timestamp").map_err(ApiError::internal)?;
        let too_recent: bool = row.try_get("too_recent").map_err(ApiError::internal)?;
        if message == req.message && sig == req.identity_signature {
            return Ok(Json(RegistrationAccepted {
                identity: reg.identity,
                registration_id: id,
                replaced: false,
            }));
        }
        if ts <= latest_ts {
            return Err(ApiError::new(
                StatusCode::CONFLICT,
                "stale_registration",
                "timestamp is not newer than the current registration",
            ));
        }
        if too_recent {
            return Err(ApiError::new(
                StatusCode::TOO_MANY_REQUESTS,
                "rotation_too_soon",
                "key rotated too recently",
            ));
        }
    }

    let id: i64 = sqlx::query_scalar(
        "INSERT INTO registrations (identity, mldsa44_public_key, message, identity_signature, timestamp)
         VALUES ($1, $2, $3, $4, $5) RETURNING id",
    )
    .bind(reg.identity.to_vec())
    .bind(&reg.mldsa44_public_key)
    .bind(&req.message)
    .bind(req.identity_signature.to_vec())
    .bind(ts)
    .fetch_one(&mut *tx)
    .await
    .map_err(ApiError::internal)?;

    if let Some(epoch) = st.chain.current() {
        let epoch_i = i64::try_from(epoch).map_err(ApiError::internal)?;
        let stake: Option<i64> =
            sqlx::query_scalar("SELECT stake FROM epoch_stakes WHERE epoch = $1 AND identity = $2")
                .bind(epoch_i)
                .bind(reg.identity.to_vec())
                .fetch_optional(&mut *tx)
                .await
                .map_err(ApiError::internal)?;
        if let Some(stake) = stake.filter(|s| *s > 0) {
            registry::append(
                &mut tx,
                &st.config.genesis_hash,
                epoch,
                id,
                u64::try_from(stake).map_err(ApiError::internal)?,
            )
            .await
            .map_err(ApiError::internal)?;
        }
    }
    tx.commit().await.map_err(ApiError::internal)?;
    metrics::counter!("afterglow_registrations_total").increment(1);

    st.keys.insert(
        reg.identity,
        id,
        Arc::new(reg.mldsa44_public_key),
        reg.api_token_sha256,
    );
    Ok(Json(RegistrationAccepted {
        identity: reg.identity,
        registration_id: id,
        replaced,
    }))
}
