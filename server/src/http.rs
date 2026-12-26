//! HTTP routes.
//!
//! `POST /v1/attestations` answers 202 (stored), 409 (already stored), 400
//! (malformed), 422 (invalid), 404 (vote not staked / not registered), 503
//! (no stake set for the epoch yet, or RPC down: retry), 429 (rate limited).
//! Errors are `{"code": "<Reject>", "message": "..."}`.

use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::Ordering::Relaxed;
use std::sync::Arc;
use std::time::Instant;

use afterglow_core::api::{AttestationPost, LatestResponse};
use axum::body::Bytes;
use axum::extract::{ConnectInfo, DefaultBodyLimit, FromRequestParts, Path, State as AxState};
use axum::http::request::Parts;
use axum::http::{header, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::Serialize;

use crate::chain::Chain;
use crate::ingest::{self, Reject};
use crate::ratelimit::ip_key;
use crate::state::State;

/// Attestation bodies are ~1.7 KB of JSON.
pub const BODY_LIMIT: usize = 16 * 1024;

pub struct App<C> {
    pub state: State,
    pub chain: C,
}

#[derive(Serialize)]
struct ErrorBody {
    code: &'static str,
    message: String,
}

fn error(status: StatusCode, code: &'static str, message: impl Into<String>) -> Response {
    let body = ErrorBody {
        code,
        message: message.into(),
    };
    (status, Json(body)).into_response()
}

impl Reject {
    pub fn status(self) -> StatusCode {
        match self {
            Reject::BadEncoding | Reject::SlotMismatch => StatusCode::BAD_REQUEST,
            Reject::WrongGenesis
            | Reject::TooOld
            | Reject::TooNew
            | Reject::NotNewerThanLatest
            | Reject::BadSignature
            | Reject::TooManyCandidates => StatusCode::UNPROCESSABLE_ENTITY,
            Reject::NotStaked | Reject::NotRegistered => StatusCode::NOT_FOUND,
            Reject::NoStakeSet | Reject::ChainUnavailable | Reject::KeyChanged => {
                StatusCode::SERVICE_UNAVAILABLE
            }
            Reject::RateLimited => StatusCode::TOO_MANY_REQUESTS,
        }
    }

    fn message(self) -> &'static str {
        match self {
            Reject::BadEncoding => {
                "expected base58 vote, 126-byte Afterglow v1 message and 666-byte signature, hex"
            }
            Reject::WrongGenesis => "message is for another cluster",
            Reject::SlotMismatch => "message slot differs from `slot`",
            Reject::TooOld => "slot is more than 640 slots behind the tip",
            Reject::TooNew => "slot is more than 640 slots ahead of the tip",
            Reject::NotNewerThanLatest => "slot is not after the onchain Latest",
            Reject::NoStakeSet => "no stake set for this epoch yet; retry later",
            Reject::NotStaked => "vote account is not in the epoch's stake set",
            Reject::NotRegistered => "vote account has no registered Falcon key",
            Reject::BadSignature => "signature does not verify against the registered Falcon key",
            Reject::TooManyCandidates => {
                "vote already signed 2 other candidates in this 64-slot window"
            }
            Reject::RateLimited => "rate limited; retry later",
            Reject::ChainUnavailable => "RPC unavailable; retry later",
            Reject::KeyChanged => "the vote's Falcon key changed during the check; retry",
        }
    }
}

impl IntoResponse for Reject {
    fn into_response(self) -> Response {
        error(self.status(), self.code(), self.message())
    }
}

/// The peer IP, if the server was started with connect info.
pub struct ClientIp(Option<IpAddr>);

impl<S: Send + Sync> FromRequestParts<S> for ClientIp {
    type Rejection = std::convert::Infallible;

    async fn from_request_parts(parts: &mut Parts, _: &S) -> Result<Self, Self::Rejection> {
        Ok(ClientIp(
            parts
                .extensions
                .get::<ConnectInfo<SocketAddr>>()
                .map(|c| c.0.ip()),
        ))
    }
}

#[derive(Serialize)]
struct AcceptedBody {
    signed_stake: u64,
    total_stake: u64,
}

async fn post_attestation<C: Chain>(
    AxState(app): AxState<Arc<App<C>>>,
    ClientIp(ip): ClientIp,
    body: Bytes,
) -> Response {
    if let Some(ip) = ip {
        if !app.state.ip_limiter.try_take(&ip_key(ip), Instant::now()) {
            app.state.metrics.reject(Reject::RateLimited);
            return Reject::RateLimited.into_response();
        }
    }
    let Ok(post) = serde_json::from_slice::<AttestationPost>(&body) else {
        app.state.metrics.reject(Reject::BadEncoding);
        return Reject::BadEncoding.into_response();
    };
    match ingest::accept(&app.state, &app.chain, post).await {
        Ok(a) if a.duplicate => error(
            StatusCode::CONFLICT,
            "Duplicate",
            "this vote already signed this checkpoint",
        ),
        Ok(a) => (
            StatusCode::ACCEPTED,
            Json(AcceptedBody {
                signed_stake: a.signed_stake,
                total_stake: a.total_stake,
            }),
        )
            .into_response(),
        Err(r) => r.into_response(),
    }
}

async fn get_latest<C: Chain>(AxState(app): AxState<Arc<App<C>>>) -> Response {
    match app.state.tip(&app.chain).await {
        Ok(t) => match t.latest {
            Some(l) => Json(LatestResponse {
                slot: l.slot,
                quorum: l.quorum.to_string(),
                message_hash: hex::encode(l.message_hash),
            })
            .into_response(),
            None => error(
                StatusCode::NOT_FOUND,
                "NoLatest",
                "Latest is not initialized",
            ),
        },
        Err(e) => {
            tracing::warn!("rpc: {e:#}");
            Reject::ChainUnavailable.into_response()
        }
    }
}

async fn get_checkpoint<C: Chain>(
    AxState(app): AxState<Arc<App<C>>>,
    Path(slot): Path<u64>,
) -> Response {
    match app.state.checkpoint(slot) {
        Some(s) => Json(s).into_response(),
        None => error(
            StatusCode::NOT_FOUND,
            "UnknownCheckpoint",
            "no candidate for this slot",
        ),
    }
}

async fn metrics<C: Chain>(AxState(app): AxState<Arc<App<C>>>) -> Response {
    let n = app.state.lock().candidates.len() as u64;
    app.state.metrics.candidates.store(n, Relaxed);
    (
        [(header::CONTENT_TYPE, "text/plain; version=0.0.4")],
        app.state.metrics.render(),
    )
        .into_response()
}

pub fn router<C: Chain>(app: Arc<App<C>>) -> Router {
    Router::new()
        .route("/health", get(|| async { "ok" }))
        .route("/metrics", get(metrics::<C>))
        .route("/v1/attestations", post(post_attestation::<C>))
        .route("/v1/latest", get(get_latest::<C>))
        .route("/v1/checkpoints/{slot}", get(get_checkpoint::<C>))
        .layer(DefaultBodyLimit::max(BODY_LIMIT))
        .with_state(app)
}
