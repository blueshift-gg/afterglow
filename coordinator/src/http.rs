//! HTTP routes.
//!
//! `POST /v1/attestations` answers 202 (stored) and 409 (already stored),
//! both with an `AttestationAccepted` body carrying the process's `boot_id`
//! and the lock hint, or 400
//! (malformed), 422 (invalid), 404 (vote not staked / not registered), 503
//! (no stake set for the epoch yet, or RPC down: retry), 429 (rate limited).
//! Errors are `{"code": "<Reject>", "message": "..."}`.
//!
//! `POST /v1/registrations` (`SignedRegistration`) and `POST /v1/key-actions`
//! (`KeyActionPost`) submit the transaction on the validator's behalf and
//! answer 202 `{"signature", "confirmed"}`, 400 (malformed), 404 (not in the
//! current stake set / not registered), 409 (already registered), 422 (the
//! program would reject it: bad signature or hints, bad key, key state, too
//! early; or it did reject the transaction), 429 (rate
//! limited, or this vote already had a submission this epoch), 503 (RPC
//! down, no stake set yet, or no payer configured).
//!
//! `GET /v1/boot` answers 200 `{"boot_id"}` (from memory: no RPC), so
//! sidecars can notice a restart between their posts.
//!
//! `GET /openapi.json` is the OpenAPI document and `/docs` a Swagger UI over it
//! (see [`crate::openapi`]).
//!
//! `GET /health` answers 200, or 503 with a plain-text reason when RPC showed
//! no new slot for `slot_stale_after` (60 s) or the payer's balance is under
//! `low_balance_lamports`.

use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::Ordering::Relaxed;
use std::sync::Arc;
use std::time::Instant;

use afterglow_core::api::{
    AttestationAccepted, AttestationPost, BootId, KeyActionPost, LatestResponse, SignedRegistration,
};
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
use crate::submit::{self, PaidReject, Submitted};
use crate::tx::Payer;

/// Attestation bodies are ~1.7 KB of JSON.
pub const BODY_LIMIT: usize = 16 * 1024;

pub struct App<C> {
    pub state: State,
    pub chain: C,
    /// Pays for finalization and paid submissions; `None` serves ingest only.
    pub payer: Option<Payer>,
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
            // The coordinator's RPC node may only be behind: sidecars retry 425.
            Reject::TooNew | Reject::NotYetClosed => StatusCode::TOO_EARLY,
            Reject::WrongGenesis
            | Reject::TooOld
            | Reject::NotNewerThanLatest
            | Reject::BadSignature
            | Reject::TooManyCandidates
            | Reject::NotACheckpoint => StatusCode::UNPROCESSABLE_ENTITY,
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
                "expected base58 vote, Afterglow v2 message and 666-byte signature, hex"
            }
            Reject::WrongGenesis => "message is for another cluster",
            Reject::SlotMismatch => "message slot differs from `slot`",
            Reject::TooOld => "slot is more than 448 slots behind the tip",
            Reject::TooNew => {
                "slot is more than 64 slots ahead of the tip this coordinator sees; retry"
            }
            Reject::NotNewerThanLatest => "slot is not after the onchain Latest",
            Reject::NoStakeSet => "no stake set for this epoch yet; retry later",
            Reject::NotStaked => "vote account is not in the epoch's stake set",
            Reject::NotRegistered => "vote account has no Falcon key eligible at this checkpoint",
            Reject::BadSignature => "signature does not verify against the registered Falcon key",
            Reject::TooManyCandidates => {
                "vote already signed 2 other candidates in this window of the cadence"
            }
            Reject::NotACheckpoint => {
                "slot is not the last block of its window on this coordinator's cadence \
                 (GET /v1/cadence)"
            }
            Reject::NotYetClosed => {
                "the block closing this slot's window is not finalized here yet; retry"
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

/// The client IP, if the coordinator was started with connect info: the TCP
/// peer, or, when the peer is a trusted proxy, the right-most untrusted
/// `X-Forwarded-For` address (see [`crate::proxy`]).
pub struct ClientIp(Option<IpAddr>);

impl<C: Send + Sync> FromRequestParts<Arc<App<C>>> for ClientIp {
    type Rejection = std::convert::Infallible;

    async fn from_request_parts(
        parts: &mut Parts,
        app: &Arc<App<C>>,
    ) -> Result<Self, Self::Rejection> {
        let Some(peer) = parts
            .extensions
            .get::<ConnectInfo<SocketAddr>>()
            .map(|c| c.0.ip())
        else {
            return Ok(ClientIp(None));
        };
        let xff = parts
            .headers
            .get_all("x-forwarded-for")
            .iter()
            .filter_map(|v| v.to_str().ok());
        Ok(ClientIp(Some(
            app.state.trusted_proxies().client_ip(peer, xff),
        )))
    }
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
        Ok(a) => {
            // 409 carries the same body, so a re-posting sidecar still learns
            // the boot id and the lock hint.
            let status = if a.duplicate {
                StatusCode::CONFLICT
            } else {
                StatusCode::ACCEPTED
            };
            let body = AttestationAccepted {
                signed_stake: a.signed_stake,
                total_stake: a.total_stake,
                boot_id: app.state.boot_id().to_owned(),
                lock_recommended: a.lock_recommended,
            };
            (status, Json(body)).into_response()
        }
        Err(r) => r.into_response(),
    }
}

impl PaidReject {
    pub fn status(self) -> StatusCode {
        match self {
            PaidReject::BadEncoding => StatusCode::BAD_REQUEST,
            PaidReject::NotStaked | PaidReject::NotRegistered => StatusCode::NOT_FOUND,
            PaidReject::AlreadyRegistered => StatusCode::CONFLICT,
            PaidReject::BadSignature
            | PaidReject::BadFalconKey
            | PaidReject::NoBlsKey
            | PaidReject::RecoveryDisabled
            | PaidReject::NoPending
            | PaidReject::PendingMismatch
            | PaidReject::TooEarly
            | PaidReject::TransactionFailed => StatusCode::UNPROCESSABLE_ENTITY,
            PaidReject::RateLimited | PaidReject::EpochLimit => StatusCode::TOO_MANY_REQUESTS,
            PaidReject::NoStakeSet | PaidReject::ChainUnavailable | PaidReject::NoPayer => {
                StatusCode::SERVICE_UNAVAILABLE
            }
        }
    }

    fn message(self) -> &'static str {
        match self {
            PaidReject::BadEncoding => "malformed body",
            PaidReject::NotStaked => "vote account is not in the current stake set",
            PaidReject::NotRegistered => "vote account has no registered Falcon key",
            PaidReject::AlreadyRegistered => "vote account already has a Falcon key",
            PaidReject::BadSignature => {
                "signature (or BLS hints) would not verify against the vote's key"
            }
            PaidReject::BadFalconKey => "not a valid Falcon-512 public key",
            PaidReject::NoBlsKey => "vote account has no BLS key",
            PaidReject::RecoveryDisabled => "BLS recovery is disabled for this vote",
            PaidReject::NoPending => "no re-registration is pending",
            PaidReject::PendingMismatch => "key differs from the pending re-registration",
            PaidReject::TooEarly => "too early: a re-registration finishes after two full epochs, and a pending one is replaced from the next epoch",
            PaidReject::TransactionFailed => "the program rejected the transaction",
            PaidReject::RateLimited => "rate limited; retry later",
            PaidReject::EpochLimit => {
                "this vote already had a registration or key action this epoch"
            }
            PaidReject::NoStakeSet => "no stake set for the current epoch yet; retry later",
            PaidReject::ChainUnavailable => "RPC unavailable; retry later",
            PaidReject::NoPayer => "this coordinator does not submit transactions",
        }
    }
}

impl IntoResponse for PaidReject {
    fn into_response(self) -> Response {
        error(self.status(), self.code(), self.message())
    }
}

#[derive(Serialize)]
struct SubmittedBody {
    signature: String,
    confirmed: bool,
}

fn submitted(r: Result<Submitted, PaidReject>) -> Response {
    match r {
        Ok(s) => (
            StatusCode::ACCEPTED,
            Json(SubmittedBody {
                signature: s.signature.to_string(),
                confirmed: s.confirmed,
            }),
        )
            .into_response(),
        Err(e) => e.into_response(),
    }
}

/// The per-IP gate and JSON body of a paid endpoint.
fn paid_body<C, T: serde::de::DeserializeOwned>(
    app: &App<C>,
    ip: Option<IpAddr>,
    body: &[u8],
) -> Result<T, PaidReject> {
    if let Some(ip) = ip {
        if !app
            .state
            .paid_ip_limiter
            .try_take(&ip_key(ip), Instant::now())
        {
            return Err(PaidReject::RateLimited);
        }
    }
    serde_json::from_slice(body).map_err(|_| PaidReject::BadEncoding)
}

async fn post_registration<C: Chain>(
    AxState(app): AxState<Arc<App<C>>>,
    ClientIp(ip): ClientIp,
    body: Bytes,
) -> Response {
    let reg: SignedRegistration = match paid_body(&app, ip, &body) {
        Ok(r) => r,
        Err(e) => return e.into_response(),
    };
    submitted(submit::register(&app.state, &app.chain, app.payer.as_ref(), reg).await)
}

async fn post_key_action<C: Chain>(
    AxState(app): AxState<Arc<App<C>>>,
    ClientIp(ip): ClientIp,
    body: Bytes,
) -> Response {
    let post: KeyActionPost = match paid_body(&app, ip, &body) {
        Ok(p) => p,
        Err(e) => return e.into_response(),
    };
    submitted(submit::key_action(&app.state, &app.chain, app.payer.as_ref(), post).await)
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

/// 503 when RPC showed no new slot for `slot_stale_after`, or the payer's
/// balance was never read or is under `low_balance_lamports`; the body says
/// which.
async fn health<C: Chain>(AxState(app): AxState<Arc<App<C>>>) -> Response {
    let unhealthy =
        |reason: String| (StatusCode::SERVICE_UNAVAILABLE, reason + "\n").into_response();
    if let Err(e) = app.state.tip(&app.chain).await {
        tracing::warn!("health: rpc: {e:#}");
    }
    let stale_after = app.state.cfg().slot_stale_after;
    match app.state.slot_age() {
        None => return unhealthy("no slot from RPC yet".into()),
        Some(age) if age >= stale_after => {
            return unhealthy(format!("no new slot from RPC for {}s", age.as_secs()))
        }
        Some(_) => {}
    }
    if let Some(payer) = &app.payer {
        // Once read, a failed read is left to the slot check: RPC that stays
        // down goes red there.
        match app.state.payer_balance(&app.chain, &payer.pubkey()).await {
            None => return unhealthy("payer balance not read yet".into()),
            Some(b) => {
                let low = app.state.cfg().low_balance_lamports;
                if b < low {
                    return unhealthy(format!("payer balance {b} lamports is below {low}"));
                }
            }
        }
    }
    "ok\n".into_response()
}

/// The process's boot id. Touches no RPC and takes no lock.
async fn get_boot<C: Chain>(AxState(app): AxState<Arc<App<C>>>) -> Json<BootId> {
    Json(BootId {
        boot_id: app.state.boot_id().to_owned(),
    })
}

/// The configured cadence, from memory: no RPC, no lock.
async fn get_cadence<C: Chain>(
    AxState(app): AxState<Arc<App<C>>>,
) -> Json<afterglow_core::Cadence> {
    Json(app.state.cadence())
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

/// Serves `router` on `listener` until `shutdown` resolves, then stops
/// accepting and gives the requests in flight at most `grace` to finish.
/// `/v1/stream` responses never finish on their own, so without the bound
/// one subscriber would keep the process alive after SIGTERM.
pub async fn serve_until(
    listener: tokio::net::TcpListener,
    router: Router,
    shutdown: impl std::future::Future<Output = ()>,
    grace: std::time::Duration,
) -> std::io::Result<()> {
    use std::future::IntoFuture;
    let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
    let server = axum::serve(
        listener,
        router.into_make_service_with_connect_info::<SocketAddr>(),
    )
    .with_graceful_shutdown(async {
        let _ = stopped.await;
    })
    .into_future();
    tokio::pin!(server);
    tokio::select! {
        r = &mut server => return r,
        _ = shutdown => {}
    }
    let _ = stop.send(());
    match tokio::time::timeout(grace, server).await {
        Ok(r) => r,
        Err(_) => {
            tracing::info!("stopping with connections still open (/v1/stream)");
            Ok(())
        }
    }
}

/// Every route of [`router`] as `(method, path)`: the one list the router
/// is built from and the OpenAPI document is checked against.
pub const ROUTES: [(&str, &str); 10] = [
    ("get", "/health"),
    ("get", "/metrics"),
    ("post", "/v1/attestations"),
    ("post", "/v1/registrations"),
    ("post", "/v1/key-actions"),
    ("get", "/v1/latest"),
    ("get", "/v1/boot"),
    ("get", "/v1/cadence"),
    ("get", "/v1/checkpoints/{slot}"),
    ("get", "/v1/stream"),
];

fn handler<C: Chain>(method: &str, path: &str) -> axum::routing::MethodRouter<Arc<App<C>>> {
    match (method, path) {
        ("get", "/health") => get(health::<C>),
        ("get", "/metrics") => get(metrics::<C>),
        ("post", "/v1/attestations") => post(post_attestation::<C>),
        ("post", "/v1/registrations") => post(post_registration::<C>),
        ("post", "/v1/key-actions") => post(post_key_action::<C>),
        ("get", "/v1/latest") => get(get_latest::<C>),
        ("get", "/v1/boot") => get(get_boot::<C>),
        ("get", "/v1/cadence") => get(get_cadence::<C>),
        ("get", "/v1/checkpoints/{slot}") => get(get_checkpoint::<C>),
        ("get", "/v1/stream") => get(crate::stream::stream::<C>),
        _ => unreachable!("ROUTES lists {method} {path} without a handler"),
    }
}

/// The coordinator's routes, plus `GET /openapi.json` and the Swagger UI at
/// `/docs` (see [`crate::openapi`]).
pub fn router<C: Chain>(app: Arc<App<C>>) -> Router {
    // Every route must go through `ROUTES`: axum cannot list a router's
    // routes, so a route added here directly would be missing from the
    // OpenAPI document and from the test that checks it.
    ROUTES
        .iter()
        .fold(Router::new(), |r, (m, p)| r.route(p, handler::<C>(m, p)))
        .layer(DefaultBodyLimit::max(BODY_LIMIT))
        .with_state(app)
        .merge(crate::openapi::docs_router())
}
