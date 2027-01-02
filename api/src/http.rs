//! HTTP routes. JSON in snake_case; vote accounts, quorums and transaction
//! signatures base58; hashes hex. Errors are `{"code", "message"}`.
//!
//! What each route serves, and where it comes from, is written up in
//! [`crate::openapi`] (served at `/docs`). Requests read what the indexer
//! stored (derived values included) and do bounded work: at most
//! [`MAX_LIMIT`] checkpoints, and for one checkpoint only its signers'
//! key history.

use std::collections::HashMap;
use std::str::FromStr;
use std::sync::atomic::Ordering::Relaxed;
use std::sync::Arc;

use afterglow_core::api::CheckpointState;
use axum::extract::rejection::{PathRejection, QueryRejection};
use axum::extract::{Path, Query, State};
use axum::http::{header, HeaderValue, Method, StatusCode};
use axum::response::{IntoResponse, Redirect, Response};
use axum::routing::get;
use axum::{Json, Router};
use serde::{Deserialize, Serialize};
use solana_pubkey::Pubkey;
use tower_http::cors::{AllowOrigin, CorsLayer};
use utoipa::ToSchema;

use crate::indexer::{Health, SharedKeys};
use crate::keys::falcon_key_address;
use crate::locked::{derive, Derived};
use crate::store::{CheckpointRow, StakeSetRow, Store};
use crate::stream::Hub;

/// `/health` is red when the indexer last reached the chain's tip longer
/// ago than this.
pub const MAX_INDEX_LAG_SECS: u64 = 300;
pub const DEFAULT_LIMIT: u32 = 50;
pub const MAX_LIMIT: u32 = 100;
/// Checkpoints a validator's detail lists.
pub const RECENT: u32 = 50;

pub struct App {
    pub store: Arc<dyn Store>,
    pub keys: SharedKeys,
    pub health: Arc<Health>,
    pub hub: Arc<Hub>,
}

impl App {
    pub fn new(
        store: Arc<dyn Store>,
        keys: SharedKeys,
        health: Arc<Health>,
        hub: Arc<Hub>,
    ) -> Self {
        Self {
            store,
            keys,
            health,
            hub,
        }
    }
}

// ------------------------------------------------------------------ views

/// `GET /v1/summary`.
#[derive(Debug, Serialize, Deserialize, ToSchema)]
#[schema(examples(json!({
    "registered_stake": 7200000, "locked_stake": 4100000, "total_stake": 10000000,
    "registered_stake_pct": 72.0, "locked_stake_pct": 41.0,
    "registered_validators": 412, "locked_validators": 230, "total_validators": 980, "epoch": 812,
    "latest_finalized_slot": 351936, "latest_final_offchain_slot": 352000, "latest_pq_final_slot": 351872
})))]
pub struct Summary {
    /// Stake in the current epoch's set whose vote account has a Falcon key.
    pub registered_stake: u64,
    /// Stake in the current epoch's set whose Falcon key is locked now.
    pub locked_stake: u64,
    /// The current epoch's total stake.
    pub total_stake: u64,
    /// `registered_stake` as a percentage of `total_stake` (0–100, four
    /// decimals); `null` while the total is unknown.
    pub registered_stake_pct: Option<f64>,
    /// `locked_stake` as a percentage of `total_stake`.
    pub locked_stake_pct: Option<f64>,
    /// Vote accounts with a Falcon key, staked or not.
    pub registered_validators: u64,
    /// Of those, the ones whose key is locked now.
    pub locked_validators: u64,
    /// Vote accounts in the current epoch's stake set.
    pub total_validators: u64,
    /// The epoch of the newest stake set; `null` before the first.
    pub epoch: Option<u64>,
    /// Newest checkpoint the program finalized.
    pub latest_finalized_slot: Option<u64>,
    /// Newest checkpoint the coordinator saw reach 60% offchain.
    pub latest_final_offchain_slot: Option<u64>,
    /// Newest finalized checkpoint whose locked stake alone reached 60%.
    pub latest_pq_final_slot: Option<u64>,
}

/// One registered vote account.
#[derive(Clone, Debug, Serialize, Deserialize, ToSchema)]
#[schema(examples(json!({
    "vote": "7Np41oeYqPefeNQEHSv1UDhYrehxin3NStELsSKCT4K2",
    "falcon_key_hash": "3f2a9c0de1b84a77c5d6e7f8091a2b3c4d5e6f708192a3b4c5d6e7f8091a2b3c",
    "registered_slot": 340001, "bls_recovery": true, "pending_reregister_epoch": null,
    "counter": 1, "stake": 1200000, "stake_pct": 1.2, "last_signed_slot": 351936, "locked": false
})))]
pub struct Validator {
    pub vote: String,
    /// sha256 of the stored (prepared) Falcon key, hex.
    pub falcon_key_hash: String,
    pub registered_slot: u64,
    pub bls_recovery: bool,
    /// First epoch a pending BLS re-registration can be finished in; `null`
    /// when none is pending.
    pub pending_reregister_epoch: Option<u64>,
    pub counter: u64,
    /// Stake in the current epoch's set (0 if not in it).
    pub stake: u64,
    /// `stake` as a percentage of the set's total (0–100, four decimals);
    /// `null` before the first stake set.
    pub stake_pct: Option<f64>,
    /// Newest finalized checkpoint it signed.
    pub last_signed_slot: Option<u64>,
    /// BLS recovery off and no re-registration pending.
    pub locked: bool,
}

/// Whether a validator signed one checkpoint.
#[derive(Clone, Debug, Serialize, Deserialize, ToSchema)]
pub struct RecentCheckpoint {
    pub slot: u64,
    /// `null` when that epoch's stake set is unknown to the API, so its
    /// rank is too.
    pub signed: Option<bool>,
}

/// `GET /v1/validators/{vote}`.
#[derive(Clone, Debug, Serialize, Deserialize, ToSchema)]
pub struct ValidatorDetail {
    #[serde(flatten)]
    pub validator: Validator,
    /// The newest 50 finalized checkpoints, newest first.
    pub recent: Vec<RecentCheckpoint>,
}

/// One finalized checkpoint.
#[derive(Clone, Debug, Serialize, Deserialize, ToSchema)]
#[schema(examples(json!({
    "slot": 1088, "bank_hash": "a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90",
    "quorum": "Gk3rZ7q1ZQmK6bKXqZ5n2C9yq3wV8f1m4t7u5B6dJx2H", "epoch": 2, "state": "finalized",
    "signed_stake": 6200000, "locked_stake": 4100000, "unknown_stake": 0, "total_stake": 10000000,
    "signed_stake_pct": 62.0, "locked_stake_pct": 41.0,
    "pq_final": false, "signers": 41,
    "txs": ["5VERv8NMvzbJMEkV8xnrLkEaWRtSz9CosKDYjCJjBRnbJLgp8uirBgmQpjKhoR4tjF3ZpRzrFmBV6UjKdiSZkQUW"]
})))]
pub struct Checkpoint {
    pub slot: u64,
    pub bank_hash: String,
    /// The quorum account, base58.
    pub quorum: String,
    pub epoch: u64,
    /// Always `finalized`: the API lists what the program finalized.
    pub state: CheckpointState,
    pub signed_stake: u64,
    /// Signed stake whose keys were locked at the checkpoint's slot. `null`
    /// when the epoch's stake set is unknown to the API, and while any
    /// signer's key state at the slot is unknown (`unknown_stake > 0`).
    pub locked_stake: Option<u64>,
    /// Signed stake whose key state at the slot is unknown: keys registered
    /// before the indexed history, until the indexer seeds them from a key
    /// snapshot. `null` when the stake set is unknown.
    pub unknown_stake: Option<u64>,
    pub total_stake: u64,
    /// `signed_stake` as a percentage of `total_stake` (0–100, four decimals).
    pub signed_stake_pct: Option<f64>,
    /// `locked_stake` as a percentage of `total_stake`; `null` when
    /// `locked_stake` is.
    pub locked_stake_pct: Option<f64>,
    /// Locked stake reached 60% of `total_stake`: `true` once the known
    /// locked stake does, `false` once it could not even with every unknown
    /// key locked, else `null`.
    pub pq_final: Option<bool>,
    /// Number of signers.
    pub signers: u32,
    /// The finalizing transaction, then later ones that added signers.
    pub txs: Vec<String>,
}

/// One signer of a checkpoint.
#[derive(Clone, Debug, Serialize, Deserialize, ToSchema)]
pub struct Signer {
    /// Rank in the epoch's stake set.
    pub rank: u16,
    /// `vote`, `stake` and `locked_at_the_time` are `null` when the epoch's
    /// stake set is unknown to the API.
    pub vote: Option<String>,
    pub stake: Option<u64>,
    /// The key was locked at the checkpoint's slot; also `null` when its
    /// state then is unknown (registered before the indexed history and not
    /// yet covered by a key snapshot).
    pub locked_at_the_time: Option<bool>,
}

/// `GET /v1/checkpoints/{slot}`: a checkpoint with its signers.
#[derive(Clone, Debug, Serialize, Deserialize, ToSchema)]
pub struct CheckpointDetail {
    pub slot: u64,
    pub bank_hash: String,
    pub quorum: String,
    pub epoch: u64,
    pub state: CheckpointState,
    pub signed_stake: u64,
    pub locked_stake: Option<u64>,
    pub unknown_stake: Option<u64>,
    pub total_stake: u64,
    pub signed_stake_pct: Option<f64>,
    pub locked_stake_pct: Option<f64>,
    pub pq_final: Option<bool>,
    pub txs: Vec<String>,
    pub signers: Vec<Signer>,
}

/// One checkpoint validators are still signing, offchain: from the
/// coordinator's live stream. `pending` below the 60% threshold,
/// `final_offchain` at or above it but not yet finalized onchain.
#[derive(Clone, Debug, Serialize, Deserialize, ToSchema)]
#[schema(examples(json!({
    "slot": 352064, "message_hash": "7c1e0f9a2b3c4d5e6f708192a3b4c5d6e7f8091a2b3c4d5e6f708192a3b4c5d6",
    "bank_hash": "a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90", "state": "pending",
    "signers": 18, "signed_stake": 3100000, "signed_stake_pct": 31.0, "locked_stake": 1200000,
    "locked_stake_pct": 12.0, "total_stake": 10000000, "threshold_pct": 60.0
})))]
pub struct PendingCheckpoint {
    pub slot: u64,
    /// The signed message's hash (hex): competing bank hashes at one slot
    /// are separate rows.
    pub message_hash: String,
    /// The attested bank hash (from the slot's `SlotHashes` entry), hex.
    pub bank_hash: String,
    /// `pending` or `final_offchain`.
    pub state: CheckpointState,
    /// Verified signatures held.
    pub signers: u32,
    pub signed_stake: u64,
    pub signed_stake_pct: Option<f64>,
    /// Signed stake whose keys are locked now.
    pub locked_stake: u64,
    pub locked_stake_pct: Option<f64>,
    pub total_stake: u64,
    /// The share of `total_stake` that finalizes it: 60.
    pub threshold_pct: f64,
}

/// `part` as a percentage of `total`, rounded to four decimals; `None` for
/// a zero total.
pub fn pct(part: u64, total: u64) -> Option<f64> {
    (total > 0).then(|| (part as f64 * 1_000_000.0 / total as f64).round() / 10_000.0)
}

#[derive(Serialize)]
struct ErrorBody {
    code: &'static str,
    message: String,
}

/// A failed request.
pub struct ApiError(StatusCode, &'static str, String);

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        (
            self.0,
            Json(ErrorBody {
                code: self.1,
                message: self.2,
            }),
        )
            .into_response()
    }
}

impl From<anyhow::Error> for ApiError {
    fn from(e: anyhow::Error) -> Self {
        tracing::error!(error = %format!("{e:#}"), "request failed");
        ApiError(
            StatusCode::INTERNAL_SERVER_ERROR,
            "Internal",
            "internal error".into(),
        )
    }
}

impl ApiError {
    fn bad_request(code: &'static str, message: impl Into<String>) -> Self {
        ApiError(StatusCode::BAD_REQUEST, code, message.into())
    }
}

impl From<QueryRejection> for ApiError {
    fn from(e: QueryRejection) -> Self {
        ApiError::bad_request("BadQuery", e.body_text())
    }
}

impl From<PathRejection> for ApiError {
    fn from(e: PathRejection) -> Self {
        ApiError::bad_request("BadPath", e.body_text())
    }
}

type ApiResult<T> = Result<Json<T>, ApiError>;

// --------------------------------------------------------------- handlers

fn checkpoint_view(cp: &CheckpointRow, d: Derived) -> Checkpoint {
    Checkpoint {
        slot: cp.slot,
        bank_hash: hex::encode(cp.bank_hash()),
        quorum: cp.quorum.to_string(),
        epoch: cp.epoch,
        state: CheckpointState::Finalized,
        signed_stake: cp.signed_stake,
        locked_stake: d.locked_stake,
        unknown_stake: d.unknown_stake,
        total_stake: cp.total_stake,
        signed_stake_pct: pct(cp.signed_stake, cp.total_stake),
        locked_stake_pct: d.locked_stake.and_then(|l| pct(l, cp.total_stake)),
        pq_final: d.pq_final,
        signers: cp.signer_count,
        txs: cp.txs.iter().map(|t| t.to_string()).collect(),
    }
}

async fn current_set(store: &dyn Store) -> anyhow::Result<Option<StakeSetRow>> {
    match store.stake_set_epochs().await?.last() {
        Some(e) => store.stake_set(*e).await,
        None => Ok(None),
    }
}

async fn summary(State(app): State<Arc<App>>) -> ApiResult<Summary> {
    let set = current_set(&*app.store).await?;
    let keys = app.keys.read().unwrap().clone();
    let (mut registered, mut locked) = (0, 0);
    let registered_validators = keys.as_ref().map_or(0, |k| k.keys.len() as u64);
    let locked_validators = keys.as_ref().map_or(0, |k| {
        k.keys.values().filter(|k| k.state.locked()).count() as u64
    });
    if let (Some(set), Some(keys)) = (&set, &keys) {
        for (v, stake) in &set.entries {
            if let Some(k) = keys.keys.get(v) {
                registered += stake;
                if k.state.locked() {
                    locked += stake;
                }
            }
        }
    }
    let latest = app.store.checkpoints(None, 1).await?;
    let total = set.as_ref().map(StakeSetRow::total).unwrap_or(0);
    Ok(Json(Summary {
        registered_stake: registered,
        locked_stake: locked,
        total_stake: total,
        registered_stake_pct: pct(registered, total),
        locked_stake_pct: pct(locked, total),
        registered_validators,
        locked_validators,
        total_validators: set.as_ref().map_or(0, |s| s.entries.len() as u64),
        epoch: set.as_ref().map(|s| s.epoch),
        latest_finalized_slot: latest.first().map(|c| c.slot),
        latest_final_offchain_slot: app.hub.latest_final_offchain(),
        latest_pq_final_slot: app.store.latest_pq_final().await?,
    }))
}

async fn validator_rows(app: &App) -> anyhow::Result<Vec<Validator>> {
    let set = current_set(&*app.store).await?;
    let total = set.as_ref().map(StakeSetRow::total);
    let stakes: HashMap<Pubkey, u64> = set
        .map(|s| s.entries.into_iter().collect())
        .unwrap_or_default();
    let last = app.store.last_signed().await?;
    let keys = app.keys.read().unwrap().clone().unwrap_or_default();
    let mut rows: Vec<Validator> = keys
        .keys
        .iter()
        .map(|(vote, k)| Validator {
            vote: vote.to_string(),
            falcon_key_hash: hex::encode(k.key_hash),
            registered_slot: k.state.registered_slot,
            bls_recovery: k.state.bls_recovery,
            pending_reregister_epoch: k.state.pending_ready_epoch(),
            counter: k.state.counter,
            stake: stakes.get(vote).copied().unwrap_or(0),
            stake_pct: total.and_then(|t| pct(stakes.get(vote).copied().unwrap_or(0), t)),
            last_signed_slot: last.get(vote).copied(),
            locked: k.state.locked(),
        })
        .collect();
    rows.sort_by(|a, b| b.stake.cmp(&a.stake).then_with(|| a.vote.cmp(&b.vote)));
    Ok(rows)
}

async fn validators(State(app): State<Arc<App>>) -> ApiResult<Vec<Validator>> {
    Ok(Json(validator_rows(&app).await?))
}

async fn validator(
    State(app): State<Arc<App>>,
    vote: Result<Path<String>, PathRejection>,
) -> ApiResult<ValidatorDetail> {
    let Path(vote) = vote?;
    let v = Pubkey::from_str(&vote)
        .map_err(|_| ApiError::bad_request("BadVote", "expected a base58 vote account"))?;
    let key = v.to_string();
    let Some(row) = validator_rows(&app)
        .await?
        .into_iter()
        .find(|r| r.vote == key)
    else {
        return Err(ApiError(
            StatusCode::NOT_FOUND,
            "NotRegistered",
            "no Falcon key for this vote account".into(),
        ));
    };
    let recent = app
        .store
        .recent_for_vote(&v, RECENT)
        .await?
        .into_iter()
        .map(|(slot, signed)| RecentCheckpoint { slot, signed })
        .collect();
    Ok(Json(ValidatorDetail {
        validator: row,
        recent,
    }))
}

#[derive(Deserialize)]
struct Page {
    before: Option<u64>,
    limit: Option<u32>,
}

async fn checkpoints(
    State(app): State<Arc<App>>,
    page: Result<Query<Page>, QueryRejection>,
) -> ApiResult<Vec<Checkpoint>> {
    let Query(p) = page?;
    let limit = p.limit.unwrap_or(DEFAULT_LIMIT).clamp(1, MAX_LIMIT);
    let rows = app.store.checkpoints(p.before, limit).await?;
    Ok(Json(
        rows.iter()
            .map(|cp| checkpoint_view(cp, cp.derived))
            .collect(),
    ))
}

async fn pending(State(app): State<Arc<App>>) -> ApiResult<Vec<PendingCheckpoint>> {
    let threshold_pct = afterglow::THRESHOLD_BPS as f64 / 100.0;
    let mut rows: Vec<PendingCheckpoint> = app
        .hub
        .live()
        .into_iter()
        .filter(|e| {
            matches!(
                e.state,
                CheckpointState::Pending | CheckpointState::FinalOffchain
            )
        })
        .map(|e| PendingCheckpoint {
            signed_stake_pct: pct(e.signed_stake, e.total_stake),
            locked_stake_pct: pct(e.locked_stake, e.total_stake),
            slot: e.slot,
            message_hash: e.message_hash,
            bank_hash: e.bank_hash,
            state: e.state,
            signers: e.signers,
            signed_stake: e.signed_stake,
            locked_stake: e.locked_stake,
            total_stake: e.total_stake,
            threshold_pct,
        })
        .collect();
    rows.sort_by(|a, b| {
        b.slot
            .cmp(&a.slot)
            .then_with(|| b.signed_stake.cmp(&a.signed_stake))
    });
    Ok(Json(rows))
}

async fn checkpoint(
    State(app): State<Arc<App>>,
    slot: Result<Path<u64>, PathRejection>,
) -> ApiResult<CheckpointDetail> {
    let Path(slot) = slot?;
    let Some(cp) = app.store.checkpoint(slot).await? else {
        return Err(ApiError(
            StatusCode::NOT_FOUND,
            "UnknownCheckpoint",
            "no finalized checkpoint at this slot".into(),
        ));
    };
    let set = app.store.stake_set(cp.epoch).await?;
    // Only this checkpoint's signers' key history.
    let pdas: Vec<Pubkey> = set
        .iter()
        .flat_map(|s| cp.signers.iter().filter_map(|r| s.entries.get(*r as usize)))
        .map(|(v, _)| falcon_key_address(v))
        .collect();
    let history = app.store.key_history_for(&pdas, cp.slot).await?;
    let (list, d) = derive(cp.slot, &cp.signers, cp.total_stake, set.as_ref(), &history);
    let v = checkpoint_view(&cp, d);
    Ok(Json(CheckpointDetail {
        slot: v.slot,
        bank_hash: v.bank_hash,
        quorum: v.quorum,
        epoch: v.epoch,
        state: v.state,
        signed_stake: v.signed_stake,
        locked_stake: v.locked_stake,
        unknown_stake: v.unknown_stake,
        total_stake: v.total_stake,
        signed_stake_pct: v.signed_stake_pct,
        locked_stake_pct: v.locked_stake_pct,
        pq_final: v.pq_final,
        txs: v.txs,
        signers: list
            .into_iter()
            .map(|s| Signer {
                rank: s.rank,
                vote: s.vote.map(|v| v.to_string()),
                stake: s.stake,
                locked_at_the_time: s.locked,
            })
            .collect(),
    }))
}

/// Why `/health` is red, if it is.
pub fn unhealthy(h: &Health) -> Option<String> {
    let mut why = Vec::new();
    match h.lag_secs() {
        None => why.push("indexer has not reached the chain's tip yet".to_string()),
        Some(lag) if lag > MAX_INDEX_LAG_SECS => {
            why.push(format!("indexer last reached the chain's tip {lag}s ago"))
        }
        Some(_) => {}
    }
    if !h.stream_up.load(Relaxed) {
        why.push("coordinator stream is down".into());
    }
    (!why.is_empty()).then(|| why.join("; "))
}

async fn health(State(app): State<Arc<App>>) -> Response {
    match unhealthy(&app.health) {
        Some(why) => (StatusCode::SERVICE_UNAVAILABLE, why + "\n").into_response(),
        None => "ok\n".into_response(),
    }
}

async fn metrics(State(app): State<Arc<App>>) -> Response {
    let h = &app.health;
    let mut body = format!(
        "# TYPE afterglow_api_indexed_slot gauge\nafterglow_api_indexed_slot {}\n\
         # TYPE afterglow_api_chain_slot gauge\nafterglow_api_chain_slot {}\n\
         # TYPE afterglow_api_index_lag_seconds gauge\nafterglow_api_index_lag_seconds {}\n\
         # TYPE afterglow_api_stream_up gauge\nafterglow_api_stream_up {}\n",
        h.indexed_slot.load(Relaxed),
        h.chain_slot.load(Relaxed),
        h.lag_secs()
            .map(|l| l.to_string())
            .unwrap_or_else(|| "NaN".into()),
        h.stream_up.load(Relaxed) as u8,
    );
    // Absent, not an error, when Postgres is down: the rest still tells.
    if let Ok(Some(n)) = app.store.size_bytes().await {
        body += &format!("# TYPE afterglow_api_db_bytes gauge\nafterglow_api_db_bytes {n}\n");
    }
    ([(header::CONTENT_TYPE, "text/plain; version=0.0.4")], body).into_response()
}

/// Serves `router` on `listener` until `shutdown` resolves, then stops
/// accepting and gives the requests in flight at most `grace` to finish
/// (`/v1/stream` responses never finish on their own).
pub async fn serve_until(
    listener: tokio::net::TcpListener,
    router: Router,
    shutdown: impl std::future::Future<Output = ()>,
    grace: std::time::Duration,
) -> std::io::Result<()> {
    use std::future::IntoFuture;
    let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
    let server = axum::serve(listener, router)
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
pub const ROUTES: [(&str, &str); 9] = [
    ("get", "/health"),
    ("get", "/metrics"),
    ("get", "/v1/summary"),
    ("get", "/v1/validators"),
    ("get", "/v1/validators/{vote}"),
    ("get", "/v1/checkpoints"),
    ("get", "/v1/checkpoints/{slot}"),
    ("get", "/v1/pending"),
    ("get", "/v1/stream"),
];

fn handler(method: &str, path: &str) -> axum::routing::MethodRouter<Arc<App>> {
    match (method, path) {
        ("get", "/health") => get(health),
        ("get", "/metrics") => get(metrics),
        ("get", "/v1/summary") => get(summary),
        ("get", "/v1/validators") => get(validators),
        ("get", "/v1/validators/{vote}") => get(validator),
        ("get", "/v1/checkpoints") => get(checkpoints),
        ("get", "/v1/checkpoints/{slot}") => get(checkpoint),
        ("get", "/v1/pending") => get(pending),
        ("get", "/v1/stream") => get(crate::stream::stream),
        _ => unreachable!("ROUTES lists {method} {path} without a handler"),
    }
}

/// `CORS_ORIGINS`: `*`, or a comma-separated list of origins.
pub fn cors(origins: &str) -> CorsLayer {
    let layer = CorsLayer::new().allow_methods([Method::GET]);
    if origins.trim() == "*" {
        return layer.allow_origin(AllowOrigin::any());
    }
    let list: Vec<HeaderValue> = origins
        .split(',')
        .map(str::trim)
        .filter(|o| !o.is_empty())
        .filter_map(|o| HeaderValue::from_str(o).ok())
        .collect();
    layer.allow_origin(AllowOrigin::list(list))
}

/// The API's routes, plus `GET /openapi.json` and the Swagger UI at
/// `/docs` (see [`crate::openapi`]), all under `base` (`""`, or a path such
/// as `/devnet`). Under a base, `/health` is at the root as well, for whoever
/// asks the process itself, and `/metrics` only there: a proxy that forwards
/// `base` does not publish it.
pub fn router(app: Arc<App>, cors_origins: &str, base: &str) -> Router {
    // Every route must go through `ROUTES`: axum cannot list a router's
    // routes, so a route added here directly would be missing from the
    // OpenAPI document and from the test that checks it.
    let mut r = ROUTES.iter().fold(Router::new(), |r, (m, p)| match *p {
        "/metrics" => r.route(p, handler(m, p)),
        _ => r.route(&format!("{base}{p}"), handler(m, p)),
    });
    if !base.is_empty() {
        let docs = format!("{base}/docs/");
        let to_docs = get(move || async move { Redirect::temporary(&docs) });
        r = r
            .route("/health", get(health))
            .route(base, to_docs.clone())
            .route(&format!("{base}/"), to_docs);
    }
    r.with_state(app)
        .merge(crate::openapi::docs_router(base))
        .layer(cors(cors_origins))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::decode::KeyChange;
    use crate::indexer::{KeyAccount, KeySnapshot};
    use crate::keys::KeyState;
    use crate::store::tests::{dtx, finalized, key};
    use crate::store::MemStore;
    use crate::testutil::pk;
    use axum::body::Body;
    use axum::http::Request;
    use http_body_util::BodyExt;
    use serde_json::Value;
    use tower::ServiceExt;

    pub async fn get_text(r: &Router, uri: &str) -> (StatusCode, String) {
        let resp = r
            .clone()
            .oneshot(Request::get(uri).body(Body::empty()).unwrap())
            .await
            .unwrap();
        let status = resp.status();
        let bytes = resp.into_body().collect().await.unwrap().to_bytes();
        (status, String::from_utf8_lossy(&bytes).into())
    }

    async fn get_json(r: &Router, uri: &str) -> (StatusCode, Value) {
        let (s, body) = get_text(r, uri).await;
        (s, serde_json::from_str(&body).unwrap_or(Value::Null))
    }

    fn state(bls_recovery: bool, pending_epoch: Option<u64>) -> KeyState {
        KeyState {
            registered_slot: 10,
            bls_recovery,
            pending_epoch,
            counter: 3,
        }
    }

    /// Stake set for epoch 2: a 65, b 25, c 10. `a` registered at 10 and
    /// locked at 100, then requested a re-registration at 150 (unlocked);
    /// `b` registered at 10 and never locked; `c` never registered.
    /// Checkpoints 64 and 128 and 192, all signed by a and b.
    async fn fixture() -> (Arc<App>, Router) {
        let (a, b, c) = (pk(1), pk(2), pk(3));
        let store = Arc::new(MemStore::new());
        store
            .put_stake_set(2, &[(a, 65), (b, 25), (c, 10)])
            .await
            .unwrap();
        let events = [
            (
                1,
                10,
                vec![
                    key(a, 10, KeyChange::Registered),
                    key(b, 10, KeyChange::Registered),
                ],
            ),
            (
                2,
                100,
                vec![key(a, 100, KeyChange::RecoverySet { enabled: false })],
            ),
            (
                3,
                150,
                vec![key(a, 150, KeyChange::ReregisterRequested { epoch: 4 })],
            ),
            (4, 70, vec![finalized(64, 2, pk(60), &[0, 1], 90)]),
            (5, 130, vec![finalized(128, 2, pk(61), &[0, 1], 90)]),
            (6, 200, vec![finalized(192, 2, pk(62), &[0, 1], 90)]),
        ];
        for (n, slot, records) in events {
            store.apply(&dtx(n, slot, records)).await.unwrap();
        }
        crate::indexer::derive_dirty(&*store).await.unwrap();
        let keys = KeySnapshot {
            slot: 300,
            keys: [
                (
                    a,
                    KeyAccount {
                        key_hash: [0xaa; 32],
                        state: state(false, None),
                    },
                ),
                (
                    b,
                    KeyAccount {
                        key_hash: [0xbb; 32],
                        state: state(true, Some(3)),
                    },
                ),
            ]
            .into_iter()
            .collect(),
        };
        let health = Arc::new(Health::default());
        let app = Arc::new(App::new(
            store,
            Arc::new(std::sync::RwLock::new(Some(keys))),
            health,
            Arc::new(Hub::new()),
        ));
        let r = router(app.clone(), "*", "");
        (app, r)
    }

    #[tokio::test]
    async fn summary_reports_locked_and_pq_final() {
        let (app, r) = fixture().await;
        app.hub.publish(afterglow_core::api::CheckpointEvent {
            slot: 256,
            message_hash: "aa".into(),
            bank_hash: "bb".into(),
            state: CheckpointState::FinalOffchain,
            signed_stake: 70,
            locked_stake: 0,
            total_stake: 100,
            signers: 2,
            tx: None,
        });
        let (s, j) = get_json(&r, "/v1/summary").await;
        assert_eq!(s, StatusCode::OK, "{j}");
        assert_eq!(j["registered_stake"], 90);
        assert_eq!(j["locked_stake"], 65);
        assert_eq!(j["total_stake"], 100);
        assert_eq!(j["epoch"], 2);
        assert_eq!(j["latest_finalized_slot"], 192);
        assert_eq!(j["latest_final_offchain_slot"], 256);
        // 128: a locked (65 >= 60). 192: a's re-registration is pending.
        assert_eq!(j["latest_pq_final_slot"], 128);
        // Asked again (the cached scan) and after a new non-PQ checkpoint.
        app.store
            .apply(&dtx(7, 260, vec![finalized(256, 2, pk(63), &[1], 90)]))
            .await
            .unwrap();
        crate::indexer::derive_dirty(&*app.store).await.unwrap();
        let (_, j) = get_json(&r, "/v1/summary").await;
        assert_eq!(
            (
                j["latest_pq_final_slot"].clone(),
                j["latest_finalized_slot"].clone()
            ),
            (128.into(), 256.into())
        );
    }

    #[tokio::test]
    async fn summary_counts_validators_and_shows_percentages() {
        let (_app, r) = fixture().await;
        let (_, j) = get_json(&r, "/v1/summary").await;
        // a (65, locked) and b (25) registered; c (10) not.
        assert_eq!(
            (
                j["registered_validators"].clone(),
                j["locked_validators"].clone(),
                j["total_validators"].clone()
            ),
            (2.into(), 1.into(), 3.into())
        );
        assert_eq!(
            (
                j["registered_stake_pct"].as_f64(),
                j["locked_stake_pct"].as_f64()
            ),
            (Some(90.0), Some(65.0))
        );
        let (_, list) = get_json(&r, "/v1/validators").await;
        let pcts: Vec<f64> = list
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v["stake_pct"].as_f64().unwrap())
            .collect();
        assert_eq!(pcts, [65.0, 25.0]);
        let (_, cps) = get_json(&r, "/v1/checkpoints").await;
        assert_eq!(cps[0]["signed_stake_pct"].as_f64(), Some(90.0));
    }

    #[test]
    fn percentages_round_to_four_places_and_need_a_total() {
        assert_eq!(pct(1, 3), Some(33.3333));
        assert_eq!(pct(2, 3), Some(66.6667));
        assert_eq!(pct(5, 0), None);
        assert_eq!(pct(u64::MAX, u64::MAX), Some(100.0));
    }

    #[tokio::test]
    async fn pending_lists_checkpoints_still_collecting_signatures() {
        let (app, r) = fixture().await;
        let ev = |slot, state, signed_stake, locked_stake, signers| {
            afterglow_core::api::CheckpointEvent {
                slot,
                message_hash: format!("{slot:064x}"),
                bank_hash: "bb".repeat(32),
                state,
                signed_stake,
                locked_stake,
                total_stake: 100,
                signers,
                tx: None,
            }
        };
        app.hub
            .publish(ev(299, CheckpointState::Finalized, 80, 40, 5));
        app.hub
            .publish(ev(300, CheckpointState::Pending, 30, 10, 2));
        app.hub
            .publish(ev(301, CheckpointState::FinalOffchain, 70, 20, 4));
        let (s, j) = get_json(&r, "/v1/pending").await;
        assert_eq!(s, StatusCode::OK, "{j}");
        let rows = j.as_array().unwrap();
        let slots: Vec<u64> = rows.iter().map(|c| c["slot"].as_u64().unwrap()).collect();
        assert_eq!(slots, [301, 300]);
        let p = &rows[1];
        assert_eq!(p["state"], "pending");
        assert_eq!(p["message_hash"], format!("{:064x}", 300));
        assert_eq!(p["bank_hash"], "bb".repeat(32));
        assert_eq!(
            (
                p["signers"].clone(),
                p["signed_stake"].clone(),
                p["total_stake"].clone()
            ),
            (2.into(), 30.into(), 100.into())
        );
        assert_eq!(
            (
                p["signed_stake_pct"].as_f64(),
                p["locked_stake_pct"].as_f64()
            ),
            (Some(30.0), Some(10.0))
        );
        assert_eq!(p["threshold_pct"].as_f64(), Some(60.0));
        assert_eq!(rows[0]["state"], "final_offchain");
    }

    #[tokio::test]
    async fn validators_show_bls_recovery_and_pending() {
        let (_app, r) = fixture().await;
        let (s, j) = get_json(&r, "/v1/validators").await;
        assert_eq!(s, StatusCode::OK);
        let list = j.as_array().unwrap();
        assert_eq!(list.len(), 2);
        let a = &list[0];
        assert_eq!(a["vote"], pk(1).to_string());
        assert_eq!(a["falcon_key_hash"], "aa".repeat(32));
        assert_eq!(
            (a["bls_recovery"].clone(), a["locked"].clone()),
            (false.into(), true.into())
        );
        assert_eq!(a["pending_reregister_epoch"], Value::Null);
        assert_eq!(
            (a["stake"].clone(), a["last_signed_slot"].clone()),
            (65.into(), 192.into())
        );
        let b = &list[1];
        assert_eq!(b["bls_recovery"], true);
        // Requested in epoch 3: can be finished from epoch 6.
        assert_eq!(b["pending_reregister_epoch"], 6);
        assert_eq!(
            (
                b["locked"].clone(),
                b["counter"].clone(),
                b["registered_slot"].clone()
            ),
            (false.into(), 3.into(), 10.into())
        );
        let (s, d) = get_json(&r, &format!("/v1/validators/{}", pk(2))).await;
        assert_eq!(s, StatusCode::OK);
        assert_eq!(d["vote"], pk(2).to_string());
        let recent: Vec<(u64, bool)> = d["recent"]
            .as_array()
            .unwrap()
            .iter()
            .map(|x| (x["slot"].as_u64().unwrap(), x["signed"].as_bool().unwrap()))
            .collect();
        assert_eq!(recent, vec![(192, true), (128, true), (64, true)]);
        assert_eq!(
            get_json(&r, &format!("/v1/validators/{}", pk(3))).await.0,
            StatusCode::NOT_FOUND
        );
        let (s, e) = get_json(&r, "/v1/validators/not-base58!").await;
        assert_eq!(
            (s, e["code"].clone()),
            (StatusCode::BAD_REQUEST, "BadVote".into())
        );
    }

    #[tokio::test]
    async fn checkpoint_detail_lists_signers_with_locked_at_the_time() {
        let (_app, r) = fixture().await;
        let (s, j) = get_json(&r, "/v1/checkpoints/128").await;
        assert_eq!(s, StatusCode::OK, "{j}");
        assert_eq!(j["state"], "finalized");
        assert_eq!(j["bank_hash"], hex::encode([128u8; 32]));
        assert_eq!(j["quorum"], pk(61).to_string());
        assert_eq!(
            (j["locked_stake"].clone(), j["pq_final"].clone()),
            (65.into(), true.into())
        );
        assert_eq!(j["txs"].as_array().unwrap().len(), 1);
        let signers = j["signers"].as_array().unwrap();
        assert_eq!(signers[0]["rank"], 0);
        assert_eq!(signers[0]["vote"], pk(1).to_string());
        assert_eq!(signers[0]["stake"], 65);
        assert_eq!(signers[0]["locked_at_the_time"], true);
        assert_eq!(signers[1]["locked_at_the_time"], false);
        // Before a locked.
        let (_, j) = get_json(&r, "/v1/checkpoints/64").await;
        assert_eq!(j["signers"][0]["locked_at_the_time"], false);
        assert_eq!(
            (j["locked_stake"].clone(), j["pq_final"].clone()),
            (0.into(), false.into())
        );
        assert_eq!(
            get_json(&r, "/v1/checkpoints/65").await.0,
            StatusCode::NOT_FOUND
        );
        // The list.
        let (_, l) = get_json(&r, "/v1/checkpoints?limit=2").await;
        let slots: Vec<u64> = l
            .as_array()
            .unwrap()
            .iter()
            .map(|c| c["slot"].as_u64().unwrap())
            .collect();
        assert_eq!(slots, vec![192, 128]);
        assert_eq!(l[1]["locked_stake"], 65);
        assert_eq!(l[1]["signers"], 2);
        let (_, l) = get_json(&r, "/v1/checkpoints?before=128&limit=100000").await;
        assert_eq!(l.as_array().unwrap().len(), 1);
    }

    #[tokio::test]
    async fn unknown_signer_state_is_not_counted_as_unlocked() {
        let (app, r) = fixture().await;
        // c's key predates the indexed history: no events, no baseline yet.
        // 140: a (65, locked) and c (10, unknown). 320: b (25, unlocked) and c.
        app.store
            .apply(&dtx(8, 145, vec![finalized(140, 2, pk(64), &[0, 2], 75)]))
            .await
            .unwrap();
        app.store
            .apply(&dtx(9, 330, vec![finalized(320, 2, pk(65), &[1, 2], 35)]))
            .await
            .unwrap();
        crate::indexer::derive_dirty(&*app.store).await.unwrap();
        let (_, j) = get_json(&r, "/v1/checkpoints/140").await;
        assert_eq!(j["locked_stake"], Value::Null, "{j}");
        assert_eq!(j["unknown_stake"], 10);
        // a alone already holds 65%: PQ-final whatever c's key was.
        assert_eq!(j["pq_final"], true);
        assert_eq!(j["signers"][1]["locked_at_the_time"], Value::Null);
        let (_, l) = get_json(&r, "/v1/checkpoints?limit=1").await;
        assert_eq!(
            (
                l[0]["slot"].clone(),
                l[0]["locked_stake"].clone(),
                l[0]["unknown_stake"].clone(),
                l[0]["pq_final"].clone()
            ),
            (320.into(), Value::Null, 10.into(), false.into())
        );
        // Undecided: 50 locked of 100 plus 20 unknown.
        let (d, e) = (pk(4), pk(5));
        app.store
            .put_stake_set(3, &[(d, 50), (e, 20), (pk(6), 30)])
            .await
            .unwrap();
        app.store
            .apply(&dtx(
                10,
                400,
                vec![
                    key(d, 400, KeyChange::Registered),
                    key(d, 400, KeyChange::RecoverySet { enabled: false }),
                ],
            ))
            .await
            .unwrap();
        app.store
            .apply(&dtx(11, 420, vec![finalized(416, 3, pk(66), &[0, 1], 70)]))
            .await
            .unwrap();
        crate::indexer::derive_dirty(&*app.store).await.unwrap();
        let (_, j) = get_json(&r, "/v1/checkpoints/416").await;
        assert_eq!(
            (
                j["locked_stake"].clone(),
                j["unknown_stake"].clone(),
                j["pq_final"].clone()
            ),
            (Value::Null, 20.into(), Value::Null)
        );
        // A baseline for c arrives (locked): stored values are re-derived.
        app.store
            .add_baseline(
                &crate::keys::falcon_key_address(&pk(3)),
                0,
                KeyState {
                    registered_slot: 1,
                    bls_recovery: false,
                    pending_epoch: None,
                    counter: 2,
                },
            )
            .await
            .unwrap();
        crate::indexer::derive_dirty(&*app.store).await.unwrap();
        let (_, l) = get_json(&r, "/v1/checkpoints?before=141&limit=1").await;
        assert_eq!(
            (l[0]["locked_stake"].clone(), l[0]["unknown_stake"].clone()),
            (75.into(), 0.into())
        );
        let (_, sm) = get_json(&r, "/v1/summary").await;
        assert_eq!(sm["latest_pq_final_slot"], 140);
    }

    #[tokio::test]
    async fn bad_query_and_path_values_are_json_400() {
        let (_app, r) = fixture().await;
        for uri in [
            "/v1/checkpoints?limit=abc",
            "/v1/checkpoints?before=-1",
            "/v1/checkpoints/not-a-slot",
            "/v1/checkpoints/99999999999999999999999",
            "/v1/validators/not-base58!",
        ] {
            let (s, j) = get_json(&r, uri).await;
            assert_eq!(s, StatusCode::BAD_REQUEST, "{uri}");
            assert!(
                j["code"].is_string() && j["message"].is_string(),
                "{uri}: {j}"
            );
        }
        assert_eq!(MAX_LIMIT, 100);
    }

    #[tokio::test]
    async fn checkpoint_without_stake_set_lists_ranks() {
        let (app, r) = fixture().await;
        app.store
            .apply(&dtx(9, 999, vec![finalized(960, 9, pk(70), &[3, 4], 70)]))
            .await
            .unwrap();
        let (s, j) = get_json(&r, "/v1/checkpoints/960").await;
        assert_eq!(s, StatusCode::OK);
        assert_eq!(j["locked_stake"], Value::Null);
        assert_eq!(j["pq_final"], Value::Null);
        let signers = j["signers"].as_array().unwrap();
        assert_eq!(signers.len(), 2);
        assert_eq!(signers[0]["rank"], 3);
        for k in ["vote", "stake", "locked_at_the_time"] {
            assert_eq!(signers[0][k], Value::Null, "{k}");
        }
        let (s, _) = get_json(&r, "/v1/checkpoints").await;
        assert_eq!(s, StatusCode::OK);
    }

    #[tokio::test]
    async fn health_red_when_indexer_lags_5_minutes() {
        let (app, r) = fixture().await;
        let h = &app.health;
        h.stream_up.store(true, Relaxed);
        // Never caught up.
        assert_eq!(
            get_text(&r, "/health").await.0,
            StatusCode::SERVICE_UNAVAILABLE
        );
        h.last_indexed_unix_ms
            .store(crate::indexer::now_ms() - 301_000, Relaxed);
        let (s, body) = get_text(&r, "/health").await;
        assert_eq!(s, StatusCode::SERVICE_UNAVAILABLE);
        assert!(body.contains("tip"), "{body}");
        h.last_indexed_unix_ms
            .store(crate::indexer::now_ms() - 10_000, Relaxed);
        assert_eq!(
            get_text(&r, "/health").await,
            (StatusCode::OK, "ok\n".into())
        );
        h.stream_up.store(false, Relaxed);
        let (s, body) = get_text(&r, "/health").await;
        assert_eq!(s, StatusCode::SERVICE_UNAVAILABLE);
        assert!(body.contains("stream"), "{body}");
        let (s, m) = get_text(&r, "/metrics").await;
        assert_eq!(s, StatusCode::OK);
        assert!(
            m.contains("afterglow_api_stream_up 0")
                && m.contains("afterglow_api_index_lag_seconds 10"),
            "{m}"
        );
    }

    #[tokio::test]
    async fn cors_allows_configured_origins() {
        let (app, _) = fixture().await;
        let r = router(app, "https://a.example, https://b.example", "");
        let req = |origin: &str| {
            Request::get("/v1/summary")
                .header("origin", origin)
                .body(Body::empty())
                .unwrap()
        };
        let resp = r.clone().oneshot(req("https://b.example")).await.unwrap();
        assert_eq!(
            resp.headers()["access-control-allow-origin"],
            "https://b.example"
        );
        let resp = r
            .clone()
            .oneshot(req("https://evil.example"))
            .await
            .unwrap();
        assert!(resp.headers().get("access-control-allow-origin").is_none());
    }

    #[tokio::test]
    async fn serves_under_a_base_path() {
        let app = Arc::new(App::new(
            Arc::new(MemStore::new()),
            Arc::default(),
            Arc::new(Health::default()),
            Arc::new(crate::stream::Hub::new()),
        ));
        let r = router(app, "*", "/devnet");
        assert_eq!(
            get_text(&r, "/devnet/v1/checkpoints").await.0,
            StatusCode::OK
        );
        assert_eq!(
            get_text(&r, "/v1/checkpoints").await.0,
            StatusCode::NOT_FOUND
        );
        // Red here (nothing indexed), at both.
        for p in ["/health", "/devnet/health"] {
            assert_eq!(get_text(&r, p).await.0, StatusCode::SERVICE_UNAVAILABLE);
        }
        assert_eq!(get_text(&r, "/metrics").await.0, StatusCode::OK);
        assert_eq!(
            get_text(&r, "/devnet/metrics").await.0,
            StatusCode::NOT_FOUND
        );
        let (_, doc) = get_text(&r, "/devnet/openapi.json").await;
        let doc: Value = serde_json::from_str(&doc).unwrap();
        assert_eq!(doc["servers"][0]["url"], "/devnet");
        assert_eq!(get_text(&r, "/devnet/docs/").await.0, StatusCode::OK);
        let (_, init) = get_text(&r, "/devnet/docs/swagger-initializer.js").await;
        assert!(init.contains("/devnet/openapi.json"), "{init}");
        for p in ["/devnet", "/devnet/"] {
            let (s, _) = get_text(&r, p).await;
            assert_eq!(s, StatusCode::TEMPORARY_REDIRECT);
        }
    }

    #[tokio::test]
    async fn openapi_documents_every_route() {
        let (_app, r) = fixture().await;
        let (s, body) = get_text(&r, "/openapi.json").await;
        assert_eq!(s, StatusCode::OK);
        let doc: Value = serde_json::from_str(&body).unwrap();
        assert!(doc["openapi"].as_str().unwrap().starts_with("3.1"));
        let mut documented = std::collections::BTreeSet::new();
        for (path, item) in doc["paths"].as_object().unwrap() {
            for method in item.as_object().unwrap().keys() {
                documented.insert((method.clone(), path.clone()));
                let op = &item[method];
                assert!(
                    op["description"].as_str().is_some_and(|d| d.len() > 80),
                    "{method} {path} needs a description of where its data comes from"
                );
            }
        }
        let routes: std::collections::BTreeSet<_> = ROUTES
            .iter()
            .map(|(m, p)| (m.to_string(), p.to_string()))
            .collect();
        assert_eq!(documented, routes);
        for (path, code) in [
            ("/v1/checkpoints", "400"),
            ("/v1/checkpoints/{slot}", "400"),
            ("/v1/validators/{vote}", "400"),
        ] {
            assert!(
                doc["paths"][path]["get"]["responses"][code].is_object(),
                "{path} documents {code}"
            );
        }
        let info = doc["info"]["description"].as_str().unwrap();
        assert!(info.contains("60%") && info.contains("locked"));
        // The schemas have the wire JSON's property names.
        let schemas = &doc["components"]["schemas"];
        let (_, summary) = get_json(&r, "/v1/summary").await;
        let keys = |v: &Value| {
            v.as_object()
                .unwrap()
                .keys()
                .cloned()
                .collect::<std::collections::BTreeSet<_>>()
        };
        assert_eq!(keys(&schemas["Summary"]["properties"]), keys(&summary));
        let (_, cp) = get_json(&r, "/v1/checkpoints/128").await;
        assert_eq!(keys(&schemas["CheckpointDetail"]["properties"]), keys(&cp));
        let (_, list) = get_json(&r, "/v1/checkpoints").await;
        assert_eq!(keys(&schemas["Checkpoint"]["properties"]), keys(&list[0]));
        let (_, v) = get_json(&r, "/v1/validators").await;
        assert_eq!(keys(&schemas["Validator"]["properties"]), keys(&v[0]));
        assert_eq!(
            keys(&schemas["Signer"]["properties"]),
            keys(&cp["signers"][0])
        );
    }

    #[tokio::test]
    async fn docs_page_is_served_offline() {
        let (_app, r) = fixture().await;
        let (s, html) = get_text(&r, "/docs/").await;
        assert_eq!(s, StatusCode::OK);
        assert!(html.contains("<html") && html.contains("swagger"));
        assert!(
            !html.contains("src=\"http://") && !html.contains("src=\"https://"),
            "the page must not load scripts from elsewhere"
        );
        let (s, init) = get_text(&r, "/docs/swagger-initializer.js").await;
        assert_eq!(s, StatusCode::OK);
        assert!(init.contains("/openapi.json"), "{init}");
        let (s, js) = get_text(&r, "/docs/swagger-ui-bundle.js").await;
        assert_eq!(s, StatusCode::OK);
        assert!(js.len() > 100_000);
        let resp = r
            .clone()
            .oneshot(Request::get("/docs").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert!(
            resp.status() == StatusCode::OK || resp.status().is_redirection(),
            "{}",
            resp.status()
        );
    }
}
