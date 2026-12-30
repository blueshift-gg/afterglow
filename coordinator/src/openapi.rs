//! The OpenAPI 3.1 document at `GET /openapi.json` and the Swagger UI at
//! `/docs`.
//!
//! The paths below are documentation-only stubs: the real handlers live in
//! [`crate::http`] and [`crate::stream`]. A test checks that the document
//! lists exactly [`crate::http::ROUTES`], and that the schemas have the
//! property names the wire JSON has. Request and response bodies are the real
//! `afterglow_core::api` types (their `ToSchema` impls are behind that
//! crate's `openapi` feature). The Swagger UI assets are vendored into the
//! `utoipa-swagger-ui` crate, so the page needs no network.

use afterglow_core::api::{
    AttestationAccepted, AttestationPost, BootId, CheckpointEvent, CheckpointState,
    CheckpointStatus, KeyAction, KeyActionPost, LatestResponse, SignedRegistration,
};
use axum::Router;
use utoipa::{OpenApi, ToSchema};
use utoipa_swagger_ui::SwaggerUi;

/// The body of every error response.
#[derive(ToSchema)]
#[schema(examples(json!({"code": "TooOld", "message": "slot is more than 448 slots behind the tip"})))]
#[allow(dead_code)]
pub struct ApiError {
    /// Stable machine-readable name of the rejection, e.g. `TooOld`.
    code: String,
    /// Human-readable explanation.
    message: String,
}

/// The body of a 202 from `POST /v1/registrations` and `POST /v1/key-actions`.
#[derive(ToSchema)]
#[schema(examples(json!({"signature": "5VERv8NMvzbJMEkV8xnrLkEaWRtSz9CosKDYjCJjBRnbJLgp8uirBgmQpjKhoR4tjF3ZpRzrFmBV6UjKdiSZkQUW", "confirmed": true})))]
#[allow(dead_code)]
pub struct Submitted {
    /// Signature of the transaction the coordinator sent, base58.
    signature: String,
    /// Whether it confirmed within the coordinator's wait; if not, it may
    /// still land.
    confirmed: bool,
}

const OVERVIEW: &str = "\
Afterglow is a post-quantum finality layer for Solana. Validators sign \
checkpoints (a finalized slot and its bank hash) with a Falcon-512 key that \
was registered onchain, authorized by the vote account's BLS key. This \
service is the coordinator.

**End to end.** A validator's sidecar watches its node for finalized \
checkpoints, signs each as an Afterglow v2 message and posts it to \
`POST /v1/attestations`. The coordinator checks the post, verifies the \
signature against the vote account's registered Falcon key, and adds the \
vote's stake to the candidate `(slot, sha256(message))`. When the verified \
signatures of a candidate hold at least 60% of the epoch's stake \
(`signed * 10000 >= total * 6000`, the program's threshold) the candidate is \
`final_offchain`. The coordinator's finalizer then sends the Afterglow \
program an `open` transaction for the quorum account and `verify` \
transactions (batches of up to five signatures, checked by the program with \
the Falcon precompile). When the program has verified signatures worth 60% \
of stake it moves its `Latest` account to that checkpoint and the candidate \
is `finalized`. Anyone can read `Latest`, and the quorum it points to, from \
chain; the coordinator is not trusted for that. State is in memory: after a \
restart `boot_id` changes and sidecars re-post.

**Per-candidate states** (`state`): `pending`, `final_offchain`, `finalized`, \
`expired`, `superseded`. Candidates live 448 slots behind the tip.

Endpoints marked as paid (`/v1/registrations`, `/v1/key-actions`) have the \
coordinator submit and pay for the transaction on the validator's behalf; \
the signed payloads authorize them, the coordinator cannot forge them.";

#[derive(OpenApi)]
#[openapi(
    info(title = "Afterglow coordinator", license(name = "See the repository")),
    paths(
        health, metrics, post_attestation, post_registration, post_key_action, latest, boot,
        checkpoint, stream
    ),
    components(schemas(
        AttestationPost,
        AttestationAccepted,
        BootId,
        KeyActionPost,
        KeyAction,
        SignedRegistration,
        LatestResponse,
        CheckpointStatus,
        CheckpointEvent,
        CheckpointState,
        ApiError,
        Submitted,
    )),
    tags(
        (name = "sidecar", description = "What a validator's sidecar calls."),
        (name = "reading", description = "Reading what the coordinator knows."),
        (name = "operations", description = "Health and metrics for the operator."),
    )
)]
struct ApiDoc;

/// The OpenAPI document.
pub fn openapi() -> utoipa::openapi::OpenApi {
    let mut doc = ApiDoc::openapi();
    doc.info.version = env!("CARGO_PKG_VERSION").into();
    doc.info.description = Some(OVERVIEW.into());
    doc
}

/// `GET /openapi.json` and the Swagger UI at `/docs`.
pub fn docs_router() -> Router {
    Router::from(SwaggerUi::new("/docs").url("/openapi.json", openapi()))
}

/// Liveness and readiness
///
/// Answers 200 `ok` while the coordinator is healthy. Each call refreshes the
/// tip from RPC. It answers 503 with a plain-text reason when RPC has shown no
/// new slot for `slot_stale_after` (60 s by default) or, when the coordinator
/// has a payer, when the payer's balance is below `low_balance_lamports`.
/// A failed balance read alone does not turn it red: RPC that stays down fails
/// the slot check instead.
#[utoipa::path(get, path = "/health", tag = "operations", responses(
    (status = 200, description = "Healthy.", content_type = "text/plain", body = String, example = "ok\n"),
    (status = 503, description = "No new slot from RPC for `slot_stale_after`, or the payer's balance is low. The body says which.", content_type = "text/plain", body = String, example = "no new slot from RPC for 75s\n"),
))]
#[allow(dead_code)]
fn health() {}

/// Prometheus metrics
///
/// Text exposition format (version 0.0.4) of the coordinator's counters and
/// gauges: accepted attestations, rejections by code, candidates held,
/// finalizations, equivocations (two messages signed for one slot by one
/// vote), Falcon key refetches and the payer's balance. Reads in-memory
/// counters; the number of candidates is refreshed at scrape time.
#[utoipa::path(get, path = "/metrics", tag = "operations", responses(
    (status = 200, description = "Metrics in Prometheus text format.", content_type = "text/plain; version=0.0.4", body = String),
))]
#[allow(dead_code)]
fn metrics() {}

/// Post a signed checkpoint attestation
///
/// What the coordinator does with a post, in order:
///
/// 1. **Encoding.** `vote` is base58, `message` is the Afterglow v2 message
///    (hex, with the Afterglow header) and `signature` the 666-byte padded
///    Falcon-512 signature (hex). Otherwise 400 `BadEncoding`. The per-IP
///    rate limit is taken before this (429 `RateLimited`).
/// 2. **Genesis.** The message embeds the cluster's genesis hash; another
///    cluster's message is 422 `WrongGenesis`. A message whose slot differs
///    from `slot` is 400 `SlotMismatch`.
/// 3. **Slot window.** More than 448 slots behind the tip is 422 `TooOld`;
///    more than 64 slots ahead of the tip this coordinator sees is 425
///    `TooNew` (its RPC may only be behind: retry).
/// 4. **Latest.** A slot at or before the onchain `Latest` is 422
///    `NotNewerThanLatest`.
/// 5. **Stake.** The vote must be in the stake set of the slot's epoch: 503
///    `NoStakeSet` if that set is not published yet, 404 `NotStaked` if the
///    vote is not in it.
/// 6. **Falcon key cache.** The vote's registered key is cached and refetched
///    after the key TTL (10 minutes by default). Fetches are rate limited per
///    vote and globally (429 `RateLimited`). No key registered by the
///    checkpoint slot is 404 `NotRegistered`.
/// 7. **Duplicates and the per-window cap.** A vote that already signed this
///    candidate with its current key is a duplicate (409). A vote may sign at
///    most 2 different candidates per 64-slot window: a third is 422
///    `TooManyCandidates`.
/// 8. **Signature.** Falcon-512 verification against the cached key. If a
///    cached key fails it is refetched once in case it was rotated. A bad
///    signature is 422 `BadSignature`.
/// 9. **Store.** Under the state lock the key's generation is re-checked: if
///    the key changed meanwhile the post is 503 `KeyChanged` (retry). Two
///    messages from one vote for one slot are both kept and counted as
///    equivocation.
///
/// **Stake accrues** per candidate `(slot, sha256(message))`: each verified
/// signature adds its vote's stake once; a signature made under a key that
/// was later replaced is dropped and re-counted when re-posted.
///
/// **Candidate states.** `pending` (under 60% of the epoch's stake, i.e.
/// `signed*10000 < total*6000`) becomes `final_offchain` at 60%. The
/// finalizer picks the newest `final_offchain` candidate after `Latest`,
/// sends `open` for the quorum account if missing and then `verify` batches
/// (up to five signatures each). When `Latest` reaches the candidate it is
/// `finalized`. It is `superseded` when `Latest` reaches its slot with another
/// bank hash or moves past it, and `expired` when it is 448 slots old without
/// finalizing, or after repeated failed finalization attempts.
///
/// **Responses.** 202 means stored; 409 means this vote had already signed
/// this checkpoint (nothing changed) and has the same body. Both carry
/// `signed_stake` and `total_stake` of the candidate, the process's `boot_id`
/// (when it changes the coordinator restarted and lost its candidates: re-post
/// every signature still within 448 slots; re-posting is not re-signing) and
/// `lock_recommended` (the vote's Falcon key has a signature in a quorum that
/// finalized and BLS recovery is still on: time to lock the key). 4xx/5xx
/// bodies are `{"code","message"}`.
#[utoipa::path(post, path = "/v1/attestations", tag = "sidecar",
    request_body(content = AttestationPost, description = "The signed checkpoint."),
    responses(
        (status = 202, description = "Stored.", body = AttestationAccepted),
        (status = 400, description = "`BadEncoding` or `SlotMismatch`.", body = ApiError),
        (status = 404, description = "`NotStaked` (vote not in the epoch's stake set) or `NotRegistered` (no Falcon key by the checkpoint slot).", body = ApiError),
        (status = 409, description = "This vote already signed this checkpoint. Same body as 202.", body = AttestationAccepted),
        (status = 422, description = "Rejected: `WrongGenesis`, `TooOld`, `NotNewerThanLatest`, `BadSignature` or `TooManyCandidates`.", body = ApiError),
        (status = 425, description = "`TooNew`: the slot is ahead of the tip this coordinator sees. Retry.", body = ApiError),
        (status = 429, description = "`RateLimited`: per-IP or Falcon-key-fetch limit. Retry later.", body = ApiError),
        (status = 503, description = "`NoStakeSet`, `ChainUnavailable` or `KeyChanged`. Retry.", body = ApiError),
    ))]
#[allow(dead_code)]
fn post_attestation() {}

/// Register a Falcon key (the coordinator pays)
///
/// The body is the BLS-authorized registration the vote's authorized voter
/// signed offline. The coordinator checks that the vote is in the current
/// stake set (404 `NotStaked`), that it has no Falcon key yet (409
/// `AlreadyRegistered`) and that the key and BLS hints are well formed and
/// verify (422), then builds, signs with its payer and sends the program's
/// register transaction, and waits for confirmation. A vote may have one
/// registration or key action per epoch (429 `EpochLimit`) and callers are
/// rate limited per IP (429 `RateLimited`). 503 when RPC is down, no stake set
/// exists yet, or the coordinator has no payer. The payload only authorizes
/// this registration: the coordinator cannot register anything else with it.
#[utoipa::path(post, path = "/v1/registrations", tag = "sidecar",
    request_body(content = SignedRegistration, description = "A Falcon key with the vote's BLS authorization."),
    responses(
        (status = 202, description = "Submitted. `confirmed` says whether it confirmed in time.", body = Submitted),
        (status = 400, description = "Malformed body.", body = ApiError),
        (status = 404, description = "`NotStaked`.", body = ApiError),
        (status = 409, description = "`AlreadyRegistered`.", body = ApiError),
        (status = 422, description = "The program would reject it (bad BLS signature or hints, bad Falcon key, no BLS key), or it did reject the transaction.", body = ApiError),
        (status = 429, description = "`RateLimited`, or `EpochLimit`: this vote already had a submission this epoch.", body = ApiError),
        (status = 503, description = "RPC down, no stake set yet, or `NoPayer`.", body = ApiError),
    ))]
#[allow(dead_code)]
fn post_registration() {}

/// Submit a key action (the coordinator pays)
///
/// `action.type` is `rotate`, `set_bls_recovery`, `cancel_reregister`,
/// `finish_reregister` or `request_reregister`. The first three are signed by
/// the vote's current Falcon key; `request_reregister` carries a
/// BLS-authorized registration like `/v1/registrations`; `finish_reregister`
/// completes a pending re-registration after its waiting period (422
/// `TooEarly` before it). The coordinator checks the vote is staked and
/// registered (404), checks the action's preconditions against the onchain
/// key state (422: `NoPending`, `PendingMismatch`, `RecoveryDisabled`,
/// `TooEarly` and so on), then submits the transaction with its payer. Same
/// limits and 202 body as `/v1/registrations`.
#[utoipa::path(post, path = "/v1/key-actions", tag = "sidecar",
    request_body(content = KeyActionPost, description = "A key action for a vote."),
    responses(
        (status = 202, description = "Submitted. `confirmed` says whether it confirmed in time.", body = Submitted),
        (status = 400, description = "Malformed body.", body = ApiError),
        (status = 404, description = "`NotStaked` or `NotRegistered`.", body = ApiError),
        (status = 422, description = "The program would reject it, or it did reject the transaction.", body = ApiError),
        (status = 429, description = "`RateLimited`, or `EpochLimit`.", body = ApiError),
        (status = 503, description = "RPC down, no stake set yet, or `NoPayer`.", body = ApiError),
    ))]
#[allow(dead_code)]
fn post_key_action() {}

/// The onchain Latest checkpoint
///
/// Reads the program's `Latest` account through the coordinator's cached tip
/// (refreshed from RPC) and returns the slot of the last finalized checkpoint,
/// the address of its quorum account and its message hash. 404 `NoLatest`
/// when `Latest` is not initialized yet (the coordinator initializes it when it
/// has a payer), 503 when RPC is unavailable.
#[utoipa::path(get, path = "/v1/latest", tag = "reading", responses(
    (status = 200, description = "The onchain `Latest`.", body = LatestResponse),
    (status = 404, description = "`NoLatest`: not initialized.", body = ApiError),
    (status = 503, description = "`ChainUnavailable`.", body = ApiError),
))]
#[allow(dead_code)]
fn latest() {}

/// The coordinator's boot id
///
/// Returns the random 16-byte (hex) id the process made at startup, from
/// memory with no RPC call and no lock. Sidecars poll it between posts: when it
/// changes the coordinator restarted and lost its candidates, so they re-post
/// every signature still within 448 slots. It is the same value
/// `AttestationAccepted.boot_id` carries.
#[utoipa::path(get, path = "/v1/boot", tag = "sidecar", responses(
    (status = 200, description = "The boot id.", body = BootId),
))]
#[allow(dead_code)]
fn boot() {}

/// The status of the checkpoint at a slot
///
/// Looks up the candidates the coordinator holds for `slot` (several if
/// validators signed different messages for it) and returns the one the
/// onchain `Latest` points at, else one this coordinator finalized, else the one
/// with the most signed stake. `state` is the state machine described at
/// `POST /v1/attestations`; a candidate `Latest` has since passed or replaced
/// is reported `superseded`. `locked_stake` is the signed stake whose Falcon
/// keys are locked (BLS recovery off, no re-registration pending), as last
/// fetched. 404 `UnknownCheckpoint` when no candidate exists (never posted, or
/// purged after 448 slots).
#[utoipa::path(get, path = "/v1/checkpoints/{slot}", tag = "reading",
    params(("slot" = u64, Path, description = "The checkpoint's slot.", example = 1088)),
    responses(
        (status = 200, description = "The candidate's status.", body = CheckpointStatus),
        (status = 404, description = "`UnknownCheckpoint`.", body = ApiError),
    ))]
#[allow(dead_code)]
fn checkpoint() {}

/// Stream of checkpoint changes (Server-Sent Events)
///
/// A long-lived `text/event-stream`. Every event is named `checkpoint` and its
/// `data` is a `CheckpointEvent` as JSON. A change of a candidate's **state**
/// (or the finalizing transaction becoming known) is sent immediately. A
/// change of **stake** only (a new signer) is coalesced: at most one event per
/// candidate every 200 ms, and the last value is always delivered. A
/// `: keep-alive` comment is sent every 15 s of silence. Events come from a
/// broadcast channel of 1024 per subscriber: a subscriber that falls further
/// behind skips what it missed and carries on from the oldest event still held
/// (it does not slow others down), so clients that need the current state read
/// `/v1/checkpoints/{slot}` after a gap. There is no replay: a new
/// subscriber hears only changes from now on. On shutdown the coordinator
/// closes open streams after its grace period.
#[utoipa::path(get, path = "/v1/stream", tag = "reading", responses(
    (status = 200, description = "SSE stream. Each event is `event: checkpoint` with a `CheckpointEvent` as `data`.", content_type = "text/event-stream", body = CheckpointEvent),
))]
#[allow(dead_code)]
fn stream() {}
