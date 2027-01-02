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
use afterglow_core::Cadence;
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
        cadence, checkpoint, stream
    ),
    components(schemas(
        AttestationPost,
        AttestationAccepted,
        BootId,
        Cadence,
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
/// Answers 200 `ok` while the coordinator is healthy. Each call reads the tip
/// (from the cache, refreshed from RPC once it is older than its TTL). It answers 503 with a plain-text reason when RPC has shown no
/// new slot for `slot_stale_after` (60 s by default) or, when the coordinator
/// has a payer, when the payer's balance is below `low_balance_lamports`.
/// A failed balance read alone does not turn it red: RPC that stays down fails
/// the slot check instead.
#[utoipa::path(get, path = "/health", tag = "operations", responses(
    (status = 200, description = "Healthy.", content_type = "text/plain", body = String, example = "ok\n"),
    (status = 503, description = "No new slot from RPC for `slot_stale_after`, or the payer's balance is low or not read yet. The body says which.", content_type = "text/plain", body = String, example = "no new slot from RPC for 75s\n"),
))]
#[allow(dead_code)]
fn health() {}

/// Prometheus metrics
///
/// Text exposition format (version 0.0.4), all prefixed `afterglow_coordinator_`.
/// Counters: `attestations_accepted_total`; `attestations_rejected_total`
/// (one series per rejection code, label `code`); `falcon_key_refetches_total`
/// (signature checks that failed with the cached key and triggered a refetch);
/// `equivocations_total` (a vote signed a second message for a slot it had
/// signed); `finalized_total` (quorums the finalizer made final);
/// `finalize_giveups_total` (candidates given up after repeated failed
/// finalization attempts); `tx_failures_total` (transactions that landed with an
/// error); `epochs_without_stake_set_total` (epochs whose stake set was found
/// missing, each counted once). Gauges: `candidates` (held now, set at scrape
/// time); `finalize_latency_slots` (slots from the last finalized checkpoint to
/// the tip when it finalized); `payer_balance_lamports` (as last read; absent without a payer). All are
/// in-memory atomics and reset on restart.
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
///    `NotNewerThanLatest`. Then the **checkpoint**: a slot that is not a
///    multiple of the cadence's modulo (`GET /v1/cadence`) is 422
///    `NotACheckpoint`.
/// 5. **Stake.** The vote must be in the stake set of the slot's epoch: 503
///    `NoStakeSet` if that set is not published yet, 404 `NotStaked` if the
///    vote is not in it.
/// 6. **Falcon key cache.** The vote's registered key is cached and refetched
///    after the key TTL (10 minutes by default). Fetches are rate limited per
///    vote and globally (429 `RateLimited`). A vote with no Falcon key at all
///    is 404 `NotRegistered`.
/// 7. **Duplicates and the per-window cap.** A vote that already signed this
///    candidate with its current key, with the same signature bytes, is a
///    duplicate (409), answered without verifying. A vote may sign at most 2
///    different candidates per checkpoint slot: a third is 422
///    `TooManyCandidates`.
/// 8. **Signature.** Falcon-512 verification against the cached key. If a
///    cached key fails it is refetched once in case it was rotated. A bad
///    signature is 422 `BadSignature`. Then, if the key was registered after
///    the checkpoint slot, 404 `NotRegistered`.
/// 9. **Store.** Under the state lock the key's generation and the
///    duplicate/cap checks are re-done: if the key changed meanwhile the post
///    is 503 `KeyChanged` (retry). Two messages from one vote for one slot are
///    both kept and counted as equivocation.
///
/// **Stake accrues** per candidate `(slot, sha256(message))`: each verified
/// signature adds its vote's stake once. When a vote posts again for the same
/// candidate under a new key (its key was replaced), the signature made under
/// the old key is replaced and its stake counted once.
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
/// signed offline. In order, the coordinator: requires a payer (503
/// `NoPayer`); checks the Falcon key is a valid 897-byte key (400
/// `BadEncoding`, 422 `BadFalconKey`); checks the vote is in the stake set of
/// the current epoch, or of the previous epoch while the current one is not
/// published yet (404 `NotStaked`, 503 `NoStakeSet`); checks the vote's
/// BLS-authorized allowance for the epoch is unused (429 `EpochLimit`); checks
/// the vote has no Falcon key yet (409 `AlreadyRegistered`); and checks the
/// BLS signature and hints against the vote account's BLS key (422
/// `NoBlsKey`, `BadSignature`). Then it takes a global rate-limit token, builds
/// the program's register transaction, signs it with its payer, sends it and
/// waits for confirmation. Callers are also rate limited per IP (429
/// `RateLimited`).
///
/// **Allowance.** Each vote gets one BLS-authorized and one Falcon-signed paid
/// submission per epoch. A registration uses the BLS one. It is released when
/// the transaction is not confirmed (202 with `confirmed: false`) or cannot be
/// sent, and stays used when the transaction fails onchain (422
/// `TransactionFailed`), since that cost the payer a fee. Everything the
/// program checks is checked first, so a request it would reject costs no fee
/// and does not use the allowance.
#[utoipa::path(post, path = "/v1/registrations", tag = "sidecar",
    request_body(content = SignedRegistration, description = "A Falcon key with the vote's BLS authorization."),
    responses(
        (status = 202, description = "Submitted. `confirmed` says whether it confirmed in time.", body = Submitted),
        (status = 400, description = "Malformed body.", body = ApiError),
        (status = 404, description = "`NotStaked`: not in the epoch's stake set (or the previous epoch's, while the current one is not published).", body = ApiError),
        (status = 409, description = "`AlreadyRegistered`.", body = ApiError),
        (status = 422, description = "The program would reject it (bad BLS signature or hints, bad Falcon key, no BLS key), or it did reject the transaction.", body = ApiError),
        (status = 429, description = "`RateLimited`, or `EpochLimit`: this vote already used its BLS-authorized allowance this epoch.", body = ApiError),
        (status = 503, description = "RPC down, no stake set yet, or `NoPayer`.", body = ApiError),
    ))]
#[allow(dead_code)]
fn post_registration() {}

/// Submit a key action (the coordinator pays)
///
/// `action.type` is `rotate`, `set_bls_recovery`, `cancel_reregister`,
/// `finish_reregister` or `request_reregister`. `rotate`, `set_bls_recovery`
/// and `cancel_reregister` are signed by the vote's current Falcon key.
/// `request_reregister` carries a BLS-authorized registration (its `vote` must
/// match the request's, else 400) and needs BLS recovery on. `finish_reregister`
/// needs no signature: it completes the pending re-registration with the
/// pending key once the delay has passed.
///
/// In order, the coordinator: requires a payer (503 `NoPayer`); parses the
/// action (400 `BadEncoding`, 422 `BadFalconKey`); checks the vote is in the
/// stake set of the current epoch, or of the previous epoch while the current
/// one is not published yet (404 `NotStaked`, 503 `NoStakeSet`); checks the
/// allowance (below, 429 `EpochLimit`); checks the vote has a Falcon key (404
/// `NotRegistered`); then checks what the program would, against the onchain
/// key state: 422 `BadSignature` (Falcon signature or BLS signature/hints
/// wrong), `NoBlsKey`, `NoPending` (cancel or finish with nothing pending),
/// `PendingMismatch` (finish with a key other than the pending one),
/// `RecoveryDisabled` (request, or turn off, while BLS recovery is off) and `TooEarly`
/// (finish before the re-registration delay of two full epochs has passed, or
/// request when one is already pending from this epoch). It then simulates the
/// transaction: 422 `TooEarly` for a rotation within 10,000 slots of the last
/// key change (registration included), `TransactionFailed` for anything else the
/// program refuses, neither using the allowance. Then it sends the transaction with its payer, as `/v1/registrations` does, with the same
/// per-IP and global rate limits and the same 202 body.
///
/// **Allowance.** One BLS-authorized paid submission per vote per epoch:
/// `finish_reregister` or `request_reregister`. It is released when the
/// transaction is not confirmed or cannot be sent, and stays used when it fails
/// onchain (422 `TransactionFailed`). The Falcon-signed actions have none, only
/// the program's own limits, and one at a time is submitted per vote (429
/// `RateLimited`). `set_bls_recovery` only turns recovery off (422 `OneWay`
/// otherwise), for good (422 `RecoveryDisabled` if it already is).
#[utoipa::path(post, path = "/v1/key-actions", tag = "sidecar",
    request_body(content = KeyActionPost, description = "A key action for a vote."),
    responses(
        (status = 202, description = "Submitted. `confirmed` says whether it confirmed in time.", body = Submitted),
        (status = 400, description = "Malformed body.", body = ApiError),
        (status = 404, description = "`NotStaked` or `NotRegistered`.", body = ApiError),
        (status = 422, description = "The program would reject it (`BadSignature`, `BadFalconKey`, `NoBlsKey`, `NoPending`, `PendingMismatch`, `RecoveryDisabled`, `OneWay`, `TooEarly`), or it did reject the transaction (`TransactionFailed`).", body = ApiError),
        (status = 429, description = "`RateLimited`, or `EpochLimit` (this vote already used this authorization's allowance this epoch).", body = ApiError),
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

/// The checkpoint cadence
///
/// Which slots sidecars sign: the multiples of `modulo`, exactly (a skipped
/// multiple has no checkpoint). Sidecars read this at the start of each
/// session, when the coordinator restarts and every minute, and sign
/// nothing until they have it; the coordinator refuses other slots. Answered
/// from memory, with no RPC call. The program does not depend on it.
#[utoipa::path(get, path = "/v1/cadence", tag = "sidecar", responses(
    (status = 200, description = "The cadence.", body = Cadence),
))]
#[allow(dead_code)]
fn cadence() {}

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
/// keep-alive comment line is sent every 15 s of silence. Events come from a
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
