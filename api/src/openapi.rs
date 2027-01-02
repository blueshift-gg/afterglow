//! The OpenAPI 3.1 document at `GET /openapi.json` and the Swagger UI at
//! `/docs`.
//!
//! The paths below are documentation-only stubs: the real handlers live in
//! [`crate::http`] (and [`crate::stream`]). A test checks that the document
//! lists exactly [`crate::http::ROUTES`] and that the schemas have the
//! property names the wire JSON has. The Swagger UI assets are vendored into
//! the `utoipa-swagger-ui` crate, so the page needs no network.

use afterglow_core::api::{CheckpointEvent, CheckpointState};
use axum::Router;
use utoipa::{OpenApi, ToSchema};
use utoipa_swagger_ui::SwaggerUi;

use crate::http::{
    Checkpoint, CheckpointDetail, PendingCheckpoint, RecentCheckpoint, Signer, Summary, Validator,
    ValidatorDetail,
};

/// The body of every error response.
#[derive(ToSchema)]
#[schema(examples(json!({"code": "UnknownCheckpoint", "message": "no finalized checkpoint at this slot"})))]
#[allow(dead_code)]
pub struct ApiError {
    /// Stable machine-readable name, e.g. `UnknownCheckpoint`.
    code: String,
    /// Human-readable explanation.
    message: String,
}

const OVERVIEW: &str = "\
Afterglow is a post-quantum finality layer for Solana. Validators' sidecars \
sign checkpoints (a finalized slot and its bank hash) with a Falcon-512 key \
registered onchain for their vote account, and a coordinator collects the \
signatures and has the Afterglow program verify them. The program finalizes \
a checkpoint when its signers hold at least 60% of the epoch's stake \
(`signed * 10000 >= total * 6000`). This service is the read-only API of \
one network: it holds no key and sends no transaction.

**Where the data comes from.**

- *The chain* (the source of truth). An indexer follows the program's \
transactions with a gap fill that pages `getSignaturesForAddress` back to \
the last transaction it processed and fetches each with `getTransaction`, \
applying them in order. It runs every 30 s, whenever a `logsSubscribe` \
websocket at `finalized` commitment announces a program transaction, and \
when that websocket errors or is silent for 60 s (it is pinged every \
20 s). Failed transactions are skipped; one that cannot be read is retried, \
never skipped. Same-slot key changes are ordered by their position in the \
block. From each transaction it decodes the program's events (inner \
`EMIT` instructions signed by the program's event authority): a \
`FinalizedEvent` when a quorum crosses 60% (slot, bank hash, epoch, signed \
and total stake, signer bitmap) and a `Signed` event when signers are added \
to an already final quorum. When the RPC omits `innerInstructions`, it \
reconstructs those checkpoints from top-level `open` and `verify` \
instructions and the epoch's stake set (if recovering from an already-final \
live `Quorum` account after a missed `open` or pruned stake set, `txs` \
attributes all previously unindexed ranks on the live account—including from \
earlier or later unindexed transactions up to the read slot—to the recovery \
transaction). It also decodes the registry instructions \
(`register`, `rotate`, `set_bls_recovery`, `request_reregister`, \
`cancel_reregister`, `finish_reregister`) into each Falcon key's history. \
History starts at the network's v2 program upgrade (`INDEX_FROM_SLOT`).
- *Snapshots* every 60 s: the epoch-stakes program's `current` and \
`previous` stake sets (each epoch stored once; a signer's rank in a \
checkpoint's bitmap is its index in that epoch's set), and every `FalconKey` \
account of every known vote account, read at its PDA (the current key state \
shown by `/v1/validators`). Known: every vote account `getVoteAccounts` lists, \
every vote in a stored stake set, and every vote of the last snapshot.
- *The coordinator's stream* (`/v1/stream`), for checkpoints still \
collecting signatures or final offchain only.

**Locked stake.** A Falcon key is *locked* when its BLS recovery is off and \
no BLS re-registration is pending: then a broken BLS key cannot replace it. \
A checkpoint's `locked_stake` is the stake of its signers whose keys were \
locked at the checkpoint's slot, replayed from the key history. A \
checkpoint is **PQ-final** when `locked_stake * 10000 >= total_stake * \
6000`. This is reported, not enforced: unlocked keys still count toward the \
program's 60%.

Indexed history is kept in Postgres, so a restart resumes from the last \
processed transaction. Errors are `{\"code\", \"message\"}` JSON, including \
400 for query or path values that do not parse.";

#[derive(OpenApi)]
#[openapi(
    info(title = "Afterglow API", license(name = "See the repository")),
    paths(health, metrics, summary, validators, validator, checkpoints, checkpoint, pending, stream),
    components(schemas(
        Summary,
        Validator,
        ValidatorDetail,
        RecentCheckpoint,
        Checkpoint,
        CheckpointDetail,
        PendingCheckpoint,
        Signer,
        CheckpointState,
        CheckpointEvent,
        ApiError,
    )),
    tags(
        (name = "checkpoints", description = "Finalized checkpoints and the live stream."),
        (name = "validators", description = "Registered vote accounts and their Falcon keys."),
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

/// `GET {base}/openapi.json` and the Swagger UI at `{base}/docs`.
pub fn docs_router(base: &str) -> Router {
    let mut doc = openapi();
    if !base.is_empty() {
        doc.servers = Some(vec![utoipa::openapi::Server::new(base)]);
    }
    Router::from(SwaggerUi::new(format!("{base}/docs")).url(format!("{base}/openapi.json"), doc))
}

/// Liveness and readiness
///
/// Answers 200 `ok` while healthy, from memory (no RPC, no database). It
/// answers 503 with a plain-text reason when the indexer's last gap fill
/// that reached the chain's finalized tip finished more than 5 minutes ago
/// (or none has yet, e.g. during the first backfill), or when the
/// connection to the coordinator's stream is down (it reconnects with
/// backoff from 1 s to 30 s). Both reasons are listed when both hold.
#[utoipa::path(get, path = "/health", tag = "operations", responses(
    (status = 200, description = "Healthy.", content_type = "text/plain", body = String, example = "ok\n"),
    (status = 503, description = "Indexer behind, or coordinator stream down. The body says which.", content_type = "text/plain", body = String, example = "indexer last reached the chain's tip 412s ago\n"),
))]
#[allow(dead_code)]
fn health() {}

/// Prometheus metrics
///
/// Text exposition format (version 0.0.4), from memory. Gauges:
/// `afterglow_api_indexed_slot` (slot of the newest transaction the gap fill
/// applied in order: the resume cursor); `afterglow_api_chain_slot` (the
/// finalized slot the last complete gap fill caught up to);
/// `afterglow_api_index_lag_seconds` (seconds since a gap fill last caught
/// up to a new finalized slot, `NaN` before the first); `afterglow_api_stream_up` (1 while connected to
/// the coordinator's stream).
#[utoipa::path(get, path = "/metrics", tag = "operations", responses(
    (status = 200, description = "Metrics in Prometheus text format.", content_type = "text/plain; version=0.0.4", body = String),
))]
#[allow(dead_code)]
fn metrics() {}

/// Network summary
///
/// Stakes are over the *current* stake set: the newest epoch the indexer
/// has stored from the epoch-stakes program. `registered_stake` sums the
/// stake of vote accounts that have a `FalconKey` account in the last
/// key snapshot (refreshed every 60 s); `locked_stake` sums
/// those whose key is locked in that snapshot (BLS recovery off, no
/// re-registration pending). `latest_finalized_slot` is the newest
/// checkpoint indexed from the chain (see the overview). `latest_final_offchain_slot`
/// is the newest slot the coordinator's stream reported `final_offchain`
/// (or `finalized`) since this process started; `null` until then.
/// `latest_pq_final_slot` is the newest finalized checkpoint stored with
/// `pq_final: true`: its signers whose keys were locked *at the
/// checkpoint's slot* (replayed from the indexed key history) hold 60% of
/// its total stake. Checkpoints whose epoch's stake set was never stored
/// cannot qualify.
#[utoipa::path(get, path = "/v1/summary", tag = "checkpoints", responses(
    (status = 200, description = "The summary.", body = Summary),
))]
#[allow(dead_code)]
fn summary() {}

/// Every registered vote account
///
/// One entry per `FalconKey` account in the last key
/// snapshot (refreshed every 60 s), sorted by stake, largest first.
/// `falcon_key_hash` is sha256 of the stored (prepared) key, as the sidecar's
/// `status` command prints it. `registered_slot`, `bls_recovery`,
/// `counter` and the pending re-registration are the account's fields;
/// `pending_reregister_epoch` is the first epoch the re-registration can be
/// finished in (requested epoch + 3, the program's `reregister_ready`).
/// `stake` is from the current epoch's stake set (0 if absent).
/// `last_signed_slot` is the newest finalized checkpoint whose signer
/// bitmap, or a later `Signed` event, has the vote's rank in that
/// checkpoint's epoch stake set. Empty until the first snapshot.
#[utoipa::path(get, path = "/v1/validators", tag = "validators", responses(
    (status = 200, description = "Registered vote accounts.", body = [Validator]),
))]
#[allow(dead_code)]
fn validators() {}

/// One registered vote account, with its recent checkpoints
///
/// The same entry as in `/v1/validators`, plus `recent`: the newest 50
/// finalized checkpoints, each with whether this vote's rank (in that
/// checkpoint's epoch stake set) is among its signers. `signed` is `null`
/// for a checkpoint whose epoch's stake set the API never stored (it
/// started after that set rotated out of `previous`). 404 `NotRegistered`
/// when the snapshot has no `FalconKey` for the vote; 400 `BadVote` when it
/// is not base58.
#[utoipa::path(get, path = "/v1/validators/{vote}", tag = "validators",
    params(("vote" = String, Path, description = "Vote account, base58.")),
    responses(
        (status = 200, description = "The vote account.", body = ValidatorDetail),
        (status = 400, description = "`BadVote`.", body = ApiError),
        (status = 404, description = "`NotRegistered`.", body = ApiError),
    ))]
#[allow(dead_code)]
fn validator() {}

/// Finalized checkpoints, newest first
///
/// Finalized checkpoints indexed from the chain (see the overview), newest slot
/// first, older than `before` if given; `limit` defaults to 50 and is
/// clamped to 1..=100. `signed_stake` is the newest of the finalization's
/// and later `Signed` events'; `signers` counts the ranks in the finalized
/// bitmap and every later `Signed` event. `locked_stake`, `unknown_stake`
/// and `pq_final` are the values the indexer stored for the checkpoint (see
/// the overview): signers' keys locked at the checkpoint's slot, signers
/// whose state then is unknown, and whether the locked stake meets 60%.
/// All three are `null` when the checkpoint's epoch stake set was never
/// stored, and for a checkpoint indexed within the last moments, before its
/// first derivation. `txs` are the finalizing transaction and then those
/// that added signers. 400 `BadQuery` when `before` or `limit` is not a
/// non-negative integer.
#[utoipa::path(get, path = "/v1/checkpoints", tag = "checkpoints",
    params(
        ("before" = Option<u64>, Query, description = "Only checkpoints with a smaller slot."),
        ("limit" = Option<u32>, Query, description = "At most this many (default 50, max 100)."),
    ),
    responses(
        (status = 200, description = "Checkpoints.", body = [Checkpoint]),
        (status = 400, description = "`BadQuery`.", body = ApiError),
    ))]
#[allow(dead_code)]
fn checkpoints() {}

/// One finalized checkpoint with its signers
///
/// As in `/v1/checkpoints`, with `signers` listing each rank, and the
/// locked, unknown and PQ-final figures computed for this request from the
/// signers' key history (the same rules as the stored ones). A rank is
/// resolved to its vote account and stake through the checkpoint's epoch
/// stake set, and `locked_at_the_time` is that key's state at the
/// checkpoint's slot, replayed from the registry instructions the indexer
/// decoded (`set_bls_recovery`, `request_reregister`, `cancel_reregister`,
/// `finish_reregister`; keys registered before the indexed history start
/// from their snapshotted account state once the indexer has caught up).
/// When the epoch's stake set was never stored, signers are listed by rank
/// with `vote`, `stake` and `locked_at_the_time` `null`;
/// `locked_at_the_time` is also `null` for a signer whose state then is
/// unknown (counted in `unknown_stake`). 404 `UnknownCheckpoint` when no
/// checkpoint was finalized at the slot; 400 `BadPath` when the slot is not
/// a non-negative integer.
#[utoipa::path(get, path = "/v1/checkpoints/{slot}", tag = "checkpoints",
    params(("slot" = u64, Path, description = "The checkpoint's slot.", example = 1088)),
    responses(
        (status = 200, description = "The checkpoint.", body = CheckpointDetail),
        (status = 400, description = "`BadPath`.", body = ApiError),
        (status = 404, description = "`UnknownCheckpoint`.", body = ApiError),
    ))]
#[allow(dead_code)]
fn checkpoint() {}

/// Checkpoints still collecting signatures
///
/// The checkpoints validators are signing now, offchain, newest slot first:
/// `pending` (verified signatures below 60% of the epoch's stake) and
/// `final_offchain` (at or above 60%, not yet finalized onchain). One row
/// per `(slot, message_hash)`, so competing bank hashes at one slot are
/// separate rows. From the coordinator's stream as the API holds it (kept
/// 448 slots behind the newest slot seen); empty while the stream is down
/// and after an API restart until events arrive. Percentages are of
/// `total_stake`, 0–100 with four decimals.
#[utoipa::path(get, path = "/v1/pending", tag = "checkpoints", responses(
    (status = 200, description = "Newest slot first.", body = [PendingCheckpoint]),
))]
#[allow(dead_code)]
fn pending() {}

/// Live checkpoint stream (Server-Sent Events)
///
/// The network coordinator's `/v1/stream`, passed through so clients need
/// only the API. A long-lived `text/event-stream`; every event is named
/// `checkpoint` and its `data` is a `CheckpointEvent` as JSON, exactly as the
/// coordinator sent it. It covers checkpoints still collecting signatures
/// (`pending`), final offchain (`final_offchain`: verified signatures hold 60%
/// of the epoch's stake, no transaction yet) and their end (`finalized`,
/// `expired`, `superseded`), including competing bank hashes at one slot,
/// which the program never finalizes but an offchain viewer sees as a
/// split. Unlike the coordinator's, a new subscriber first receives the
/// latest event of every candidate the API holds (one per `(slot,
/// message_hash)`, kept 448 slots behind the newest slot seen), then live
/// events. The API holds one connection to the coordinator and reconnects
/// with backoff (1 s doubling to 30 s) when it drops or is silent for 45 s;
/// subscribers stay connected meanwhile and hear nothing until it is back
/// (`/health` is red). Events go through a broadcast channel of 1024 per
/// subscriber: one that falls further behind skips what it missed. A
/// keep-alive comment is sent every 15 s of silence. Finalized history is
/// served from chain by `/v1/checkpoints`, not from this stream.
#[utoipa::path(get, path = "/v1/stream", tag = "checkpoints", responses(
    (status = 200, description = "SSE stream. Each event is `event: checkpoint` with a `CheckpointEvent` as `data`.", content_type = "text/event-stream", body = CheckpointEvent),
))]
#[allow(dead_code)]
fn stream() {}
