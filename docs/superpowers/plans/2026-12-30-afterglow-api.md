# afterglow-api Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** A read-only HTTP service, one per network, that serves checkpoint history, validator key state (including BLS recovery), locked stake and the live checkpoint stream.

**Architecture:** New workspace crate `api/` (binary `afterglow-api`) in the Afterglow repo. An indexer follows the program's transactions (websocket subscription plus `getSignaturesForAddress` gap fill), decodes finalization/Signed events and registry instructions into a `Store`, and snapshots stake sets per epoch. HTTP is axum. Postgres in production, an in-memory store in tests.

**Tech Stack:** Rust 2021, axum, tokio, sqlx (Postgres, `migrate!`), `solana-rpc-client` / `solana-pubsub-client` (versions already in the workspace lockfile), reqwest (SSE client for the coordinator stream).

**Spec:** `docs/superpowers/specs/2026-12-30-afterglow-split-design.md` (Part 5; Parts 2.3 and 3 for definitions).

**Depends on:** `2026-12-30-afterglow-core.md` complete (uses `afterglow::{FinalizedEvent, SignedEvent, EMIT, EVENT_AUTHORITY_SEED}`, `afterglow_core::api::CheckpointEvent`, `CheckpointState`).

## Global Constraints

- Branch `feat/api` from `feat/split` (or master once it is merged). No attribution lines in commits. No pushes or deploys without asking.
- The API never holds a key and never sends a transaction.
- **Locked** (spec 2.3): `bls_recovery == false` and no re-registration pending. "Locked at the time" uses the key's state at the checkpoint's slot.
- **PQ-final**: `locked_stake * 10000 >= total_stake * 6000`.
- History starts at the v2 program upgrade on each network (`index_from_slot` config); nothing older is fetched.
- `/health` is 503 when the indexer is more than 5 minutes behind the chain or the coordinator stream is down.
- The API serves `GET /openapi.json` and `GET /docs` (Swagger UI, vendored assets), generated with utoipa from the handlers and response types, the same pattern as the coordinator (follow-ups plan Task 1). Each operation's description explains where its data comes from: the indexer decoding program transactions, the coordinator stream passthrough, the getProgramAccounts snapshot, and how locked and pq-final are computed.
- Config by env (k8s): `RPC_URL`, `WS_URL`, `DATABASE_URL`, `COORDINATOR_URL`, `INDEX_FROM_SLOT`, `PORT` (default 8080), `CORS_ORIGINS` (default `*`).

## Review Focus

1. The websocket drops silently (no close frame) for minutes: the gap fill must still catch every transaction: `gap_fill_after_silent_disconnect` (Task 3).
2. A transaction that failed onchain (its logs still mention the program) must not be indexed: `failed_transactions_are_ignored` (Task 1).
3. A checkpoint whose epoch's stake set the API never snapshotted (API started after that epoch rolled out of `previous`): served with signers by rank and `vote: null`, not dropped or errored: `checkpoint_without_stake_set_lists_ranks` (Task 4).
4. The same transaction delivered twice (subscription and gap fill race): indexed once: `duplicate_transaction_is_idempotent` (Task 2).
5. The coordinator restarts: the API's `/v1/stream` reconnects and clients keep receiving events: `stream_reconnects_to_coordinator` (Task 5).

---

### Task 1: Decode transactions into records

**Files:**
- Create: `api/Cargo.toml`, `api/src/lib.rs`, `api/src/decode.rs`; add `api` to workspace members
- Test: `api/src/decode.rs` (unit tests)

**Interfaces:**
- Produces:
```rust
pub enum Record {
    Finalized { slot: u64, epoch: u64, quorum: Pubkey, message: [u8; MESSAGE_LEN], signed_stake: u64, total_stake: u64, bitmap: Vec<u8>, bitmap_len: u32, tx: Signature },
    Signed { quorum: Pubkey, ranks: Vec<u16>, signed_stake: u64, tx: Signature },
    Key { vote: Pubkey, slot: u64, change: KeyChange, tx: Signature },
}
pub enum KeyChange { Registered, Rotated, RecoverySet(bool), ReregisterRequested { epoch: u64 }, ReregisterCancelled, ReregisterFinished }
pub fn decode(tx: &EncodedConfirmedTransactionWithStatusMeta) -> Vec<Record>
```
- Rules: ignore transactions with `meta.err`. Events come from inner instructions whose program is `afterglow::ID` and data starts with `EMIT`; parse with `FinalizedEvent::parse` / `SignedEvent::parse`. Key changes come from top-level and inner instructions to `afterglow::ID` by first byte (`REGISTER`, `ROTATE`, `SET_BLS_RECOVERY` with its `enabled` byte, `REQUEST_REREGISTER`, `CANCEL_REREGISTER`, `FINISH_REREGISTER`); the vote is the instruction's vote account (account index per `crates/afterglow-client/src/ix.rs`). `ReregisterRequested.epoch` = the transaction slot's epoch (pending takes effect at `epoch + 2`, `reregister_ready`).

- [ ] **Step 1: Failing tests** (build transactions with `afterglow_client::ix` builders and a synthetic meta):

```rust
#[test] fn decodes_finalized_event_from_inner_instruction()
#[test] fn decodes_signed_event()
#[test] fn decodes_each_key_change()          // one case per KeyChange variant, vote and slot correct
#[test] fn failed_transactions_are_ignored()  // meta.err = Some(..) → empty
#[test] fn foreign_program_emit_is_ignored()  // same bytes from another program id → empty
```
- [ ] **Step 2: Run, see FAIL**: `cargo test -p afterglow-api decode`
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run, see PASS.**
- [ ] **Step 5: Commit**: `git commit -am "api: decode afterglow transactions into records"`

### Task 2: Store

**Files:**
- Create: `api/src/store.rs` (trait + `MemStore`), `api/src/pg.rs` (`PgStore`), `api/migrations/0001_init.sql`
- Test: `api/src/store.rs` tests (run against `MemStore` always, and against `PgStore` when `TEST_DATABASE_URL` is set)

**Interfaces:**
- Produces:
```rust
#[async_trait] pub trait Store: Send + Sync {
    async fn apply(&self, slot: u64, records: &[Record]) -> Result<()>;          // idempotent per tx signature
    async fn cursor(&self) -> Result<Option<(u64, Signature)>>;                  // newest processed tx
    async fn put_stake_set(&self, epoch: u64, entries: &[(Pubkey, u64)]) -> Result<()>; // rank = index
    async fn stake_set(&self, epoch: u64) -> Result<Option<Vec<(Pubkey, u64)>>>;
    async fn key_state_at(&self, vote: &Pubkey, slot: u64) -> Result<Option<KeyState>>;
    async fn validators(&self) -> Result<Vec<ValidatorRow>>;
    async fn checkpoints(&self, before: Option<u64>, limit: u32) -> Result<Vec<CheckpointRow>>;
    async fn checkpoint(&self, slot: u64) -> Result<Option<CheckpointRow>>;
}
pub struct KeyState { pub registered_slot: u64, pub bls_recovery: bool, pub pending_epoch: Option<u64>, pub counter: u64 }
impl KeyState { pub fn locked(&self) -> bool { !self.bls_recovery && self.pending_epoch.is_none() } }
```
  `ValidatorRow` and `CheckpointRow` carry exactly the fields of the Task 4 responses. `CheckpointRow.signers` is the union of the finalized bitmap and later `Signed` ranks.
- Tables: `txs(signature PK, slot)`, `checkpoints(slot PK, quorum, message, epoch, signed_stake, total_stake, finalized_tx)`, `checkpoint_signers(slot, rank, PK(slot, rank))`, `key_events(vote, slot, tx, change jsonb)`, `stake_sets(epoch, rank, vote, stake, PK(epoch, rank))`.

- [ ] **Step 1: Failing tests**

```rust
#[tokio::test] async fn duplicate_transaction_is_idempotent()
#[tokio::test] async fn key_state_at_replays_changes_up_to_slot() // register@10, recovery off@20, request@30 → at 25 locked, at 35 not locked
#[tokio::test] async fn late_signed_ranks_join_checkpoint_signers()
#[tokio::test] async fn checkpoints_page_newest_first()
```
- [ ] **Step 2: Run, see FAIL**: `cargo test -p afterglow-api store` (and with `TEST_DATABASE_URL` for `PgStore`).
- [ ] **Step 3: Implement** both stores; `sqlx::migrate!("./migrations")` at `PgStore::connect`.
- [ ] **Step 4: Run, see PASS** for `MemStore`; for `PgStore` run against a local Postgres (`docker run -e POSTGRES_PASSWORD=x -p 5432:5432 postgres:16`) and record the result in the task report.
- [ ] **Step 5: Commit**: `git commit -am "api: store (memory and Postgres)"`

### Task 3: Indexer

**Files:**
- Create: `api/src/indexer.rs`, `api/src/chain.rs` (trait over the RPC calls, with a fake for tests)
- Test: `api/src/indexer.rs` tests

**Interfaces:**
- Consumes: `decode`, `Store`.
- Produces: `pub async fn run(chain: impl Chain, store: Arc<dyn Store>, from_slot: u64, health: Arc<Health>) -> Result<()>` and `Health { last_indexed_unix_ms, chain_slot, stream_up }`.
- Behaviour:
  - Gap fill: `getSignaturesForAddress(afterglow::ID, until = cursor, before = …)` paging back to the cursor (or to `from_slot` on an empty store), oldest first, `getTransaction` each (finalized commitment, max supported version 0/1), `store.apply`.
  - Live: `logsSubscribe(mentions afterglow::ID, finalized)`; each notification's signature → `getTransaction` → `apply`. A gap fill also runs every 30 s and after any websocket error or 60 s without a notification, so a silent drop costs at most a minute.
  - Stake sets: every 60 s read epoch-stakes `current` and `previous` (`afterglow::stakes::StakeSet::parse`), `put_stake_set` for each epoch not stored yet.

- [ ] **Step 1: Failing tests** (fake chain):

```rust
#[tokio::test] async fn gap_fill_indexes_from_start_slot_oldest_first()
#[tokio::test] async fn gap_fill_after_silent_disconnect()   // subscription yields nothing; 3 txs appear; after the 30 s tick (tokio::time::pause) all 3 stored
#[tokio::test] async fn snapshots_each_new_epoch_once()
```
- [ ] **Step 2: Run, see FAIL**: `cargo test -p afterglow-api indexer`
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run, see PASS.**
- [ ] **Step 5: Commit**: `git commit -am "api: indexer with subscription, gap fill and stake snapshots"`

### Task 4: HTTP endpoints

**Files:**
- Create: `api/src/http.rs`, `api/src/main.rs`, `api/src/config.rs`
- Test: `api/src/http.rs` tests (MemStore + oneshot requests)

**Interfaces:**
- Responses (JSON, snake_case; pubkeys base58, hashes hex):
  - `GET /v1/summary` → `{ registered_stake, locked_stake, total_stake, epoch, latest_finalized_slot, latest_final_offchain_slot, latest_pq_final_slot }` (stakes over the current epoch's set; `latest_final_offchain_slot` from the stream state, Task 5; `latest_pq_final_slot` = newest checkpoint whose locked stake at the time meets 60%).
  - `GET /v1/validators` → `[{ vote, falcon_key_hash, registered_slot, bls_recovery, pending_reregister_epoch, counter, stake, last_signed_slot, locked }]` (`falcon_key_hash` from `getProgramAccounts` snapshot refreshed every 60 s; `pending_reregister_epoch` = the epoch it can be finished, request epoch + 2).
  - `GET /v1/validators/{vote}` → the same object plus `recent: [{ slot, signed: bool }]` for the last 50 checkpoints.
  - `GET /v1/checkpoints?before=&limit=` (limit default 50, max 500) → `[{ slot, bank_hash, epoch, state: "finalized", signed_stake, locked_stake, total_stake, signers, txs }]`.
  - `GET /v1/checkpoints/{slot}` → one, plus `signers: [{ rank, vote|null, stake|null, locked_at_the_time|null }]`.
  - `/health` (spec rule) and `/metrics` (Prometheus: indexed slot, lag seconds, stream up).
- CORS from `CORS_ORIGINS`.

- [ ] **Step 1: Failing tests**

```rust
#[tokio::test] async fn summary_reports_locked_and_pq_final()
#[tokio::test] async fn validators_show_bls_recovery_and_pending()
#[tokio::test] async fn checkpoint_detail_lists_signers_with_locked_at_the_time()
#[tokio::test] async fn checkpoint_without_stake_set_lists_ranks()  // vote/stake/locked null, 200
#[tokio::test] async fn health_red_when_indexer_lags_5_minutes()
#[tokio::test] async fn openapi_documents_every_route()   // set of (method, path) in /openapi.json == the router's
#[tokio::test] async fn docs_page_is_served_offline()      // /docs 200 html, no external script src
```
- [ ] **Step 2: Run, see FAIL.** `cargo test -p afterglow-api http`
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run, see PASS.**
- [ ] **Step 5: Commit**: `git commit -am "api: HTTP endpoints"`

### Task 5: Coordinator stream passthrough

**Files:**
- Create: `api/src/stream.rs`
- Modify: `api/src/http.rs` (route), `api/src/main.rs`
- Test: `api/src/stream.rs` tests (a local axum server standing in for the coordinator)

**Interfaces:**
- Consumes: `afterglow_core::api::CheckpointEvent` from `COORDINATOR_URL/v1/stream`.
- Produces: `GET /v1/stream` re-broadcasting the same events (`broadcast` channel, capacity 1024); keeps the newest `final_offchain` slot for `/v1/summary`; also passes through events for competing candidates (spec 5.1). Reconnects with backoff 1 s → 30 s; `Health.stream_up` false while disconnected.
- Notes from the core plan's reviews: upsert stream events by `(slot, message_hash)` (duplicate `finalized` events can arrive, the second carrying `tx`); aged-out candidates emit `expired`, but a coordinator restart drops its candidates without an event, so age out non-terminal rows by slot after 448 slots.

- [ ] **Step 1: Failing tests**

```rust
#[tokio::test] async fn stream_relays_coordinator_events()
#[tokio::test] async fn stream_reconnects_to_coordinator()   // stop and restart the stand-in; a client connected to the API receives events from both sessions
#[tokio::test] async fn summary_tracks_latest_final_offchain()
```
- [ ] **Step 2: Run, see FAIL.** `cargo test -p afterglow-api stream_`
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Full workspace tests**: `cargo test --workspace` → pass.
- [ ] **Step 5: Commit**: `git commit -am "api: relay the coordinator stream"`
