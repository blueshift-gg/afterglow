# Afterglow Aggregator Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Build `afterglow-aggregator`: an HTTP service that registers validators' ML-DSA-44 keys, accepts and verifies attestations from the plugin, tracks stake per epoch, decides when a slot is PQ-finalized, and serves bundles that anyone can verify offline.

**Architecture:** `afterglow-core` gains the two new byte formats (epoch registry entries with a chained hash, and the binary bundle) plus an offline `verify_bundle`, so consumers never depend on the aggregator crate. The aggregator is an axum service over Postgres (metadata and a hot window of raw signatures) and an `object_store` backend (S3 in production, local filesystem or in-memory in dev and tests). `POST /v1/attestations` only checks registration, rate limit and slot range, then durably enqueues rows. A worker claims pending rows, verifies them on a rayon pool, and advances each slot's state machine under a row lock. When a slot first crosses the threshold, its bundle is frozen and written once to the object store. A stake poller snapshots each epoch's stake from Solana RPC and opens that epoch's registry. A pruner archives late signatures and conflict evidence, then deletes raw rows older than the hot window.

**Tech Stack:** Rust (workspace toolchain 1.99.1), `tokio`, `axum` 0.8, `sqlx` 0.9 (postgres, runtime-tokio, rustls, migrate, macros for `#[sqlx::test]` only; runtime-checked `query`/`query_as`, never the compile-time `query!` macros), `object_store` 0.14 (`aws` feature), `reqwest` 0.13 async (`json` feature) for RPC, `solana-epoch-schedule` 3, `rayon`, `tower-http` (body limit, trace), `toml`, `chrono` (sqlx `chrono` feature), `tracing` + `tracing-subscriber`, `metrics` + `metrics-exporter-prometheus`, `mockito` (RPC tests), `tower::ServiceExt` (handler tests).

**Spec:** `docs/superpowers/specs/2026-12-22-afterglow-design.md` (Aggregator behavior, Registration, Stack). Core/plugin are already on `master`; reuse `afterglow-core` types: `Attestation::message_bytes`, `verify_attestation`, `registration::{parse, verify_identity_signature}`, `api::{RegistrationRequest, AttestationBatch, AttestationWire, PATH_*}`, `encoding::{b58_32, b58_64, b64}`.

## Spec change in this plan (needs the user's approval)

The spec says any second distinct signed message makes a slot `conflicting` forever. Then any one staked validator, however small, could sign a junk message for every slot and stop all PQ finality. **This plan instead:** a slot is `conflicting` only when a second message has signatures from at least `conflict_threshold_bps` of total stake (default 2000 = 20%, Alpenglow's Byzantine bound). Smaller minority messages are kept as evidence and shown in the slot status as `disputed`, but they don't block finalization. Equivocators are still excluded from every tally for that slot, as the spec says. If the user rejects this, set the default to 1 bps (the spec's rule) and drop the `disputed` field.

## Global Constraints

- Signed message and verification: exactly `afterglow_core::crypto::verify_attestation(pk, &Attestation, &genesis, sig)`. The aggregator never re-implements message bytes.
- The configured `genesis_hash` must equal the RPC node's `getGenesisHash` at startup, or the process exits non-zero.
- Threshold: `signed_stake * 10_000 >= total_stake * threshold_bps` in u128 arithmetic; `total_stake > 0` required. Default `threshold_bps = 6000`.
- Stake: per epoch, from `getVoteAccounts` (`current` + `delinquent`), `activatedStake` summed by `nodePubkey`; total = sum over all vote accounts. A snapshot for epoch E is valid only if `getEpochInfo().epoch == E` both before and after the `getVoteAccounts` call. Stake is never borrowed across epochs.
- Bundles are immutable: written with `PutMode::Create`; never rewritten. Late signatures never change a bundle.
- Unregistered identities are rejected before any ML-DSA work. Batches are acknowledged (202) only after the rows are committed to Postgres.
- JSON: 32-byte values base58, 64-byte signatures base58, ML-DSA keys and signatures padded standard base64, u64 as JSON numbers. Errors: `{"error": "<snake_case_code>", "message": "<human text>"}`.
- Response types live in `afterglow-core::api` and do **not** use `deny_unknown_fields` (clients must tolerate new fields); request types keep it.
- u64 slots/stakes are stored as Postgres `BIGINT`; values above `i64::MAX` are rejected at the boundary, never wrapped.
- Single aggregator instance. Postgres advisory lock `1` serializes registry appends (registration and snapshot both take `pg_advisory_xact_lock(1)`).
- Tests needing Postgres use `#[sqlx::test(migrator = "afterglow_aggregator::db::MIGRATOR")]` and `DATABASE_URL`; `scripts/dev-postgres.sh` provides one. Core and plugin tests must still pass without `DATABASE_URL`.
- `cargo clippy --workspace --all-targets -- -D warnings` and `cargo fmt --check` clean after every task.

## Review Focus

- **Junk signature front-running:** someone posts a batch claiming identity X with X's exact (slot, block_id, bank_hash) but a garbage signature, just before X's real one. Expected: X's real attestation still lands. The dedup key includes the SHA-256 of the signature, the junk row is deleted as invalid, and X's row counts. Test in Task 7 (`invalid_signature_deleted_and_counted`).
- **Crash between bundle write and commit:** the object exists but the slot is still `pending`. Expected: on retry the worker adopts the existing object (same message) instead of failing or writing a different bundle. Test in Task 7.
- **Epoch boundary:** attestations for epoch E+1 arrive before E+1's snapshot. Expected: they stay pending and are processed once the snapshot exists. If epoch E was missed entirely and the current epoch has moved past it, its slots become `no_stake_snapshot`. Tests in Task 7.
- **Key rotation mid-epoch:** attestations enqueued before a rotation verify against the old key; after it, the new key. The registry gets an appended index, and a bundle names whichever index signed. Tests in Tasks 4 and 7.
- **Plugin retries after a timeout:** the same batch is sent twice. Expected: 202 both times; each attestation counts once. Test in Task 5.

---

### Task 1: Core — epoch registry and bundle formats, offline verification

**Files:**
- Create: `crates/afterglow-core/src/registry.rs`, `crates/afterglow-core/src/bundle.rs`
- Modify: `crates/afterglow-core/src/lib.rs` (add modules)
- Test: unit tests in both files; `crates/afterglow-core/tests/bundle_verify.rs`

**Interfaces:**
- Produces (registry.rs):
  - `pub struct RegistryEntry { pub index: u32, pub identity: [u8; 32], pub stake: u64, pub mldsa44_public_key: Vec<u8>, pub registration_message: String, pub identity_signature: [u8; 64] }`
  - `RegistryEntry::encode(&self) -> Vec<u8>`: `index u32 LE ‖ identity[32] ‖ stake u64 LE ‖ pk_len u16 LE ‖ pk ‖ msg_len u32 LE ‖ msg UTF-8 ‖ identity_signature[64]`
  - `pub fn registry_root(genesis: &[u8; 32], epoch: u64) -> [u8; 32]` = SHA-256(`b"afterglow-registry"` ‖ `0x01` ‖ genesis ‖ epoch u64 LE)
  - `pub fn chain(prev: &[u8; 32], entry: &RegistryEntry) -> [u8; 32]` = SHA-256(prev ‖ entry.encode())
  - `pub fn registry_hash(genesis: &[u8; 32], epoch: u64, entries: &[RegistryEntry]) -> [u8; 32]` (fold of `chain` from `registry_root`)
  - `pub fn verify_entry(e: &RegistryEntry, genesis: &[u8; 32]) -> Result<(), RegistryError>`: `registration::parse(msg, pk)` succeeds, its genesis and identity equal the entry's, `verify_identity_signature` is true.
- Produces (bundle.rs):
  - `pub struct Bundle { pub genesis_hash: [u8; 32], pub epoch: u64, pub attestation: Attestation, pub threshold_bps: u16, pub total_stake: u64, pub signed_stake: u64, pub registry_len: u32, pub registry_hash: [u8; 32], pub signers: Vec<(u32, Vec<u8>)> }` (signers strictly ascending by index; each sig 2420 bytes)
  - `Bundle::encode(&self) -> Vec<u8>`, `Bundle::decode(&[u8]) -> Result<Bundle, BundleError>`
  - `pub fn verify_bundle(b: &Bundle, registry: &[RegistryEntry], trusted_stakes: &HashMap<[u8; 32], u64>, trusted_total: u64, min_threshold_bps: u16) -> Result<u64, BundleError>` returning the verified signed stake.
  - `pub enum BundleError` with at least `Truncated, TrailingBytes, BadMagic, UnsupportedVersion(u8), PaddingBitsSet, IndexOutOfRange(u32), RegistryTooShort, RegistryHashMismatch, BadRegistryEntry(u32), BadSignature(u32), BelowThreshold { signed: u64, required: u64 }`.

Binary bundle layout (version 1), all integers LE:
`b"AGLWBNDL"` ‖ `0x01` ‖ genesis[32] ‖ epoch u64 ‖ slot u64 ‖ block_id[32] ‖ bank_hash[32] ‖ threshold_bps u16 ‖ total_stake u64 ‖ signed_stake u64 ‖ registry_len u32 ‖ registry_hash[32] ‖ bitmap[ceil(registry_len/8)] (bit i = `byte[i/8] >> (i%8) & 1`) ‖ one 2420-byte signature per set bit, ascending index.

`verify_bundle` rules, in order: `registry.len() >= registry_len`; `registry[i].index == i` for the prefix; `registry_hash(genesis, epoch, &registry[..len]) == b.registry_hash`; every prefix entry passes `verify_entry`; every signer index `< registry_len` and its signature verifies with `verify_attestation`. Signed stake = sum of `trusted_stakes` over **distinct identities** among signers. Require `signed * 10_000 >= trusted_total * max(b.threshold_bps, min_threshold_bps)` (u128). The bundle's own `total_stake`/`signed_stake` are informational and never trusted.

- [ ] **Step 1: Write failing tests**
  - `registry.rs`: `entry_encoding_layout` (exact bytes for a small entry: offsets of index, stake, pk_len, msg_len); `hash_chain_is_prefix_stable` (`registry_hash` of first 2 of 3 entries equals `chain(chain(root, e0), e1)`; appending e2 changes it; different epoch or genesis changes root); `verify_entry_rejects_wrong_genesis_identity_or_sig`.
  - `bundle.rs`: `roundtrip` (3 signers at indices 0, 5, 9 of registry_len 10 → encode → decode equal; encoded length = 8+1+32+8+8+32+32+2+8+8+4+32+2+3·2420); `decode_rejects` (truncated, trailing byte, bad magic, version 2, padding bit 10 set with registry_len 10, signer count ≠ popcount).
  - `tests/bundle_verify.rs` with real keys: build 4 registry entries from `AttestationSigner::from_seed([i; 32])` and `solana_keypair::Keypair` signing the off-chain registration message (reuse the approach in `crates/afterglow-cli/tests/cli.rs`). Tests: `valid_bundle_verifies` (stakes 40/30/20/10, signers 0,1 → 70 ≥ 60%); `below_threshold` (signer 0 only → `BelowThreshold`); `min_threshold_overrides_bundle` (bundle says 3000, caller min 6000, signers 0 → error); `duplicate_identity_counted_once` (entries 0 and 4 share an identity after rotation, both signed: stake counted once); `tampered_signature`, `registry_hash_mismatch`, `forged_registry_entry` (bad Ed25519 sig) each return their error; `untrusted_bundle_stake_ignored` (bundle claims signed_stake = total, real signers below threshold → error).
- [ ] **Step 2:** `cargo test -p afterglow-core` → new tests fail to compile.
- [ ] **Step 3:** Implement both modules.
- [ ] **Step 4:** `cargo test -p afterglow-core` → all pass (existing 68 workspace tests still pass).
- [ ] **Step 5:** Commit `feat(core): epoch registry hash chain, binary bundle, offline verify_bundle`.

---

### Task 2: Aggregator crate scaffold — config, schema, dev Postgres, epoch math

**Files:**
- Create: `crates/afterglow-aggregator/{Cargo.toml, src/lib.rs, src/main.rs, src/config.rs, src/db.rs, src/epoch.rs, migrations/0001_init.sql}`, `scripts/dev-postgres.sh`, `examples/aggregator.toml`
- Modify: root `Cargo.toml` (member + workspace deps), `.gitignore` (nothing new needed if data lives under `target/`)
- Test: unit tests in `config.rs`, `epoch.rs`; `crates/afterglow-aggregator/tests/db.rs`

**Interfaces:**
- Produces:
  - `config::Config` (TOML, `deny_unknown_fields`), `Config::load(path: &Path) -> anyhow::Result<Config>` (env `AFTERGLOW_DATABASE_URL` overrides `database_url`), `Config::validate(&self) -> anyhow::Result<()>`.
  - Fields and defaults: `listen_addr = "0.0.0.0:8080"`, `database_url` (required), `genesis_hash` (base58, required → `[u8; 32]`), `rpc_url` (required), `threshold_bps = 6000`, `conflict_threshold_bps = 2000`, `hot_window_secs = 604800`, `workers = 2`, `claim_batch = 512`, `max_batch_items = 256`, `rate_limit_per_sec = 50`, `rate_limit_burst = 20000`, `min_rotation_interval_secs = 600`, `max_clock_skew_secs = 300`, `stake_poll_secs = 30`, `prune_interval_secs = 300`, `object_store = { kind = "local", path = "..." } | { kind = "s3", bucket, region, endpoint = optional, allow_http = false }` (S3 credentials from the standard AWS env vars via `AmazonS3Builder::from_env()`).
  - `validate`: `1 <= threshold_bps <= 10000`, `1 <= conflict_threshold_bps <= 10000`, every count/interval > 0, `max_batch_items <= 4096`.
  - `db::MIGRATOR: sqlx::migrate::Migrator` (`sqlx::migrate!("./migrations")`), `db::connect(url: &str) -> anyhow::Result<PgPool>` (runs migrations).
  - `epoch::EpochClock { schedule: solana_epoch_schedule::EpochSchedule }` with `epoch_of(slot: u64) -> u64`, and `epoch::ChainView { clock: EpochClock, current_epoch: AtomicU64 }` where `u64::MAX` means unknown; `current() -> Option<u64>`, `set_current(u64)`.
- `main.rs` for now: parse `--config <path>` with clap, load and validate config, connect DB, print "ready" via tracing, exit. Wiring comes in Task 10.

Schema (`0001_init.sql`), the decision record. Keep column names exactly:

```sql
CREATE TABLE registrations (
  id BIGSERIAL PRIMARY KEY, identity BYTEA NOT NULL, mldsa44_public_key BYTEA NOT NULL,
  message TEXT NOT NULL, identity_signature BYTEA NOT NULL, timestamp BIGINT NOT NULL,
  received_at TIMESTAMPTZ NOT NULL DEFAULT now());
CREATE INDEX registrations_identity ON registrations (identity, id DESC);
CREATE TABLE epochs (epoch BIGINT PRIMARY KEY, total_stake BIGINT NOT NULL, fetched_at TIMESTAMPTZ NOT NULL DEFAULT now());
CREATE TABLE epoch_stakes (epoch BIGINT NOT NULL REFERENCES epochs, identity BYTEA NOT NULL, stake BIGINT NOT NULL, PRIMARY KEY (epoch, identity));
CREATE TABLE registry_entries (
  epoch BIGINT NOT NULL REFERENCES epochs, idx INTEGER NOT NULL, registration_id BIGINT NOT NULL REFERENCES registrations,
  stake BIGINT NOT NULL, hash_after BYTEA NOT NULL, PRIMARY KEY (epoch, idx), UNIQUE (epoch, registration_id));
CREATE TABLE attestations (
  id BIGSERIAL PRIMARY KEY, identity BYTEA NOT NULL, registration_id BIGINT NOT NULL REFERENCES registrations,
  slot BIGINT NOT NULL, epoch BIGINT NOT NULL, block_id BYTEA NOT NULL, bank_hash BYTEA NOT NULL,
  signature BYTEA NOT NULL, sig_sha256 BYTEA NOT NULL, state SMALLINT NOT NULL DEFAULT 0,  -- 0 pending, 1 valid
  signer_index INTEGER, in_bundle BOOLEAN NOT NULL DEFAULT false, received_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  UNIQUE (slot, identity, block_id, bank_hash, sig_sha256));
CREATE INDEX attestations_pending ON attestations (id) WHERE state = 0;
CREATE INDEX attestations_slot ON attestations (slot);
CREATE INDEX attestations_received ON attestations (received_at);
CREATE TABLE slots (
  slot BIGINT PRIMARY KEY, epoch BIGINT NOT NULL, status SMALLINT NOT NULL,  -- 0 pending, 1 finalized, 2 conflicting, 3 no_stake_snapshot
  reason TEXT, block_id BYTEA, bank_hash BYTEA, bundle_sha256 BYTEA, bundle_signed_stake BIGINT,
  frozen_at TIMESTAMPTZ, updated_at TIMESTAMPTZ NOT NULL DEFAULT now());
CREATE INDEX slots_finalized ON slots (slot) WHERE status = 1;
CREATE TABLE slot_messages (slot BIGINT NOT NULL REFERENCES slots, block_id BYTEA NOT NULL, bank_hash BYTEA NOT NULL,
  signed_stake BIGINT NOT NULL, signers INTEGER NOT NULL, PRIMARY KEY (slot, block_id, bank_hash));
CREATE TABLE equivocations (slot BIGINT NOT NULL, identity BYTEA NOT NULL, PRIMARY KEY (slot, identity));
CREATE TABLE validator_stats (identity BYTEA PRIMARY KEY, invalid_signatures BIGINT NOT NULL DEFAULT 0, last_invalid_slot BIGINT);
```

`scripts/dev-postgres.sh start|stop|url`: uses `initdb`/`pg_ctl` from `PATH`, else `/opt/homebrew/opt/postgresql@15/bin`; data in `target/dev-postgres`, port 54329, trust auth, user `afterglow`. `url` prints `postgres://afterglow@localhost:54329/postgres`. Idempotent `start`.

- [ ] **Step 1: Failing tests:** `config_defaults_and_required` (minimal TOML with the 4 required keys loads with every default above; missing `rpc_url` errors; unknown key errors; `threshold_bps = 0` and `10001` fail validate; env override replaces `database_url`); `epoch_of_mainnet_and_warmup` (`EpochSchedule::without_warmup()` 432000: slot 431999 → 0, 432000 → 1; a warmup schedule `EpochSchedule::custom(8192, 8192, true)`: slot 31 → 0, slot 32 → 1 per the library); `tests/db.rs::migrations_apply` (`#[sqlx::test]`: inserting a duplicate attestation key fails with a unique violation).
- [ ] **Step 2:** Run, see them fail.
- [ ] **Step 3:** Implement. Add `scripts/dev-postgres.sh` and a README-bound note in the script header.
- [ ] **Step 4:** `scripts/dev-postgres.sh start && DATABASE_URL=$(scripts/dev-postgres.sh url) cargo test -p afterglow-aggregator` → pass. `cargo test -p afterglow-core -p afterglow-plugin -p afterglow-cli` without `DATABASE_URL` → pass.
- [ ] **Step 5:** Commit `feat(aggregator): crate scaffold, config, schema, dev postgres`.

---

### Task 3: Stake snapshots and epoch registries

**Files:**
- Create: `crates/afterglow-aggregator/src/rpc.rs`, `src/stakes.rs`, `src/registry.rs`
- Test: `crates/afterglow-aggregator/tests/stakes.rs`

**Interfaces:**
- Produces:
  - `rpc::RpcClient::new(url: String) -> Self` (reqwest async, 10 s timeout); `get_genesis_hash() -> anyhow::Result<[u8; 32]>`, `get_epoch_schedule() -> anyhow::Result<EpochSchedule>`, `get_epoch_info() -> anyhow::Result<EpochInfo { epoch: u64, absolute_slot: u64 }>`, `get_stakes_by_identity() -> anyhow::Result<(HashMap<[u8; 32], u64>, u64 /*total*/)>`.
  - `registry::append(tx: &mut PgConnection, genesis: &[u8; 32], epoch: u64, registration_id: i64, stake: u64) -> anyhow::Result<u32>`: next idx = count, `hash_after = core::registry::chain(prev_hash_or_root, &entry)`; caller already holds advisory lock 1.
  - `registry::load(db: &PgPool, epoch: u64) -> anyhow::Result<Vec<(RegistryEntry, i64 /*registration_id*/)>>` ordered by idx.
  - `registry::lookup(tx, epoch, registration_id) -> anyhow::Result<Option<(u32, u64)>>` (idx, stake).
  - `stakes::snapshot_current(db: &PgPool, rpc: &RpcClient, chain: &ChainView, genesis: &[u8; 32]) -> anyhow::Result<Option<u64>>`: `epoch_info` → set `chain.current_epoch`; if `epochs` already has that epoch return `None`; else fetch stakes, re-check `epoch_info().epoch` is unchanged (else return `Ok(None)` and retry next poll), then in one transaction with advisory lock 1: insert `epochs`, `epoch_stakes`, and append a registry entry for each identity's **latest** registration whose identity has stake > 0, in ascending identity-byte order. Returns `Some(epoch)`.
  - `stakes::run_poller(...)`: loop every `stake_poll_secs`, logging errors, never exiting.

- [ ] **Step 1: Failing tests** (mockito JSON-RPC server, `#[sqlx::test]`):
  - `rpc_sums_stake_by_node` (two vote accounts with the same `nodePubkey` in `current` plus one in `delinquent` → summed per identity; total includes all).
  - `snapshot_creates_epoch_and_sorted_registry` (3 registered identities, 2 staked, 1 unregistered staked: registry has 2 entries sorted by identity bytes, stakes from RPC, `hash_after` of last = `core::registry::registry_hash` over the loaded entries).
  - `snapshot_is_once_per_epoch` (second call → `None`, no new rows).
  - `epoch_changed_during_fetch_is_discarded` (mock returns epoch 5 then 6 → `None`, no `epochs` row).
  - `latest_registration_wins` (identity registered twice → only the newer registration in the registry).
- [ ] **Step 2–4:** Run (fail), implement, run (pass).
- [ ] **Step 5:** Commit `feat(aggregator): per-epoch stake snapshots and registries`.

---

### Task 4: HTTP foundation and registrations

**Files:**
- Create: `crates/afterglow-aggregator/src/state.rs`, `src/http.rs`, `src/registrations.rs`
- Modify: `crates/afterglow-core/src/api.rs` (response types), `crates/afterglow-core` tests for them
- Test: `crates/afterglow-aggregator/tests/registrations.rs`

**Interfaces:**
- Produces:
  - `state::AppState = Arc<Inner>` with `db: PgPool`, `config: Config`, `chain: ChainView`, `keys: KeyCache`, `store: Arc<dyn ObjectStore>` (tests pass `object_store::memory::InMemory`). Task 5 adds `limiter: RateLimiter`.
  - `state::KeyCache`: `RwLock<HashMap<[u8; 32], CurrentKey { registration_id: i64, public_key: Arc<Vec<u8>> }>>`, plus `by_id: RwLock<HashMap<i64, Arc<Vec<u8>>>>`. `KeyCache::load(db) -> anyhow::Result<KeyCache>`, `current(&identity) -> Option<CurrentKey>`, `key_for(registration_id) -> Option<Arc<Vec<u8>>>`, `insert(identity, id, pk)`.
  - `http::ApiError { status: StatusCode, code: &'static str, message: String }` implementing `IntoResponse` as `afterglow_core::api::ErrorBody`.
  - `http::router(state: AppState) -> axum::Router` with 2 MiB body limit and `GET /healthz` → 200 `"ok"`. Later tasks add routes here.
  - core `api::ErrorBody { error: String, message: String }`, `api::RegistrationAccepted { identity: [u8;32] (b58), registration_id: i64, replaced: bool }`.
  - core: remove `deny_unknown_fields` from `AttestationBatchResponse`, and update the old test that asserted unknown-field rejection to assert acceptance.
- `POST /v1/registrations` (body read as `Bytes`, parsed with `serde_json` so malformed JSON is our 400 `bad_json`, not axum's 422):
  1. `mldsa44_public_key.len() != 1312` → 400 `bad_public_key`.
  2. `registration::parse` error → 400 `bad_registration`.
  3. message genesis ≠ configured → 400 `wrong_genesis`.
  4. `timestamp > now + max_clock_skew_secs` → 400 `timestamp_in_future`.
  5. `verify_identity_signature` false → 401 `bad_identity_signature`.
  6. Then, in a transaction with advisory lock 1, compare with the identity's latest registration. Same message and signature → 200 `replaced: false`, idempotent. `timestamp <= latest.timestamp` → 409 `stale_registration`. Latest `received_at` within `min_rotation_interval_secs` → 429 `rotation_too_soon`. Otherwise insert. If the current epoch has a snapshot and the identity has stake in it, `registry::append` for the current epoch. Commit, then update the `KeyCache`. 200 with `replaced` set to whether a previous registration existed.

- [ ] **Step 1: Failing tests** (`tower::ServiceExt::oneshot`, `#[sqlx::test]`, real keys built as in Task 1's test):
  - `register_new_identity` (200, `replaced: false`; `KeyCache::current` returns it).
  - `retry_is_idempotent` (same body twice → 200 both, one row).
  - Each rejection: `bad_public_key`, `bad_registration` (edited message), `wrong_genesis`, `timestamp_in_future`, `bad_identity_signature`, `stale_registration`, `rotation_too_soon` (`min_rotation_interval_secs = 600`), and `rotation_after_interval_replaces` (interval set to 1 in config, sleep past it, or insert the older row with a backdated `received_at`). Each asserts status and `error` code.
  - `rotation_appends_registry_entry` (current epoch snapshotted, staked identity rotates → registry for that epoch has a new last index with the new registration; earlier indices and `hash_after` unchanged).
  - `malformed_json_is_400` (body `{` → 400 `bad_json`).
- [ ] **Step 2–4:** Run (fail), implement, run (pass).
- [ ] **Step 5:** Commit `feat(aggregator): registration endpoint and key cache`.

---

### Task 5: Attestation ingest

**Files:**
- Create: `crates/afterglow-aggregator/src/ingest.rs`, `src/ratelimit.rs`
- Modify: `crates/afterglow-core/src/api.rs` (extend `AttestationBatchResponse`), `src/http.rs` (route)
- Test: `crates/afterglow-aggregator/tests/ingest.rs`, unit tests in `ratelimit.rs`

**Interfaces:**
- Produces:
  - core: `AttestationBatchResponse { queued: u32, rejected: Vec<Rejected> }` where `Rejected { index: u32, reason: String }`. `rejected` is `#[serde(default)]`.
  - `ratelimit::RateLimiter::new(per_sec: u32, burst: u32)`, `try_take(&self, identity: &[u8; 32], n: u32, now: Instant) -> bool` (token bucket per identity, refill `per_sec`, capped at `burst`; a request needing more than `burst` is refused).
- `POST /v1/attestations` (body as `Bytes` → `AttestationBatch`):
  1. Bad JSON → 400 `bad_json`. Empty batch → 400 `empty_batch`. More than `max_batch_items` → 413 `batch_too_large`.
  2. `keys.current(identity)` is None → 403 `unregistered`. The plugin drops on 4xx, which is correct: the operator must register.
  3. `chain.current()` is None → 503 `not_ready`. The plugin retries.
  4. `limiter.try_take(identity, len)` false → 429 `rate_limited`.
  5. Per item, in order, recording `Rejected { index, reason }` and skipping:
     - `wire.decode()` error → `bad_signature_length`;
     - `slot > i64::MAX` or `epoch_of(slot)` not in `[cur-1, cur+1]` → `slot_out_of_range`;
     - that epoch has a snapshot and the identity has no stake in it → `unstaked`.
  6. Insert the rest in one statement (`UNNEST` arrays) with `registration_id` = the current key's id and `sig_sha256 = SHA-256(signature)`, using `ON CONFLICT DO NOTHING`. Duplicates count as queued. 202 with `queued` = accepted items.
- No ML-DSA work happens in this handler.

- [ ] **Step 1: Failing tests:**
  - ratelimit: `bucket_refills_and_caps`, `oversized_request_refused`.
  - ingest (`#[sqlx::test]`, registered identity, `chain.set_current(10)`, schedule without warmup, epoch 10 snapshotted with the identity staked):
    - `accepts_and_enqueues` (2 items → 202 `{queued:2, rejected:[]}`, 2 pending rows with `registration_id` and `epoch = 10`);
    - `duplicate_batch_is_idempotent` (same batch twice → both 202 `queued:2`, still 2 rows);
    - `unregistered_is_403_without_rows`;
    - `not_ready_is_503` (fresh `ChainView`);
    - `rate_limited_is_429` (burst 3, batch of 4);
    - `per_item_rejections` (short signature, slot in epoch 12, slot `u64::MAX`, slot in epoch 8 → indices and reasons exact; a valid item in the same batch is queued);
    - `unstaked_identity_rejected_when_snapshot_exists` (registered identity not in `epoch_stakes` for 10 → `unstaked`; for slot in epoch 11, no snapshot yet → queued);
    - `batch_too_large_is_413`, `empty_batch_is_400`, `bad_json_is_400`.
- [ ] **Step 2–4:** Run (fail), implement, run (pass).
- [ ] **Step 5:** Commit `feat(aggregator): attestation ingest with rate limiting and durable enqueue`.

---

### Task 6: Slot decision logic (pure)

Kept separate so the state machine is reviewed without database noise.

**Files:**
- Create: `crates/afterglow-aggregator/src/slots.rs`
- Test: unit tests in `slots.rs`

**Interfaces:**
- Produces:
  - `pub enum SlotStatus { Pending = 0, Finalized = 1, Conflicting = 2, NoStakeSnapshot = 3 }` with `from_i16` / `as_i16` / `as_str` (`"pending"`, `"finalized"`, `"conflicting"`, `"no_stake_snapshot"`).
  - `pub struct Vote { pub identity: [u8; 32], pub message: ([u8; 32], [u8; 32]) /*(block_id, bank_hash)*/, pub stake: u64 }`. Stake is 0 when the signer is not in the epoch registry.
  - `pub struct Tally { pub message: ([u8; 32], [u8; 32]), pub signed_stake: u64, pub signers: u32 }`.
  - `pub fn tally(votes: &[Vote]) -> (Vec<Tally>, Vec<[u8; 32]> /*equivocators*/)`:
    - an identity with ≥ 2 distinct messages is an equivocator, and its votes are excluded from every tally;
    - each identity counts once per message, using the max stake among its votes;
    - messages whose only signers have zero stake are dropped entirely, so unstaked signers can't create conflicts;
    - tallies are sorted by `signed_stake` descending, then message bytes.
  - `pub enum Decision { Stay, Freeze { message: ([u8; 32], [u8; 32]) }, Conflict { reason: &'static str } }`.
  - `pub fn decide(current: SlotStatus, tallies: &[Tally], total_stake: u64, threshold_bps: u16, conflict_threshold_bps: u16) -> Decision`:
    1. `Conflicting` or `NoStakeSnapshot` → `Stay`.
    2. If any tally other than the top one has `signed_stake * 10000 >= total * conflict_threshold_bps`, return `Conflict`. The reason is `"conflict_after_finalization"` when current is `Finalized`, else `"multiple_messages"`.
    3. `Pending` and the top tally meets the threshold → `Freeze` with the top message.
    4. Otherwise `Stay`.

    All products are u128. `total_stake == 0` → `Stay`.

- [ ] **Step 1: Failing tests:**
  - `freezes_at_exactly_threshold` (total 100, 60 → Freeze; 59 → Stay);
  - `small_minority_does_not_block` (top 65, other 5 → Freeze);
  - `large_minority_conflicts` (55 and 20 → Conflict `multiple_messages`);
  - `conflict_after_finalization` (current Finalized, minority reaches 20 → that reason);
  - `finalized_stays` (current Finalized, single tally → Stay);
  - `terminal_states_stay` (Conflicting, NoStakeSnapshot);
  - `equivocator_excluded_everywhere` (A signs M1 and M2 with stake 50, B signs M1 with 30: tallies M1 = 30 only, equivocators = [A]);
  - `zero_stake_messages_dropped`;
  - `rotation_counts_identity_once` (same identity, two votes on M with stakes 40 and 40 → 40);
  - `u128_no_overflow` (stakes near `u64::MAX / 2`).
- [ ] **Step 2–4:** Run (fail), implement, run (pass).
- [ ] **Step 5:** Commit `feat(aggregator): slot tally and decision logic`.

---

### Task 7: Verification worker and bundle freezing

**Files:**
- Create: `crates/afterglow-aggregator/src/worker.rs`, `src/blobs.rs`
- Test: `crates/afterglow-aggregator/tests/worker.rs`

**Interfaces:**
- Consumes: `slots::{tally, decide}`, `registry::{lookup, load}`, `KeyCache::key_for`, `core::bundle::Bundle`.
- Produces:
  - `blobs::bundle_key(slot: u64) -> object_store::path::Path` = `bundles/{slot:020}.bin`, `blobs::put_once(store, path, bytes) -> anyhow::Result<PutOutcome { Created, AlreadyExists(Bytes) }>` using `PutMode::Create`.
  - `blobs::from_config(&ObjectStoreConfig) -> anyhow::Result<Arc<dyn ObjectStore>>`.
  - `worker::run_once(state: &AppState) -> anyhow::Result<usize>` processes one claim; returns how many rows were handled. `worker::run(state, shutdown)` loops: sleep 200 ms when idle.
- `run_once` algorithm:
  1. In a transaction, claim up to `claim_batch` rows: `state = 0 AND (epoch IN (SELECT epoch FROM epochs) OR epoch < $current) ORDER BY id FOR UPDATE SKIP LOCKED`.
  2. Verify with `rayon` inside `spawn_blocking`, using `KeyCache::key_for(registration_id)`.
  3. Invalid rows: `DELETE`, and upsert `validator_stats` (`invalid_signatures += 1`, `last_invalid_slot`).
  4. Process valid rows grouped by slot, in ascending slot order:
     - Upsert `slots` (status pending, epoch) and `SELECT ... FOR UPDATE`.
     - If the epoch has no snapshot, set status `no_stake_snapshot` and mark the rows `state = 1`.
     - Otherwise set each row's `signer_index` from `registry::lookup` and mark it `state = 1`.
     - Load all valid rows for the slot as `Vote`s. Stake comes from the registry entry, or 0 when there is no index.
     - Run `tally` and rewrite that slot's `slot_messages`. Insert `equivocations`.
     - Run `decide`:
       - `Conflict` → status 2 with its reason.
       - `Freeze` → build the `Bundle`:
         - signers are valid, non-equivocating rows for the message that have an index, one per identity (the lowest `id` wins), ascending by index;
         - `registry_len` is the current entry count for the epoch;
         - `registry_hash` is the last `hash_after`;
         - `signed_stake` is the tally's.
       - Then `put_once`. On `AlreadyExists`, decode the existing object and adopt it if its attestation matches. A mismatch is logged as an error, and the slot is left pending.
       - Set status 1, plus `block_id`, `bank_hash`, `bundle_sha256` and `bundle_signed_stake` from the adopted or new bundle, and `frozen_at`. Mark the bundled rows `in_bundle = true`.
  5. Commit. On any error, roll back; rows stay pending for the next loop.

- [ ] **Step 1: Failing tests** (`#[sqlx::test]`, `object_store::memory::InMemory`, 5 real signers with stakes 30/20/15/10/5 of total 100 in epoch 10, rows inserted through the ingest handler or directly):
  - `finalizes_at_threshold_and_bundle_verifies` (signers with 30+20+10 → finalized; fetch the object, `Bundle::decode`, then `core::bundle::verify_bundle` with `registry::load` entries and the stakes, min 6000 → Ok(60)).
  - `below_threshold_stays_pending` (30+20 → pending, `slot_messages` shows 50).
  - `invalid_signature_deleted_and_counted` (front-running case: a junk row and the real row for the same message; junk deleted, `validator_stats` = 1, real one counts).
  - `late_signature_does_not_change_bundle` (freeze, then a 5-stake signer arrives: object bytes unchanged, row valid with `in_bundle = false`, `slot_messages` stake 65).
  - `conflict_after_finalization_unserves` (a second message at 20 stake after freeze → status conflicting, reason `conflict_after_finalization`, bundle object still present).
  - `crash_recovery_adopts_existing_object` (pre-put the correct bundle bytes at the key, run → finalized with that object's sha256).
  - `next_epoch_waits_for_snapshot` (rows in epoch 11, current 10, no snapshot → not claimed; snapshot 11 → processed).
  - `missed_epoch_marks_no_stake_snapshot` (rows in epoch 9, no snapshot, current 10 → status 3).
  - `rotated_key_signs_with_new_index` (rotation appends index 5; a row from the new key gets `signer_index = 5`; the bundle verifies).
  - `equivocator_excluded` (a 30-stake signer signs two messages → recorded in `equivocations`, and its stake is in neither tally).
- [ ] **Step 2–4:** Run (fail), implement, run (pass).
- [ ] **Step 5:** Commit `feat(aggregator): verification worker, slot state machine, frozen bundles`.

---

### Task 8: Read API

**Files:**
- Create: `crates/afterglow-aggregator/src/read.rs`
- Modify: `crates/afterglow-core/src/api.rs` (response types), `src/http.rs` (routes)
- Test: `crates/afterglow-aggregator/tests/read.rs`

**Interfaces (core response types, all JSON):**
- `SlotStatusResponse`:
  - `slot`, `epoch`, `status` (string from `SlotStatus::as_str`), `reason: Option<String>`, `total_stake: Option<u64>`, `threshold_bps`;
  - `messages: Vec<MessageTally { block_id, bank_hash, signed_stake, signers }>`;
  - `disputed: bool`, true when finalized while a minority message exists;
  - `equivocators: Vec<[u8;32]>`;
  - `bundle: Option<BundleRef { sha256: String /*hex*/, signed_stake: u64, path: String /*"/v1/slots/{slot}/bundle"*/ }>`, present only while finalized.
- `FinalizedPage { slots: Vec<FinalizedSlot { slot, block_id, bank_hash, bundle_sha256 }>, next: Option<u64> }`.
- `BundleJson`: every `Bundle` field, plus `signers: Vec<{ index, signature (b64) }>`.
- `ValidatorsResponse { validators: Vec<ValidatorInfo { identity, registration_id, mldsa44_public_key (b64), timestamp, invalid_signatures: u64 }> }`, ordered by identity.
- `StakesResponse { epoch, total_stake, stakes: Vec<{ identity, stake }> }`, ordered by identity.
- `RegistryResponse { epoch, genesis_hash, hash: [u8;32], entries: Vec<RegistryEntryJson { index, identity, stake, mldsa44_public_key (b64), registration_message, identity_signature (b58) }> }`.
  - Add `RegistryEntryJson::to_entry(&self) -> RegistryEntry` so clients can call `verify_bundle` directly.

**Routes:**
- `GET /v1/slots/{slot}` → 200, or 404 `unknown_slot`.
- `GET /v1/finalized?from=&limit=`:
  - status 1 only, `slot >= from` ascending;
  - `limit` defaults to 100, max 1000 (above → 400 `bad_limit`);
  - `next` is the last slot + 1 when the page is full.
- `GET /v1/slots/{slot}/bundle`:
  - when finalized: the object bytes with `application/octet-stream` and `Cache-Control: public, max-age=31536000, immutable`;
  - `Accept: application/json` → `BundleJson`;
  - conflicting → 409 `conflicting` (message includes the reason);
  - otherwise → 404 `not_finalized`.
- `GET /v1/validators`.
- `GET /v1/epochs/{epoch}/stakes` and `/registry` → 404 `unknown_epoch` when there's no snapshot.

- [ ] **Step 1: Failing tests** (reuse Task 7 fixtures by running the worker first):
  - `slot_status_finalized_includes_bundle_ref`;
  - `slot_status_conflicting_has_reason_and_no_bundle_ref`;
  - `finalized_pagination` (slots 5, 7, 9 finalized, 8 pending: `from=6&limit=1` → [7], next 8; `from=8` → [9], next None);
  - `bundle_binary_and_json` (binary matches the object bytes; JSON decodes, and `signers.len()` matches);
  - `bundle_conflicting_is_409`, `bundle_pending_is_404`;
  - `registry_json_verifies_bundle_offline` (GET registry and stakes, convert entries, run `verify_bundle` on the GET bundle → Ok);
  - `validators_lists_current_keys_only` (a rotated identity appears once with the new key);
  - `unknown_epoch_404`, `bad_limit_400`.
- [ ] **Step 2–4:** Run (fail), implement, run (pass).
- [ ] **Step 5:** Commit `feat(aggregator): read API for slots, bundles, validators, epochs`.

---

### Task 9: Pruning with late-signature and evidence archives

**Files:**
- Create: `crates/afterglow-core/src/archive.rs` (record format), `crates/afterglow-aggregator/src/prune.rs`
- Test: unit tests in `archive.rs`; `crates/afterglow-aggregator/tests/prune.rs`

**Interfaces:**
- Produces:
  - core `archive::ArchiveRecord { slot: u64, block_id: [u8;32], bank_hash: [u8;32], identity: [u8;32], mldsa44_public_key: Vec<u8> /*1312*/, signature: Vec<u8> /*2420*/ }`.
  - core `archive::encode(records: &[ArchiveRecord]) -> Vec<u8>` = `b"AGLWARCH"` ‖ `0x01` ‖ count u32 LE ‖ records, each `slot u64 LE ‖ block_id ‖ bank_hash ‖ identity ‖ pk ‖ sig`. `archive::decode(&[u8]) -> Result<Vec<ArchiveRecord>, ArchiveError>`.
  - `prune::run_once(state: &AppState, now: DateTime<Utc>) -> anyhow::Result<PruneStats { archived_late: u64, archived_evidence: u64, deleted: u64 }>`.
    - Process rows with `received_at < now - hot_window_secs`, in chunks of 10,000 by id.
    - `state = 1` rows of finalized slots with `in_bundle = false` → one object `late/{epoch:010}/{max_id:020}.bin` per epoch per chunk.
    - All rows of conflicting slots → `evidence/{slot:020}/{max_id:020}.bin`.
    - Each object is written with `put_once` before the rows are deleted. A crash between the two rewrites an object with the same key, and `AlreadyExists` counts as success.
    - Then delete every processed row. Pending and valid rows of pending or `no_stake_snapshot` slots are deleted without an archive.
    - `slots`, `slot_messages` and `equivocations` are kept forever.
  - `prune::run(state, shutdown)` runs every `prune_interval_secs`.

- [ ] **Step 1: Failing tests:**
  - core: `archive_roundtrip`, `archive_rejects_truncated_and_trailing`.
  - prune (`#[sqlx::test]`, `InMemory`, rows with backdated `received_at`):
    - `late_signatures_archived_then_deleted` (the object decodes to the late record, its signature verifies with `verify_attestation`, and the rows are gone);
    - `bundled_rows_deleted_without_archive`;
    - `conflict_evidence_archived` (both messages present in the evidence object);
    - `rows_inside_window_untouched`;
    - `slot_status_survives_pruning` (GET `/v1/slots/{slot}` still shows tallies and the bundle ref after the prune);
    - `rerun_after_partial_failure_is_safe` (pre-put the object, rows still present → succeeds, rows deleted).
- [ ] **Step 2–4:** Run (fail), implement, run (pass).
- [ ] **Step 5:** Commit `feat(aggregator): hot-window pruning with late-signature and evidence archives`.

---

### Task 10: Wiring, metrics, docs, end-to-end

**Files:**
- Modify: `crates/afterglow-aggregator/src/main.rs`, `src/http.rs` (`/metrics`), `README.md`, `examples/aggregator.toml`
- Test: `crates/afterglow-aggregator/tests/e2e.rs`

**Startup in `main`:**
1. `tracing_subscriber` with `RUST_LOG`, default `info`. Never log `database_url`.
2. Load the config. Connect, which runs migrations. Build the object store.
3. Check the RPC genesis hash: if it doesn't equal the config's, exit 1 with a message naming both.
4. Fetch the epoch schedule and load the `KeyCache`.
5. Run one snapshot attempt before serving.
6. Spawn the stake poller, `workers` worker loops and the pruner, then serve.
7. On SIGINT or SIGTERM, shut down gracefully: stop accepting, stop the loops, wait up to 10 s.

**Metrics** (Prometheus at `GET /metrics`):
- `afterglow_attestations_enqueued_total`
- `afterglow_attestations_rejected_total{reason}`
- `afterglow_signatures_valid_total`, `afterglow_signatures_invalid_total`
- `afterglow_slots_finalized_total`, `afterglow_slots_conflicting_total`
- `afterglow_pending_rows` (gauge, updated by the worker each loop)
- `afterglow_registrations_total`
- `afterglow_stake_snapshot_epoch` (gauge)

**README additions:**
- How to run the aggregator: config reference with every default, Postgres and S3 setup, `scripts/dev-postgres.sh`.
- The full API reference: each endpoint, status codes and error codes.
- An explicit statement that `/v1/finalized` has gaps by design (only certificate slots are signed). A consumer checking an uncovered slot walks back from the next PQ-finalized descendant through its `block_id` chain.
- How to verify a bundle offline with `afterglow_core::bundle::verify_bundle`.
- The conflict rule (the `conflict_threshold_bps` change).
- Known limits:
  - a single instance;
  - per-identity rate limits apply to the *claimed* identity, so an attacker can burn a validator's tokens with junk batches;
  - a key rotated in epoch E+1 is not in E's registry, so its late attestations for E slots don't count.

- [ ] **Step 1: Failing test `e2e_plugin_to_bundle`:**
  - Setup: `#[sqlx::test]`, a mockito RPC (genesis, schedule, epoch info, vote accounts for 4 identities), `InMemory` store. Start the real router and the background loops on `127.0.0.1:0` (`afterglow_aggregator::serve(config, listener, store) -> JoinHandle` exposed from `lib.rs` so the test drives the same wiring as `main`).
  - Register 4 validators through HTTP, each with a solana-keypair-signed message.
  - Send attestations for slot S through **the plugin's own `Sender`** (`afterglow_plugin::sender::Sender::spawn`, pointed at the server) for 3 of the 4 (stake ≥ 60%).
  - Poll `GET /v1/slots/S` until finalized (timeout 10 s).
  - GET the bundle, registry and stakes, and `verify_bundle` → Ok.
  - `/metrics` shows `afterglow_slots_finalized_total 1`.
- [ ] **Step 2–4:** Run (fail), implement, run (pass). Run the full workspace tests, clippy and fmt.
- [ ] **Step 5:** Commit `feat(aggregator): service wiring, metrics, docs, end-to-end test`.
