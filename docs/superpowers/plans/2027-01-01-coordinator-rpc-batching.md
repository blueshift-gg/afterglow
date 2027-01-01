# Coordinator RPC Batching Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Cut the coordinator's JSON-RPC calls with batched reads and shared confirmation polls, behaviour unchanged.

**Architecture:** Batched, purpose-named `Chain` methods (each one RPC call) replace single-account ones; `tx::send` coalesces status/height polls and blockhashes through a `TxCache` in `State`; a background task refreshes FalconKeys in batches.

**Tech Stack:** Rust, tokio, reqwest JSON-RPC, axum mock RPC in `chain.rs` tests, `FakeChain` in `fake.rs`.

**Spec:** docs/superpowers/specs/2027-01-01-coordinator-rpc-batching-design.md

## Global Constraints

- No attribution lines in commits (no Co-Authored-By, no Generated-with, no Claude-Session).
- `cargo test -p afterglow-coordinator` and `cargo clippy -p afterglow-coordinator --all-targets -- -D warnings` stay green.
- `getMultipleAccounts`: at most 100 addresses per call; `getSignatureStatuses`: at most 256.
- Never log or embed the RPC URL in errors (existing `without_url`).

## Review Focus

- A status poll that fails must not strand other waiters: each retries on its own next tick.
- A verify wave of 8 concurrent sends: one blockhash, one status call and one height call per tick.
- Stake-set rotation mid-epoch: finalize uses the account that holds the epoch now.
- Purger with no payer: no `getMultipleAccounts`, no balance read.
- Key refresh of a vote whose account vanished (lagging node): cached key kept (apply_fetched rule).

---

### Task 1: One-call tip

**Files:** Modify `coordinator/src/chain.rs`, `fake.rs`, `state.rs`, `finalizer.rs`, `purger.rs`, `tests.rs`.

**Interfaces:** Produces `Chain::latest(&self) -> Result<(u64, Option<LatestInfo>)>` (slot = `context.slot` at confirmed); removes `Chain::slot`. `FakeChain::latest` returns `(s.slot, s.latest)` and counts `latest_fetches` (replaces `slot_fetches`).

- [ ] Step 1: Update the tip-caching test (tests.rs ~1105) to count `latest_fetches`, and add to `rpc_chain_reads_accounts` an assertion that `latest()` returns the mock's context slot (mock `getAccountInfo` context slot 1234). Run `cargo test -p afterglow-coordinator tip` → FAIL (compile).
- [ ] Step 2: Implement; `State::tip` calls `latest()` once; `finalizer` latency uses the tip slot; purger uses `state.tip`. Run `cargo test -p afterglow-coordinator` → PASS.
- [ ] Step 3: Commit `perf(coordinator): read the tip slot from Latest's response`.

### Task 2: Shared confirmation and blockhash

**Files:** Modify `chain.rs`, `fake.rs`, `tx.rs`, `state.rs`, `tests.rs`.

**Interfaces:** `Chain::confirm(&self, sigs: &[Signature]) -> Result<Vec<TxStatus>>` (RPC chunks of 256). `tx::TxCache` in `State` (`pub txs`): `status(chain, sig)`, `height(chain)`, `blockhash(chain)`; `BLOCKHASH_TTL = 2 s`. FakeChain counts `status_calls`, `height_calls`.

- [ ] Step 1: Tests: `concurrent_sends_share_polls` (8 concurrent `send`s with `confirm_after_sent` delaying: `blockhashes == 1`, `status_calls` ≤ number of poll ticks, not 8×); `identical_rebuild_gets_fresh_blockhash` (same ix sent twice in a row → two processed transactions, `blockhashes == 2`); RPC test: `confirm` of several sigs in one call keeps order. Run → FAIL.
- [ ] Step 2: Implement coalescing: a waiter reuses a poll that started after it asked; else it polls every watched signature itself. Run full suite → PASS.
- [ ] Step 3: Commit `perf(coordinator): share status polls and blockhashes between sends`.

### Task 3: Batched finalize and purge reads

**Files:** Modify `chain.rs`, `fake.rs`, `finalizer.rs`, `purger.rs`, `state.rs`, `tests.rs`.

**Interfaces:** `Chain::snapshot(&self, payer: Option<&Pubkey>, quorums: &[Pubkey]) -> Result<Snapshot>`; `Snapshot { slot: u64, latest: Option<LatestInfo>, balance: Option<u64>, quorums: Vec<Option<Vec<u8>>> }` (quorum data only if program-owned). `Chain::stake_headers(&self) -> Result<[Option<StakeHeader>; 2]>` (`[current, previous]`, dataSlice 0..24). Removes `quorum_account`, `balance`. `State::record_balance(n)`; `balance_ttl` default 15 s. FakeChain: `snapshot_calls`, `balance_reads` counted when payer given, `miss_quorum_reads` applied in `snapshot`.

- [ ] Step 1: Tests: `finalize_reads_stake_set_from_cache` (two finalizations in one epoch → `stake_set_fetches == 1`); `finalize_follows_a_rotated_table` (cached set at `current`, then rotate → open/verify use `previous` without a full fetch); `purge_tick_is_one_read` (3 due quorums → `snapshot_calls == 1`, balance metric set); `purge_without_payer_reads_nothing_new`; RPC tests for `snapshot` (order, lamports, >100 quorums chunked) and `stake_headers` (dataSlice sent). Run → FAIL.
- [ ] Step 2: Implement. Run full suite → PASS.
- [ ] Step 3: Commit `perf(coordinator): batch the finalizer's and purger's account reads`.

### Task 4: Batched FalconKey reads

**Files:** Modify `chain.rs`, `fake.rs`, `state.rs`, `ingest.rs`, `finalizer.rs`, `main.rs`, `tests.rs`.

**Interfaces:** `Chain::falcon_keys(&self, votes: &[Pubkey]) -> Result<Vec<Option<FalconKeyInfo>>>` (chunks of 100; replaces `falcon_key_info`; FakeChain counts one fetch per call). `State::refresh_keys(chain) -> Result<usize>` (due within `KEY_REFRESH_AHEAD = 120 s`), `State::warm_keys(chain, votes) -> Result<usize>`; main spawns refresh every `KEY_REFRESH_EVERY = 60 s` and warms once after the first tip.

- [ ] Step 1: Tests: `refresh_keys_batches_due_keys` (150 cached keys due → 2 fetch calls, refresh_at moved); `refresh_keeps_key_on_absent_answer`; `warm_keys_caches_registered_votes_only`; `drop_offenders_reads_keys_once`. Run → FAIL.
- [ ] Step 2: Implement. Run full suite and clippy → PASS.
- [ ] Step 3: Commit `perf(coordinator): refresh FalconKeys in batches`.
