# Coordinator-set checkpoint cadence Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** The coordinator announces the checkpoint cadence (window size, with one scheduled change), its sidecars sign on it, and the coordinator verifies only signatures on it.

**Architecture:** A `Cadence` type in `afterglow-core` replaces the `WINDOW` constant and the free `closes_window`. The coordinator reads it from env, serves it at `GET /v1/cadence`, keys its per-window cap by it, and refuses non-checkpoint slots using a cached `SlotHashes` read. The sidecar fetches it into a `watch` channel, and both block sources and the double-sign guard take it as a parameter.

**Tech Stack:** Rust (tokio, axum, reqwest, serde), the repo's existing test fakes (`coordinator/src/fake.rs`, the sidecar's mock RPC and mock coordinator in `run.rs` tests).

**Spec:** `docs/superpowers/specs/2026-12-31-coordinator-cadence-design.md`

## Global Constraints

- No program change (`program/` untouched).
- Today's behaviour is `Cadence { window: 64, from_slot: 0, next: None }`, `Cadence::DEFAULT`.
- Window bounds: `MIN_WINDOW = 32`, `MAX_WINDOW = 4096`, inclusive.
- Minimum notice for a scheduled change: `MIN_NOTICE_SLOTS = 1500`.
- `next.from_slot` must start a window of the current schedule, and be after `from_slot`.
- Env: `CADENCE` = `<window>@<from_slot>` (default `64@0`), `NEXT_CADENCE` = `<window>@<from_slot>` or `none` (default `none`).
- `GET /v1/cadence` answers the configured schedule as JSON `{"window", "from_slot", "next": {"window", "from_slot"} | null}`, from memory, no RPC.
- Rejections: `NotACheckpoint` is 422, `NotYetClosed` is 425. A failed `SlotHashes` read is the existing `ChainUnavailable` (503).
- `SlotHashes` cache TTL: 2 s, one fetch at a time (as `State::tip`).
- Sidecar cadence refresh: every 5 minutes and at each new session; `404` means `Cadence::DEFAULT`.
- Every commit builds and passes `cargo test --locked --workspace` and `cargo clippy --locked --workspace --all-targets -- -D warnings`.
- No attribution lines in commits (Dean's rule).

## Review Focus

1. A coordinator restarted after the switch passed (`next.from_slot <= tip`) must start; only `tip < next.from_slot < tip + 1500` is refused. (Task 2 test `notice_allows_a_switch_already_passed`.)
2. The coordinator's `SlotHashes` lags the sidecar's node: a slot newer than its newest entry, or with no newer entry, is `NotYetClosed` (425, retried), never `NotACheckpoint` (permanent). (Task 3 tests `classify_newest_entry_is_not_yet_closed`, `classify_beyond_newest_is_not_yet_closed`.)
3. A skipped boundary slot: the window's last block is a checkpoint even when it isn't `window_start + window - 1`. (Task 1 `skipped_boundary_slots_still_close_the_window`, Task 3 `classify_accepts_last_block_before_a_skipped_boundary`.)
4. The double-sign guard holds when the cadence changes between two signatures, and after a restart that only knows the new schedule. (Task 4 `guard_holds_across_a_switch`, `guard_after_restart_with_new_schedule_only`.)
5. An older coordinator (no `/v1/cadence`) still works: `404` gives `Cadence::DEFAULT`; a `SlotHashes` RPC failure is 503, not 422. (Task 4 `missing_endpoint_means_default_cadence`, Task 3 `slot_hashes_failure_is_unavailable`.)

---

### Task 1: `Cadence` in `afterglow-core`

**Files:**
- Modify: `crates/afterglow-core/src/checkpoint.rs`
- Modify: `crates/afterglow-core/src/lib.rs` (re-exports)

**Interfaces:**
- Produces (all in `afterglow_core`, re-exported from `lib.rs`):
  - `#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)] pub struct Change { pub window: u64, pub from_slot: u64 }`
  - `#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)] pub struct Cadence { pub window: u64, pub from_slot: u64, pub next: Option<Change> }`
  - `pub const MIN_WINDOW: u64 = 32; pub const MAX_WINDOW: u64 = 4096; pub const MIN_NOTICE_SLOTS: u64 = 1500;`
  - `impl Cadence { pub const DEFAULT: Cadence; pub fn validate(&self) -> Result<(), CadenceError>; pub fn check_notice(&self, tip: u64) -> Result<(), CadenceError>; pub fn window_start(&self, slot: u64) -> u64; pub fn window_end(&self, slot: u64) -> u64; pub fn closes_window(&self, parent: u64, child: u64) -> bool; pub fn parse_env(cadence: &str, next: &str) -> Result<Cadence, CadenceError> }`
  - `#[derive(Debug, PartialEq, Eq)] pub enum CadenceError { WindowOutOfBounds(u64), NextNotAfter, NextNotOnBoundary, NoticeTooShort { from_slot: u64, tip: u64 }, BadFormat(String) }`, implementing `Display` and `std::error::Error`.
  - `WINDOW` and the free `closes_window` stay in this task; Task 5 removes them.

`window_start(s)`: take the schedule in force at `s` (`next` if `s >= next.from_slot`, else the current one). Then compute `from + floor((s - from) / window) * window`, flooring towards negative infinity for `s < from`, so slots before `from_slot` sit on the same grid extended backwards. `window_end(s)` is `window_start(s) + window` (exclusive), using the window in force at `s`. `closes_window(p, c)` is `window_start(p) < window_start(c)`. `check_notice` fails only when `tip < next.from_slot < tip + MIN_NOTICE_SLOTS`. `parse_env("64@0", "none")` gives `DEFAULT`, then `validate`s.

- [ ] **Step 1: Write the failing tests** in `checkpoint.rs`'s `#[cfg(test)] mod tests`:

```rust
#[test]
fn default_matches_the_old_rule() {
    let c = Cadence::DEFAULT;
    for (p, ch) in [(62, 65), (63, 64), (0, 63), (127, 130), (60, 61)] {
        assert_eq!(c.closes_window(p, ch), closes_window(p, ch), "{p}->{ch}");
    }
    assert_eq!(c.window_start(130), 128);
    assert_eq!(c.window_end(130), 192);
}

#[test]
fn skipped_boundary_slots_still_close_the_window() {
    let c = Cadence { window: 128, from_slot: 0, next: None };
    assert!(c.closes_window(120, 131)); // 121..=130 skipped
    assert!(!c.closes_window(120, 127));
}

#[test]
fn a_scheduled_change_switches_at_its_slot() {
    let c = Cadence { window: 64, from_slot: 0, next: Some(Change { window: 128, from_slot: 5120 }) };
    assert_eq!(c.window_start(5119), 5056);
    assert_eq!(c.window_start(5120), 5120);
    assert_eq!(c.window_start(5247), 5120);
    assert_eq!(c.window_start(5248), 5248);
    assert!(c.closes_window(5119, 5120)); // old window's last block
    assert!(!c.closes_window(5183, 5184)); // old grid boundary, mid new window
    assert!(c.closes_window(5247, 5248));
}

#[test]
fn slots_before_from_slot_extend_the_grid_backwards() {
    let c = Cadence { window: 128, from_slot: 5120, next: None };
    assert_eq!(c.window_start(5119), 4992);
    assert_eq!(c.window_start(4992), 4992);
    assert!(c.closes_window(5119, 5120));
    // monotone across from_slot
    assert!(c.window_start(5000) <= c.window_start(5200));
}

#[test]
fn validate_enforces_bounds_and_boundary() {
    assert!(Cadence::DEFAULT.validate().is_ok());
    assert_eq!(Cadence { window: 31, from_slot: 0, next: None }.validate(), Err(CadenceError::WindowOutOfBounds(31)));
    assert_eq!(Cadence { window: 4097, from_slot: 0, next: None }.validate(), Err(CadenceError::WindowOutOfBounds(4097)));
    let next = |w, f| Cadence { window: 64, from_slot: 0, next: Some(Change { window: w, from_slot: f }) };
    assert_eq!(next(128, 5100).validate(), Err(CadenceError::NextNotOnBoundary));
    assert_eq!(next(16, 5120).validate(), Err(CadenceError::WindowOutOfBounds(16)));
    assert_eq!(Cadence { window: 64, from_slot: 6400, next: Some(Change { window: 128, from_slot: 6400 }) }.validate(), Err(CadenceError::NextNotAfter));
    assert!(next(128, 5120).validate().is_ok());
}

#[test]
fn notice_allows_a_switch_already_passed() {
    let c = Cadence { window: 64, from_slot: 0, next: Some(Change { window: 128, from_slot: 5120 }) };
    assert!(c.check_notice(5120).is_ok()); // passed: a restart after the switch
    assert!(c.check_notice(9000).is_ok());
    assert!(c.check_notice(3000).is_ok()); // 2120 ahead
    assert_eq!(c.check_notice(4000), Err(CadenceError::NoticeTooShort { from_slot: 5120, tip: 4000 }));
}

#[test]
fn parse_env_reads_both_variables() {
    assert_eq!(Cadence::parse_env("64@0", "none"), Ok(Cadence::DEFAULT));
    assert_eq!(
        Cadence::parse_env("64@0", "128@5120"),
        Ok(Cadence { window: 64, from_slot: 0, next: Some(Change { window: 128, from_slot: 5120 }) })
    );
    assert!(matches!(Cadence::parse_env("64", "none"), Err(CadenceError::BadFormat(_))));
    assert!(matches!(Cadence::parse_env("64@0", "128@5100"), Err(CadenceError::NextNotOnBoundary)));
}

#[test]
fn json_shape() {
    let c = Cadence { window: 64, from_slot: 0, next: Some(Change { window: 128, from_slot: 5120 }) };
    assert_eq!(
        serde_json::to_string(&c).unwrap(),
        r#"{"window":64,"from_slot":0,"next":{"window":128,"from_slot":5120}}"#
    );
    assert_eq!(serde_json::to_string(&Cadence::DEFAULT).unwrap(), r#"{"window":64,"from_slot":0,"next":null}"#);
}
```

- [ ] **Step 2: Run them to see them fail**

Run: `cargo test --locked -p afterglow-core checkpoint`
Expected: compile errors (`Cadence` not defined).

- [ ] **Step 3: Implement the interfaces above** in `checkpoint.rs`; re-export `Cadence, Change, CadenceError, MIN_WINDOW, MAX_WINDOW, MIN_NOTICE_SLOTS` from `lib.rs`.

- [ ] **Step 4: Run them to see them pass**

Run: `cargo test --locked -p afterglow-core`
Expected: all pass.

- [ ] **Step 5: Commit**

```bash
git add crates/afterglow-core
git commit -m "core: Cadence, a checkpoint window with one scheduled change"
```

---

### Task 2: Coordinator announces its cadence and caps windows by it

**Files:**
- Modify: `coordinator/src/config.rs` (env `CADENCE`, `NEXT_CADENCE`; `Config.cadence`)
- Modify: `coordinator/src/state.rs` (`StateConfig.cadence`; `vote_windows` keyed by `window_start`; purge by `window_end`)
- Modify: `coordinator/src/ingest.rs` (window key; `TooNew` bound becomes `MAX_LEAD_SLOTS`)
- Modify: `coordinator/src/http.rs`, `coordinator/src/openapi.rs` (`GET /v1/cadence`)
- Modify: `coordinator/src/main.rs` (validate, `check_notice` against the tip at start)
- Modify: `k8s/base/coordinator.yaml`, `k8s/networks/*.env` (`CADENCE=64@0`, `NEXT_CADENCE=none`)
- Test: `coordinator/src/tests.rs`, `coordinator/src/config.rs` tests

**Interfaces:**
- Consumes: Task 1's `Cadence`, `Cadence::parse_env`, `validate`, `check_notice`, `window_start`, `window_end`.
- Produces:
  - `Config.cadence: Cadence` (default `Cadence::DEFAULT`);
  - `StateConfig.cadence: Cadence` (default `Cadence::DEFAULT`), set by `Config::state_config`;
  - `pub const MAX_LEAD_SLOTS: u64 = 64;` in `ingest.rs`;
  - route `("get", "/v1/cadence")` returning `Json<Cadence>`.

- [ ] **Step 1: Write the failing tests**

In `config.rs` tests:

```rust
#[test]
fn cadence_from_env() {
    let env = |k: &str| match k { "RPC_URL" => Some("http://x".into()), "CADENCE" => Some("64@0".into()), "NEXT_CADENCE" => Some("128@5120".into()), _ => None };
    let c = Config::from_sources(None, env).unwrap();
    assert_eq!(c.cadence.next, Some(Change { window: 128, from_slot: 5120 }));
    let bad = |k: &str| match k { "RPC_URL" => Some("http://x".into()), "CADENCE" => Some("16@0".into()), _ => None };
    assert!(Config::from_sources(None, bad).is_err());
    let none = |k: &str| (k == "RPC_URL").then(|| "http://x".to_string());
    assert_eq!(Config::from_sources(None, none).unwrap().cadence, Cadence::DEFAULT);
}
```

In `tests.rs`:

```rust
#[tokio::test]
async fn cadence_endpoint_serves_the_configured_schedule() {
    // Router built as the other HTTP tests in this file build it, with
    // StateConfig { cadence: 64@0 next 128@5120, ..test_config() }.
    // GET /v1/cadence -> 200 and exactly
    // {"window":64,"from_slot":0,"next":{"window":128,"from_slot":5120}}
    // Same body after the fake tip moves past 5120.
}

#[tokio::test]
async fn candidate_cap_counts_windows_of_the_cadence() {
    // StateConfig { cadence: Cadence { window: 128, from_slot: 0, next: None }, ..test_config() }
    // One vote posts three different messages at slots 4991, 4950, 4900
    // (all in window 4864..4992 of 128; under 64 they would be two windows):
    // first two accepted, third Err(Reject::TooManyCandidates).
}
```

- [ ] **Step 2: Run them to see them fail**

Run: `cargo test --locked -p afterglow-coordinator cadence`
Expected: compile errors (`cadence` field, route missing).

- [ ] **Step 3: Implement.**
  - `from_sources` reads `CADENCE` / `NEXT_CADENCE` (either unset means its default) through `Cadence::parse_env`, adding the variable names to the error context.
  - `main.rs` after the first tip read: `cfg.cadence.check_notice(tip)` aborts start with the error. If `next.from_slot <= tip`, log a warning that the switch is already in force.
  - Log the cadence at start.
  - Add `CADENCE: ${CADENCE}` and `NEXT_CADENCE: ${NEXT_CADENCE}` to the coordinator manifest's env, and `CADENCE=64@0` / `NEXT_CADENCE=none` (each with a one-line comment) to devnet, edgenet, testnet and mainnet env files.
  - Add the `/v1/cadence` path to `openapi.rs`, as `/v1/boot` is.

- [ ] **Step 4: Run the coordinator tests**

Run: `cargo test --locked -p afterglow-coordinator && cargo clippy --locked -p afterglow-coordinator --all-targets -- -D warnings`
Expected: all pass, no warnings.

- [ ] **Step 5: Commit**

```bash
git add coordinator k8s
git commit -m "coordinator: announce the checkpoint cadence and cap windows by it"
```

---

### Task 3: Coordinator refuses slots that are not checkpoints

**Files:**
- Modify: `coordinator/src/chain.rs` (`Chain::slot_hashes`; `RpcChain` impl with `parse_slot_hashes`)
- Modify: `coordinator/src/fake.rs` (`FakeState.blocks`, `slot_hashes_fail`; `slot_hashes` impl)
- Modify: `coordinator/src/state.rs` (`StateConfig.check_checkpoints`, `slot_hashes_ttl`; `State::slot_hashes` cache)
- Modify: `coordinator/src/ingest.rs` (`Reject::NotACheckpoint`, `Reject::NotYetClosed`; `classify`; the check after freshness, before stake)
- Modify: `coordinator/src/http.rs` (status and message), `coordinator/src/openapi.rs`, `coordinator/src/metrics.rs` if rejects are listed there
- Modify: `loadgen/src/mock.rs` (`check_checkpoints: false`)
- Test: `coordinator/src/tests.rs`, `coordinator/src/chain.rs` tests

**Interfaces:**
- Consumes: Task 1's `Cadence::closes_window`; Task 2's `StateConfig.cadence`.
- Produces:
  - `Chain::slot_hashes(&self) -> impl Future<Output = Result<Vec<(u64, [u8; 32])>>> + Send`: newest first, at `finalized` commitment;
  - `pub fn parse_slot_hashes(data: &[u8]) -> Result<Vec<(u64, [u8; 32])>>` in `chain.rs`, decoding the sysvar's u64 LE count followed by `(u64 LE slot, [u8; 32])` entries;
  - `pub enum Checkpointness { Checkpoint, NotACheckpoint, NotYetClosed }` and `pub fn classify(entries: &[(u64, [u8; 32])], slot: u64, cadence: &Cadence) -> Checkpointness` in `ingest.rs`;
  - `StateConfig.check_checkpoints: bool` (default `true`) and `StateConfig.slot_hashes_ttl: Duration` (default 2 s);
  - `FakeState.blocks: Vec<u64>` (empty by default) and `FakeState.slot_hashes_fail: bool`.

`classify` (entries newest first):
- Find the slot. If it's there with a newer entry, the newer entry is its child: `Checkpoint` if `cadence.closes_window(slot, child)`, else `NotACheckpoint`.
- If it's the newest entry, or newer than the newest, or the list is empty: `NotYetClosed`.
- If it's absent but not newer than the newest entry: `NotACheckpoint` (not a block on this chain).

The fake's `slot_hashes` returns `blocks` at or below its tip, newest first, at most 512, with hash `[slot as u8; 32]`; it fails when `slot_hashes_fail` is set. `test_config()` in `tests.rs` sets `check_checkpoints: false`, because existing tests post arbitrary slots (Ruling below).

**Ruling (planned):** `check_checkpoints` exists so the fakes that post arbitrary slots (the existing coordinator tests and loadgen) need no modelled chain. Production `StateConfig::default()` is `true`, and `Config::state_config` never turns it off. If wrong, a test-only switch could be left off in a real build; `state_config_checks_checkpoints` pins it.

- [ ] **Step 1: Write the failing tests**

In `ingest.rs` (or `tests.rs`), pure `classify` tests, with `e = |s: &[u64]| s.iter().rev().map(|&x| (x, [0u8; 32])).collect::<Vec<_>>()` building newest-first entries:

```rust
#[test]
fn classify_last_block_of_window_is_a_checkpoint() {
    let c = Cadence::DEFAULT;
    assert_eq!(classify(&e(&[62, 63, 64]), 63, &c), Checkpointness::Checkpoint);
    assert_eq!(classify(&e(&[62, 63, 64]), 62, &c), Checkpointness::NotACheckpoint);
}
#[test]
fn classify_accepts_last_block_before_a_skipped_boundary() {
    assert_eq!(classify(&e(&[60, 65]), 60, &Cadence::DEFAULT), Checkpointness::Checkpoint);
}
#[test]
fn classify_newest_entry_is_not_yet_closed() {
    assert_eq!(classify(&e(&[62, 63]), 63, &Cadence::DEFAULT), Checkpointness::NotYetClosed);
}
#[test]
fn classify_beyond_newest_is_not_yet_closed() {
    assert_eq!(classify(&e(&[62, 63]), 127, &Cadence::DEFAULT), Checkpointness::NotYetClosed);
    assert_eq!(classify(&[], 127, &Cadence::DEFAULT), Checkpointness::NotYetClosed);
}
#[test]
fn classify_absent_older_slot_is_not_a_checkpoint() {
    assert_eq!(classify(&e(&[60, 65]), 63, &Cadence::DEFAULT), Checkpointness::NotACheckpoint);
}
```

In `chain.rs` tests: `parse_slot_hashes_reads_the_sysvar_layout`, which encodes 2 entries by hand (count 2, then `(10, [1;32])`, `(9, [2;32])`) and expects exactly those back. It must also return an error for a truncated buffer.

In `tests.rs`, with `check_checkpoints: true` and `FakeState.blocks` set:

```rust
#[tokio::test]
async fn non_checkpoint_slots_are_refused_before_verifying() {
    // blocks: every slot 4400..=5000; tip 5000; cadence DEFAULT.
    // post at 4991 (last block of 4928..4991) -> accepted
    // post at 4990 -> Err(Reject::NotACheckpoint), and the bad-signature
    //   metric is unchanged even when the post's signature is garbage
    // post at 5000 (newest entry) -> Err(Reject::NotYetClosed)
}

#[tokio::test]
async fn slot_hashes_failure_is_unavailable() {
    // slot_hashes_fail = true -> Err(Reject::ChainUnavailable)
}

#[tokio::test]
async fn slot_hashes_are_cached() {
    // two posts within the TTL -> one slot_hashes call on the fake
}

#[tokio::test]
async fn finalizes_across_a_cadence_switch() {
    // cadence 64@0 next 128@5120; blocks every slot 4600..=5400; tip moved
    // with the fake as in the existing finalization tests.
    // 60% of stake posts 5119 -> finalizes (Latest = 5119)
    // a post at 5183 -> Err(Reject::NotACheckpoint)
    // 60% posts 5247 -> finalizes (Latest = 5247)
}

#[test]
fn state_config_checks_checkpoints() {
    assert!(StateConfig::default().check_checkpoints);
    // and Config::from_sources(None, rpc-only env).state_config().check_checkpoints
}
```

Plus `reject_all_is_indexed_by_discriminant` gets the two new variants. HTTP status test: `NotACheckpoint` is 422 and `NotYetClosed` is 425.

- [ ] **Step 2: Run them to see them fail**

Run: `cargo test --locked -p afterglow-coordinator`
Expected: compile errors (`classify`, `slot_hashes`, new variants missing).

- [ ] **Step 3: Implement** the interfaces above.
  - `State::slot_hashes(&self, chain) -> Result<Arc<Vec<(u64, [u8; 32])>>>` caches like `State::tip`: one fetch at a time, the rest use what is cached.
  - In `check_and_store`, right after the freshness checks and only when `cfg.check_checkpoints`: classify the slot, mapping `NotACheckpoint` and `NotYetClosed` to the rejects and an RPC error to `unavailable`.
  - Messages: "slot is not the last block of its window on this coordinator's cadence (GET /v1/cadence)" and "the block closing this slot's window is not finalized here yet; retry".

- [ ] **Step 4: Run the tests and loadgen**

Run: `cargo test --locked -p afterglow-coordinator -p afterglow-loadgen && cargo clippy --locked -p afterglow-coordinator -p afterglow-loadgen --all-targets -- -D warnings`
Expected: all pass.

- [ ] **Step 5: Commit**

```bash
git add coordinator loadgen
git commit -m "coordinator: refuse slots that are not checkpoints on its cadence"
```

---

### Task 4: Sidecar follows the coordinator's cadence

**Files:**
- Create: `sidecar/src/cadence.rs`
- Modify: `sidecar/src/lib.rs` (module)
- Modify: `sidecar/src/source/mod.rs` (`finalized` takes `cadence: &Cadence`)
- Modify: `sidecar/src/source/agave.rs`, `sidecar/src/source/firedancer.rs` (use `cadence.closes_window`)
- Modify: `sidecar/src/signer.rs` (`HighWater::advance(slot, &Cadence)`)
- Modify: `sidecar/src/run.rs` (`run_loop` takes a `CadenceHandle`; `run` spawns the watcher)
- Modify: `sidecar/src/check.rs` (a cadence check)
- Test: in each file's tests, and `run.rs` tests

**Interfaces:**
- Consumes: Task 1's `Cadence`, `validate`, `closes_window`, `window_start`; Task 2's `GET /v1/cadence`.
- Produces:
  - `pub async fn fetch(client: &reqwest::Client, coordinator: &str) -> anyhow::Result<Cadence>`: `404` gives `Cadence::DEFAULT`; any other non-2xx, or a body that fails `validate`, is an error naming the problem.
  - `pub struct CadenceHandle { pub rx: watch::Receiver<Option<Cadence>>, pub refresh: Arc<tokio::sync::Notify> }` with `pub fn fixed(c: Cadence) -> CadenceHandle` (tests) and `pub fn spawn(client: reqwest::Client, coordinator: String) -> CadenceHandle`. The spawned task fetches at once, then after each `REFRESH_EVERY = Duration::from_secs(300)` or `refresh.notify_one()`. It sends a value only when it changes, logging the change at info. A transport error is a warning and an invalid cadence an error; both keep the last value.
  - `CheckpointSource::finalized(&mut self, cursor: Option<u64>, baseline: u64, cadence: &Cadence)`.
  - `HighWater::advance(&mut self, slot: u64, cadence: &Cadence) -> Result<bool>`: refuses when `cadence.window_start(slot) <= cadence.window_start(last)`.
  - `run_loop(source, signer, mark, poster, tip, metrics, cadence: &mut CadenceHandle)`.

`run_loop`:
- At each poll that would start a session (`session` is `None`), it calls `cadence.refresh.notify_one()`.
- With `*cadence.rx.borrow()` still `None`, it logs once at info ("waiting for the coordinator's cadence (GET /v1/cadence)") and skips the poll without starting a session.
- Otherwise it copies the current cadence and passes it to `finalized` and `advance`.

`check.rs` adds a line that fetches the cadence and reports `window`, `from_slot` and `next`, or the error.

- [ ] **Step 1: Write the failing tests**

`cadence.rs` tests (axum mock as `run.rs` tests serve one):

```rust
#[tokio::test]
async fn fetch_reads_and_validates() {
    // serves {"window":128,"from_slot":0,"next":null} -> Ok(Cadence{128,0,None})
    // serves {"window":8,"from_slot":0,"next":null} -> Err (message contains "window")
}
#[tokio::test]
async fn missing_endpoint_means_default_cadence() {
    // router without /v1/cadence -> Ok(Cadence::DEFAULT)
}
#[tokio::test]
async fn watch_keeps_the_last_good_cadence() {
    // mock answers 128@0, then (after refresh.notify_one()) an invalid body:
    // rx holds Some(128@0) throughout.
}
```

`signer.rs` tests:

```rust
#[test]
fn guard_holds_across_a_switch() {
    // c = 64@0 next 128@5120
    // advance(5119, &c) -> true; advance(5120 + 60, &c) -> true (new window)
    // advance(5183, &c) -> false (same 128-window as 5180)
}
#[test]
fn guard_after_restart_with_new_schedule_only() {
    // advance(5119, &64@0 next 128@5120) -> true; reload HighWater from disk;
    // advance(5247, &Cadence{128,5120,None}) -> true; advance(5119, same) -> false
}
```

`agave.rs` / `firedancer.rs` tests: for one chain (blocks every slot 5000..=5400, plus a gap 5180..=5190), both sources under `64@0 next 128@5120` yield checkpoints exactly `[5055, 5119, 5247, 5375]`. They must be the same list from both; reuse each file's existing chain builders.

`run.rs` tests:

```rust
#[tokio::test]
async fn signs_nothing_until_a_cadence_is_known() {
    // CadenceHandle whose rx is None: drive several polls over a chain with
    // closed windows; posted() is empty; then send Some(DEFAULT): windows
    // closed after the next session's baseline are signed.
}
#[tokio::test]
async fn signs_on_a_non_64_cadence() {
    // CadenceHandle::fixed(Cadence{128,0,None}); chain closes windows 127, 255:
    // only those are posted (not 63, 191).
}
```

Existing `run.rs` tests use `CadenceHandle::fixed(Cadence::DEFAULT)`.

- [ ] **Step 2: Run them to see them fail**

Run: `cargo test --locked -p afterglow-sidecar`
Expected: compile errors (`cadence` module, new parameters).

- [ ] **Step 3: Implement** the interfaces above; `run` builds `CadenceHandle::spawn(reqwest client, cfg.coordinator.clone())` beside the poster.

- [ ] **Step 4: Run the tests for every crate the trait change reaches**

Run: `cargo test --locked -p afterglow-sidecar -p afterglow-agave -p afterglow-firedancer && cargo clippy --locked --workspace --all-targets -- -D warnings`
Expected: all pass.

- [ ] **Step 5: Commit**

```bash
git add sidecar agave firedancer
git commit -m "sidecar: follow the coordinator's checkpoint cadence"
```

---

### Task 5: Loadgen, removing the constant, and the docs

**Files:**
- Modify: `loadgen/src/lib.rs`, `loadgen/src/main.rs` (`Params.window`; fetch the cadence)
- Modify: `crates/afterglow-core/src/checkpoint.rs`, `lib.rs` (delete `WINDOW` and the free `closes_window`; fix every remaining use in tests)
- Modify: `README.md` (checkpoint rule, quorum lifecycle, sidecar retry list with `NotYetClosed`/`NotACheckpoint`, `/v1/cadence` in the API table), `k8s/README.md` ("Changing the cadence" section: set `NEXT_CADENCE`, at least 1,500 slots ahead on a window boundary, redeploy; after the switch, move it into `CADENCE` and set `NEXT_CADENCE=none`)

**Interfaces:**
- Consumes: Task 1's `Cadence`, Task 4's `fetch` (or its own small GET: loadgen does not depend on the sidecar).
- Produces: `Params.window: u64` (default 64). Windows are `base_slot + w * window`.

- [ ] **Step 1: Write the failing test** in `loadgen/src/lib.rs` tests: `windows_follow_params_window`. With `Params { window: 128, base_slot: 6400, .. }`, window slots are `6400, 6528, 6656`.

- [ ] **Step 2: Run it to see it fail**

Run: `cargo test --locked -p afterglow-loadgen windows_follow`
Expected: compile error (`window` field).

- [ ] **Step 3: Implement.**
  - `main.rs` GETs `<url>/v1/cadence` (`404` means `Cadence::DEFAULT`), sets `p.window` to the window in force at `--slot` (or at `BASE_SLOT` with `--mock-chain`), and aligns `base_slot` with `window_start`.
  - Delete `WINDOW` and the free `closes_window` from core; `cargo build --workspace --all-targets` must find no remaining use.
  - Update the docs listed above.

- [ ] **Step 4: Run the whole workspace**

Run: `cargo test --locked --workspace && cargo clippy --locked --workspace --all-targets -- -D warnings`
Expected: all pass.

- [ ] **Step 5: Commit**

```bash
git add -A
git commit -m "loadgen and docs follow the cadence; drop the WINDOW constant"
```
