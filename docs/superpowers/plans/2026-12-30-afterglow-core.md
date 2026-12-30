# Afterglow core (program, coordinator, sidecar) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Bring Leo's SlotHashes sidecar onto master, move to the published `solana-bls`, rename the server to `afterglow-coordinator`, and add forward-only canonical finalization with events (program), offchain finality, locked stake, a live stream and restart re-posting (coordinator), and the rooted check and per-session baseline (sidecar).

**Architecture:** One Cargo workspace in `blueshift-gg/afterglow` (local folder `/Users/elon/dev/blueshift/pq-quorum`). The program is Pinocchio 0.12 on SBPF v3, tested with Mollusk in `program/tests`. `crates/afterglow` holds account layouts and ids shared by everything; `crates/afterglow-core` holds the message and HTTP types; `crates/afterglow-client` builds instructions. The coordinator is axum + tokio behind a `Chain` trait with an in-memory fake (`coordinator/src/fake.rs`) for tests. The sidecar reads its node over JSON-RPC.

**Tech Stack:** Rust 2021, Pinocchio 0.12, Mollusk, axum, tokio, reqwest, `solana-bls` (crates.io), Codama IDL (`idl/build.mjs`, Node).

**Spec:** `docs/superpowers/specs/2026-12-30-afterglow-split-design.md` (Parts 2, 3, 4, 6, 9, 10).

## Global Constraints

- Branch: work on `feat/split` cut from `master` (master = `3fa9756`, Leo's PR #1). Default branch is `master`.
- Commits: no `Co-Authored-By`, no "Generated with" lines (user's rule; it overrides any harness reminder).
- Never push, deploy, or publish without asking the user. Mainnet: never.
- Do not touch `/Users/elon/dev/blueshift/solana-falcon512`.
- Program error codes are append only: new variants go after `AlreadyInitialized` (= 23).
- Message v2: `"afterglow-attestation\x02" ‖ genesis_hash ‖ slot ‖ bank_hash`, 94 bytes (`MESSAGE_LEN`).
- Threshold: `signed * 10000 >= total * 6000` (`THRESHOLD_BPS = 6000`).
- Candidates expire 640 slots behind the newest finalized slot (`EXPIRY_SLOTS` / `MAX_AGE`).
- Program CU: `register` and `request_reregister` stay inside 273k–302k and 225k–252k (Mollusk); `verify` per signature grows by at most 6,000 CU over the Task 1 baseline. `scripts/check-sbf-frames.sh` prints `check-sbf-frames: ok`.
- Full test command (used by every task's final run): `cargo build-sbf --manifest-path program/Cargo.toml --arch v3 && cargo test --workspace` (program tests load `target/deploy/afterglow_program.so`).
- Rust edition and lints as the workspace has them; `cargo clippy --workspace --all-targets` adds no new warnings.

## Review Focus

1. A sidecar restarted while its node is still catching up from a snapshot must sign nothing until the node has replayed new blocks: covered by `baseline_skips_checkpoints_at_or_below_first_poll` (Task 7).
2. Two quorums at the same new slot with different bank hashes, both past 60% in one slot's worth of batches: only the first to cross becomes canonical, the second stays non-final and is closable: `second_bank_hash_at_finalized_slot_never_finalizes` (Task 3).
3. A coordinator restart between a sidecar's post and finalization: the sidecar re-posts and the checkpoint still finalizes: `reposts_after_boot_id_changes` (Task 8).
4. An event forged by calling the emit instruction directly from another transaction must fail: `emit_without_event_authority_fails` (Task 4).
5. `getBlocks` failing or returning an empty list (node RPC degraded) must stop signing, not sign unchecked: `rooted_check_failure_signs_nothing` (Task 7).

---

### Task 1: Merge Leo's branch and use solana-bls from crates.io

**Files:**
- Merge: `origin/feat/rooted-checkpoints` into `feat/split`
- Modify: `Cargo.toml` (workspace dependency), `program/Cargo.toml`, `server/Cargo.toml`, `crates/afterglow-client/Cargo.toml`, `program/src/bls.rs`

**Interfaces:**
- Produces: workspace dependency `solana-bls = "0.0.0"` (crates.io; it is commit `8228b9a`, published 2026-12-30). `program/src/bls.rs::verify_bls(pk, msg, sig, hints) -> Result<(), Error>` unchanged in signature.

- [ ] **Step 1: Branch and merge**

```bash
git switch master && git pull --ff-only && git switch -c feat/split
git merge --no-ff origin/feat/rooted-checkpoints -m "Merge feat/rooted-checkpoints: SlotHashes sidecar, message v2"
```
Expected: merge completes with no conflicts (checked on 2026-12-30).

- [ ] **Step 2: Record the baseline**

Run the full test command. Expected: all pass. Write down `verify` CU per signature printed by `program/tests/quorum.rs` (`--nocapture`); it is the baseline for the Global Constraint.

- [ ] **Step 3: Switch to crates.io**

Workspace `Cargo.toml`: `solana-bls = "0.0.0"`. Drop `features = ["std"]` everywhere (the feature no longer exists; `solana_bls::compute` is available on every non-Solana target). In `program/src/bls.rs` call `solana_bls::verify_with_hints` (renamed from `verify` in that version; `verify` is now the hint-free `big-mod-exp` variant and must not be used). Keep `pub use solana_bls::syscall::sha256;`.

- [ ] **Step 4: Verify**

Run the full test command and `scripts/check-sbf-frames.sh`. Expected: all pass, `check-sbf-frames: ok`, register/re-register CU inside the Global Constraint ranges.

- [ ] **Step 5: Commit**

```bash
git commit -am "Use solana-bls 0.0.0 from crates.io (verify_with_hints)"
```

### Task 2: Rename server to afterglow-coordinator

**Files:**
- Move: `server/` → `coordinator/` (`git mv`)
- Modify: workspace `Cargo.toml` members; `coordinator/Cargo.toml` (`name = "afterglow-coordinator"`, binary `afterglow-coordinator`); every `afterglow_server::` path; `scripts/e2e-local.sh`, `scripts/cluster/*`, `loadgen/` references; `README.md` (server guide → coordinator guide); `idl/` docs if they name the server.

**Interfaces:**
- Produces: crate `afterglow_coordinator` with the same public modules as `afterglow_server` had.

- [ ] **Step 1: Rename**

`git mv server coordinator`, update names and paths. `rg -n "afterglow[-_]server|server/" --glob '!target' --glob '!docs/superpowers/**'` must return nothing except prose that means a generic server.

- [ ] **Step 2: Verify and commit**

Run the full test command. Expected: same pass count as Task 1.
```bash
git commit -am "Rename server to afterglow-coordinator"
```

### Task 3: Program: one canonical finalization per slot, forward only

**Files:**
- Modify: `program/src/lib.rs` (error), `program/src/quorum.rs` (`open`, `verify`, `close`), `crates/afterglow-client/src/ix.rs` (`open`), `idl/build.mjs` + regenerate `idl/afterglow.json`, `coordinator/src/finalizer.rs` and `coordinator/src/fake.rs` (new `open` account list)
- Test: `program/tests/quorum.rs`, `crates/afterglow-client/src/tests.rs`

**Interfaces:**
- Produces: `Error::Superseded = 24` (custom error 24). `ix::open(payer: &Pubkey, table: &Pubkey, message: &[u8; MESSAGE_LEN]) -> Instruction` now passes accounts `[payer (s,w), quorum (w), table, latest, system]`.
- Rules (spec Part 3):
  - `open`: fails `Superseded` if `slot <= Latest.slot`.
  - `verify` on a quorum with `status == 0` and `slot <= Latest.slot`: fails `Superseded` before checking any signature.
  - `verify` on a final quorum (`status == 1`): still adds signers (unchanged).
  - The batch that crosses 60% sets `status = 1` and `Latest` together, only when `slot > Latest.slot` (it always is, given the check above).
  - `close`: allowed when `Latest.slot > slot` (unchanged), or when `Latest.slot == slot` and the quorum is not `Latest.quorum`.

- [ ] **Step 1: Write the failing tests** in `program/tests/quorum.rs`

```rust
#[test] fn open_at_or_below_latest_fails_superseded()        // Latest at 128: open at 128 and 64 → Error::Superseded
#[test] fn verify_nonfinal_quorum_below_latest_fails_superseded() // open 64, finalize 128 elsewhere, verify 64 → Superseded
#[test] fn second_bank_hash_at_finalized_slot_never_finalizes()   // open A and B at 128 (different bank hashes) before either is final;
                                                              // push A past 60% → Latest = A; verify B with 100% stake → Superseded; B.status == 0
#[test] fn close_noncanonical_quorum_at_latest_slot()       // B from above closes at once; A cannot (TooEarly) until Latest moves past 128
#[test] fn verify_after_finalization_still_adds_signers()   // existing behaviour kept: A gains a signer, signed_stake grows
```

- [ ] **Step 2: Run them to see them fail**

Run: `cargo build-sbf --manifest-path program/Cargo.toml --arch v3 && cargo test -p afterglow-program --test quorum superseded noncanonical`
Expected: FAIL (`Superseded` does not exist / opens succeed).

- [ ] **Step 3: Implement** the rules above in `program/src/quorum.rs`; `open` reads the slot with the existing `latest_slot(program_id, latest)`. Update `ix::open`, the IDL (`open` gains the `latest` account; error 24 `Superseded`), and the coordinator's calls. Update existing tests that open quorums to pass `latest`.

- [ ] **Step 4: Verify**

Run the full test command. Expected: all pass, including `idl/check.mjs` fixtures (`program/tests/idl_fixtures.rs`).

- [ ] **Step 5: Commit**

```bash
git commit -am "program: one canonical finalization per slot, forward only"
```

### Task 4: Program: finalization and Signed events by self-CPI

**Files:**
- Modify: `crates/afterglow/src/lib.rs` (constants, event types), `program/src/lib.rs` (dispatch `EMIT`), `program/src/quorum.rs` (`verify` emits), new `program/src/event.rs`, `crates/afterglow-client/src/ix.rs` (`verify` accounts), `idl/build.mjs` + `idl/afterglow.json`, `coordinator/src/finalizer.rs`, `coordinator/src/fake.rs`, `crates/afterglow-client/src/tx.rs` (`verify_cu` if the measured cost needs it)
- Test: `program/tests/quorum.rs`, `crates/afterglow/src/tests.rs`

**Interfaces:**
- Produces in `crates/afterglow`:
  - `pub const EMIT: u8 = 10;`, `pub const EVENT_AUTHORITY_SEED: &[u8] = b"event_authority";`
  - `pub const FINALIZED_EVENT_DISC: [u8; 8]` = first 8 bytes of `sha256("afterglow:finalized")`; `pub const SIGNED_EVENT_DISC: [u8; 8]` = first 8 bytes of `sha256("afterglow:signed")`.
  - `pub struct FinalizedEvent<'a>` with `parse(data: &'a [u8]) -> Result<Self, Error>` and accessors `quorum() -> &[u8;32]`, `slot() -> u64`, `epoch() -> u64`, `signed_stake() -> u64`, `total_stake() -> u64`, `message() -> &[u8; MESSAGE_LEN]`, `bitmap() -> &[u8]`, `has_signed(rank: usize) -> bool`.
    Layout after the disc: `quorum[32] ‖ slot u64 ‖ epoch u64 ‖ signed u64 ‖ total u64 ‖ message[94] ‖ bitmap_len u32 (bits) ‖ bitmap[ceil(bitmap_len/8)]`, all little-endian.
  - `pub struct SignedEvent<'a>`: `parse`, `quorum()`, `signed_stake()`, `signers() -> u32`, `ranks() -> impl Iterator<Item = u16>`. Layout: `quorum[32] ‖ signed u64 ‖ signers u32 ‖ count u16 ‖ ranks[count] u16`.
  - `pub fn event_authority() -> (Pubkey-bytes, bump)` helper as the crate's style has for other PDAs.
- `verify` accounts become `[quorum (w), table, latest (w), event_authority, afterglow program, keys…]`. `ix::verify` keeps its signature and adds the two accounts.
- `EMIT` instruction: accounts `[event_authority (signer)]`, data = `EMIT ‖ disc ‖ payload`. It fails `WrongPda` unless account 0 is the `["event_authority"]` PDA and a signer; otherwise it does nothing (the data lives in the inner instruction).
- When `verify` makes a quorum final it emits one `FinalizedEvent` (bitmap after this batch). When it adds signers to an already-final quorum it emits one `SignedEvent` with the ranks this batch added. A batch that adds nothing emits nothing. A non-final batch emits nothing.

- [ ] **Step 1: Write the failing tests**

```rust
// crates/afterglow/src/tests.rs
#[test] fn finalized_event_roundtrip()   // build bytes per the layout, parse, every accessor matches; has_signed(rank) per bit
#[test] fn signed_event_roundtrip()
// program/tests/quorum.rs
#[test] fn finalizing_batch_emits_finalized_event() // inner instruction to PROGRAM with data[0]==EMIT, FinalizedEvent parses,
                                                    // slot/message/signed/total equal the quorum account, bitmap equals Q_BITMAP bytes
#[test] fn late_signer_emits_signed_event()          // ranks == the batch's new ranks
#[test] fn nonfinal_batch_emits_nothing()
#[test] fn emit_without_event_authority_fails()      // top-level EMIT with any signer but the PDA → WrongPda
```
Mollusk exposes inner instructions on the result; if the pinned Mollusk version does not, assert on the CPI by the program log line Mollusk records for the invoke and note the substitution in the ledger.

- [ ] **Step 2: Run them to see them fail**

Run: `cargo test -p afterglow --lib event && cargo build-sbf --manifest-path program/Cargo.toml --arch v3 && cargo test -p afterglow-program --test quorum event`
Expected: FAIL (types and instruction missing).

- [ ] **Step 3: Implement** `program/src/event.rs` (`emit_finalized`, `emit_signed`, `process_emit`) with `invoke_signed` on the event authority seeds; keep the event buffer off the 4 KiB frame (build it in a `#[inline(never)]` function or on the heap). Update `ix::verify`, IDL (instruction `emit`, account `eventAuthority`, the two event payloads as defined types), coordinator transaction builders and the fake chain.

- [ ] **Step 4: Verify**

Run the full test command and `scripts/check-sbf-frames.sh`. Expected: pass; `verify` CU per signature within baseline + 6,000.

- [ ] **Step 5: Commit**

```bash
git commit -am "program: emit finalization and signed events by self-CPI"
```

### Task 5: Coordinator: offchain finality, superseded, locked stake

**Files:**
- Modify: `crates/afterglow-core/src/api.rs`, `coordinator/src/state.rs`, `coordinator/src/finalizer.rs`, `coordinator/src/purger.rs`, `coordinator/src/http.rs`
- Test: `coordinator/src/tests.rs`, `crates/afterglow-core/src/api.rs` tests

**Interfaces:**
- Produces in `afterglow_core::api`:
  - `CheckpointState` = `Pending | FinalOffchain | Finalized | Expired | Superseded` (serde snake_case: `pending`, `final_offchain`, `finalized`, `expired`, `superseded`). `Finalizing` is removed: a candidate the finalizer is working on is `FinalOffchain`.
  - `CheckpointStatus` gains `bank_hash: String` (hex), `locked_stake: u64`, `signers: u32`.
- Rules:
  - `FinalOffchain` as soon as verified signed stake meets the threshold (same formula as the program).
  - `Finalized` when `Latest` points at this candidate (existing tip logic). `Superseded` when `Latest.slot >= slot` and `Latest` is another candidate, or the slot is older than `Latest`.
  - `locked_stake` = sum of stake of signers whose cached `KeyEntry` has `bls_recovery == false` and no pending re-registration. `KeyEntry` gains `bls_recovery: bool` and `pending: bool` from `FalconKey::bls_recovery()` / `pending_key_hash()`.
  - Purger closes quorums this coordinator opened as soon as they are `Superseded` (no `MAX_AGE` wait), and canonical ones once `Latest` moves past them (unchanged).

- [ ] **Step 1: Write the failing tests** in `coordinator/src/tests.rs` using the existing `Env`

```rust
#[tokio::test] async fn candidate_is_final_offchain_at_threshold()      // stakes [3,1,1]: after the 3-stake signer, state == FinalOffchain before any tx
#[tokio::test] async fn candidate_superseded_when_other_hash_wins()     // two hashes at one slot; Latest → A; B.state == Superseded
#[tokio::test] async fn locked_stake_counts_only_locked_keys()          // signer 0 bls_recovery=false, signer 1 true: locked == stake0
#[tokio::test] async fn pending_reregister_is_not_locked()
#[tokio::test] async fn purger_closes_superseded_quorum_at_once()
```
and `checkpoint_state_json` in `api.rs`: every variant serializes to its snake_case name.

- [ ] **Step 2: Run to see them fail**: `cargo test -p afterglow-coordinator final_offchain superseded locked purger_closes && cargo test -p afterglow-core checkpoint_state_json` → FAIL.

- [ ] **Step 3: Implement** per the rules. The fake chain's `FalconKey` builder gains the two flags.

- [ ] **Step 4: Verify**: full test command → pass.

- [ ] **Step 5: Commit**: `git commit -am "coordinator: offchain finality, superseded candidates, locked stake"`

### Task 6: Coordinator: live stream

**Files:**
- Create: `coordinator/src/stream.rs`
- Modify: `coordinator/src/state.rs` (publish on change), `coordinator/src/http.rs` (route), `crates/afterglow-core/src/api.rs` (event type)
- Test: `coordinator/src/tests.rs`

**Interfaces:**
- Produces: `GET /v1/stream`, Server-Sent Events, event name `checkpoint`, data = JSON `CheckpointEvent { slot, message_hash, bank_hash, state, signed_stake, locked_stake, total_stake, signers, tx: Option<String> }` (`tx` = signature of the transaction that finalized it, when known). In `afterglow_core::api`.
- `State` owns a `tokio::sync::broadcast::Sender<CheckpointEvent>` (capacity 1024). It sends on every state change immediately and on stake changes at most every 200 ms per candidate (coalesce; the last value always goes out). A lagging subscriber gets the stream resumed from now (drop missed, no error to others). Keep-alive comment every 15 s.

- [ ] **Step 1: Failing tests**

```rust
#[tokio::test] async fn stream_emits_state_changes_in_order()   // pending → final_offchain → finalized for one candidate
#[tokio::test] async fn stream_coalesces_stake_updates()        // 10 signers within 50 ms → ≤ 2 stake events, last has full stake
#[tokio::test] async fn slow_subscriber_does_not_block_others()
```
Use axum's test client (`tower::ServiceExt::oneshot` + body stream) as the existing HTTP tests do.

- [ ] **Step 2: Run, see FAIL.** `cargo test -p afterglow-coordinator stream_`

- [ ] **Step 3: Implement** with `axum::response::sse`.

- [ ] **Step 4: Verify**: full test command → pass.

- [ ] **Step 5: Commit**: `git commit -am "coordinator: /v1/stream server-sent events"`

### Task 7: Sidecar: per-session baseline and rooted check

**Files:**
- Modify: `sidecar/src/source.rs`, `sidecar/src/run.rs`
- Test: `sidecar/src/source.rs` tests, `sidecar/src/run.rs` tests (with the existing `testutil.rs` mock RPC)

**Interfaces:**
- Produces: `source::finalized(rpc: &str, cursor: Option<u64>, baseline: u64) -> Result<(u64, Vec<Attestation>)>`: returns pairs with `child.slot > cursor` (when `cursor` is `Some`) **and** `parent.slot > baseline`. `source::rooted(rpc: &str, slots: &[u64]) -> Result<bool>`: one `getBlocks(min, max, {commitment: "finalized"})` call; true only if every slot is in the result.
- `run_loop` keeps a `Session { baseline: u64, cursor: u64 }`. On start and after any failed poll the session is `None`; the first successful poll sets `baseline = cursor = newest` and signs nothing. `mark` (`HighWater`) is no longer used as the starting cursor; it stays the double-sign guard (`mark.advance(slot)` before signing, unchanged).
- Before signing a batch, `rooted(&[parent, child])` for each checkpoint (one call covering the batch's min..max). If it returns false or errors, sign nothing this poll and keep the cursor where it was (retry next poll). Leo's "SlotHashes does not reach back far enough" warning and resume-from-mark logic are removed.

- [ ] **Step 1: Failing tests**

```rust
#[tokio::test] async fn first_poll_signs_nothing()
#[tokio::test] async fn baseline_skips_checkpoints_at_or_below_first_poll() // first poll newest=130; next poll has (parent 127, child 131) → skipped (127 <= 130) and (parent 191, child 193) → signed
#[tokio::test] async fn failed_poll_starts_a_new_session()                 // error, then newest=400 → signs nothing at 400
#[tokio::test] async fn unrooted_child_waits()                             // getBlocks lacks child → nothing signed; next poll includes it → signed once
#[tokio::test] async fn rooted_check_failure_signs_nothing()               // getBlocks returns RPC error / [] → nothing signed, cursor unchanged
#[tokio::test] async fn restart_does_not_resign_marked_slot()             // existing guard still holds with new session logic
```

- [ ] **Step 2: Run, see FAIL.** `cargo test -p afterglow-sidecar session rooted first_poll`

- [ ] **Step 3: Implement.**

- [ ] **Step 4: Verify**: full test command → pass.

- [ ] **Step 5: Commit**: `git commit -am "sidecar: per-session baseline and rooted check"`

### Task 8: Boot id, lock hint, re-posting, health, status

**Files:**
- Modify: `coordinator/src/http.rs` (`AcceptedBody`, health), `coordinator/src/state.rs` (`boot_id`, proven keys), `coordinator/src/config.rs` (`low_balance_lamports`, default 1_000_000_000), `crates/afterglow-core/src/api.rs` (`AttestationAccepted`), `sidecar/src/poster.rs`, `sidecar/src/main.rs` + `sidecar/src/commands.rs` (`status`)
- Test: `coordinator/src/tests.rs`, `sidecar/src/poster.rs` tests, `sidecar/src/commands.rs` tests

**Interfaces:**
- `afterglow_core::api::AttestationAccepted { signed_stake: u64, total_stake: u64, boot_id: String, lock_recommended: bool }`, returned with 202 and also as the body of the 409 duplicate response (so a sidecar learns `boot_id` either way). `boot_id` = 16 random bytes hex, fixed per process.
- `lock_recommended` = the signer's key has `bls_recovery == true` and one of its signatures is in a quorum that reached `Finalized` (the coordinator records the vote when a candidate it holds becomes `Finalized`, bitmap known from its own verify batches or the `FinalizedEvent`-equivalent `Quorum` account read it already does).
- Coordinator `/health`: 503 with a plain-text reason when no new slot from RPC for 60 s, or payer balance < `low_balance_lamports`; 200 otherwise.
- Sidecar `Poster` keeps every `AttestationPost` it made for slots not yet expired (640 slots). It remembers the last `boot_id` seen; when a response carries a different one, it re-posts every kept post that is not expired (re-posting is not re-signing; `HighWater` untouched). On the first `lock_recommended: true` per process it logs at warn: `Falcon key proven onchain; lock it against BLS takeover: afterglow-sidecar disable-bls-recovery --key <path>` with the configured key path.
- `afterglow-sidecar status --config <path>` prints: vote, Falcon key hash (sha256 of prepared key, hex), registered slot, `bls_recovery` on/off, pending re-registration epoch or `none`, and whether the onchain key matches the loaded one.

- [ ] **Step 1: Failing tests**

```rust
// coordinator
#[tokio::test] async fn accepted_body_has_stable_boot_id()          // two posts → same boot_id; 409 body carries it too
#[tokio::test] async fn lock_recommended_after_signature_finalizes() // false before Latest reaches the candidate, true after, false once bls_recovery=false
#[tokio::test] async fn health_red_on_stale_slot_and_low_balance()
// sidecar
#[tokio::test] async fn reposts_after_boot_id_changes()   // mock server answers boot "a", then "b": every unexpired post is sent again exactly once
#[tokio::test] async fn expired_posts_are_not_reposted()
#[test] fn status_prints_key_state()                      // against testutil mock RPC returning a FalconKey
```

- [ ] **Step 2: Run, see FAIL.**

- [ ] **Step 3: Implement.**

- [ ] **Step 4: Verify**: full test command → pass.

- [ ] **Step 5: Commit**: `git commit -am "boot id re-posting, lock hint, coordinator health, sidecar status"`

### Task 9: Local cluster run, docs

**Files:**
- Modify: `scripts/cluster/run.py`, `scripts/cluster/afterglow-cluster.rs` (coordinator name, new accounts), `scripts/e2e-local.sh`, `README.md`, `docs/superpowers/specs/2026-12-27-afterglow-design.md` (one line pointing to the split design)

- [ ] **Step 1: Run the four-validator cluster** per `scripts/cluster` instructions. Expected: at least three consecutive checkpoints reach `finalized` on the coordinator's `/v1/checkpoints/{slot}`, `/v1/stream` shows `pending → final_offchain → finalized`, and restarting the coordinator mid-run loses no checkpoint (re-posting). Record slots and transaction signatures in the README's live-runs section.

- [ ] **Step 2: README**: one sidecar for Agave and Firedancer (Agave `--rpc-port` on localhost; Firedancer `[rpc]` tile), the guarantee and its limits (spec 2.1–2.4: locked stake, BLS-only registration, upgrade authority, snapshot rule), the coordinator's new states, `/v1/stream`, `status`, and the lock prompt.

- [ ] **Step 3: Full test command, then commit**: `git commit -am "docs and cluster script for the split"`
