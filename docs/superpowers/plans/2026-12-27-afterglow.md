# Afterglow (v2) Implementation Plan

> **Note, 2026-12-30:** the program id in this document is superseded by `Afterg1owgMvi2UpoXsuQUsFYPEXR7MXJQfv3T5B1xGQ`, deployed fresh on every cluster.

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** One repo `blueshift-gg/afterglow` with the renamed program, a tiny geyser plugin, a validator sidecar that signs 64-slot Falcon checkpoints, and an in-memory server that finalizes them onchain with the fewest signers.

**Architecture:** The pq-quorum workspace (program, reader, BLS, client) is merged with its Pinocchio-0.12 branch and renamed to `afterglow-*`. A new `afterglow-core` crate holds the Attestation message, the checkpoint rule and the HTTP wire types shared by `plugin/`, `sidecar/` and `server/`. The server talks to the chain through a `Chain` trait so its logic is unit-tested with fakes and exercised live at the end.

**Tech Stack:** Rust 2021, Pinocchio 0.12, Mollusk 0.18.1, tokio + axum + reqwest (server/sidecar), solana-message 6 (TXv1), pqcrypto-falcon (signing), solana-bls-signatures 4.1.0, agave-geyser-plugin-interface (plugin, same version the old plugin uses), metrics + metrics-exporter-prometheus.

**Spec:** `docs/superpowers/specs/2026-12-27-afterglow-design.md` (earlier: `2026-12-26-pq-quorum-design.md`).

## Global Constraints

- Program id `9N2YhE1G6m2ZVUj7VTeG1NTEsnQZdgq1zp2pa72xggRc` unchanged (keypair `deploy/pq_quorum-keypair.json`, gitignored; keep the file, rename optional). SBPF v3 (`cargo build-sbf --arch v3`), Mollusk 0.18.1, Pinocchio 0.12.0 / pinocchio-system 0.7.1.
- Stake set: epoch-stakes program `Stakes3chUwJJn6hX3Ts5oBP9nJCjd6HRRLyFa1mzYH`, `current` 9rWmn3hLqDRk1o336UPsqCi7hsBys2mAdRcDtMPWDQVa, `previous` 526DWBGBhZJDnsXDNJGHsroXbtQ9TN82WCNLZN4efk7Y.
- Afterglow message: 126 B = `"afterglow-attestation"(21) ‖ 1 ‖ genesis(32) ‖ slot LE(8) @54 ‖ block_id(32) ‖ bank_hash(32)`. Standard Falcon-512, 666-byte padded signatures.
- Checkpoint rule: boundary `B = 64w + 63`; checkpoint = the block named by the first block-final certificate recorded in a finalized block with slot >= B.
- Candidates live 640 slots. Threshold `signed*10_000 >= total*6_000`. Verify batches of 5 (TXv1 ≤ 4096 B).
- Server: in-memory, best effort; no Postgres/outbox/object store. Never trust the server for correctness (the program checks everything).
- Default branch `master`; commit messages carry no attribution trailers. Devnet upgrade approved; no mainnet deploy. Kill only specific PIDs. Never send the user's email anywhere.
- Push target `blueshift-gg/afterglow` (private), approved by the user; create it with `gh repo create blueshift-gg/afterglow --private`.

## Review Focus

1. **Late certificates:** a block-final cert for a slot <= B recorded in a footer after a later slot's cert must not change the chosen checkpoint once chosen → Task 3 `cert_order_is_by_recording_block`.
2. **Plugin back-pressure:** sidecar absent/slow must never block geyser callbacks → Task 4 `drops_frames_when_sidecar_absent`.
3. **Server equivocation/spam:** two different messages for one slot, a vote posting > 2 candidates in a window, invalid signatures, unregistered/unstaked votes → Task 6 tests.
4. **Finalizer races:** a newer candidate reaching 60% while an older one is mid-submission; a verify batch failing on one bad signature → Task 7 tests.
5. **Epoch boundary:** attestations for an epoch whose stake set isn't published yet are rejected (metric), not crash or misweight → Task 6 `rejects_epoch_without_stake_set`.

---

### Task 1: Merge the branches and carry-forward fixes

**Files:** merge `feat/stakes-p12` into `feat/pq-quorum`; modify `crates/bls/src/fp.rs`, `crates/bls/src/fp2.rs`, `crates/bls/src/{iso.rs,sswu.rs}` (tests), add `scripts/check-sbf-frames.sh`, update `docs/superpowers/plans/2026-12-26-pq-quorum.md` hint note.

- [ ] **Step 1:** In `/Users/elon/dev/blueshift/pq-quorum` (branch `feat/pq-quorum`): `git merge --no-ff feat/stakes-p12`. Resolve conflicts keeping BOTH sides' intent: BLS speed-up (`add_into`, Montgomery hints, fp29 kernels) and the Pinocchio 0.12 port + `StakeSet`. Regenerate `Cargo.lock` by building.
- [ ] **Step 2: Run** `cd program && cargo build-sbf --arch v3 && cd .. && cargo test --workspace` → all pass (≈121+ tests); `cd idl && npm run build && node check.mjs --fixtures ../target/idl-fixtures` → all checks passed.
- [ ] **Step 3: Failing tests** for the carried-forward minors: `iso_zero_denominator_requires_zero_inv` (x = −6(1−u), y from compute-mode sqrt: `verify(x,y,0) == Some(INFINITY)`, `verify(x,y,ONE) == None`); `add_verify_two_torsion_is_infinity` (y0 = y1 = 0); `add_verify_rejects_zero_slope_for_finite_sum`. Make `Fp::mul_small` / `Fp2::mul_small` `pub(crate)` with a hard `assert!(k < 1 << 20)`.
- [ ] **Step 4:** `scripts/check-sbf-frames.sh`: runs `cargo build-sbf --arch v3` in `program/` and exits non-zero if output matches `overflows|Stack offset|exceeded max offset`. Run it → exit 0.
- [ ] **Step 5:** Note at the top of the old plan doc that hint semantics changed (point to `crates/bls/src/lib.rs` `Hints`). Run the full suite → PASS. Commit `chore: merge Pinocchio 0.12 branch; carry-forward review fixes`.

### Task 2: Rename to Afterglow, archive the old repo

**Files:** every `Cargo.toml`, `crates/*`, `program/`, `client/`, `idl/build.mjs`, `idl/check.mjs`, `README.md`, `.gitignore`.

**Interfaces (produces):** packages `afterglow-program` (lib name `afterglow_program`, .so `target/deploy/afterglow_program.so`), `afterglow` (reader, was `pq-quorum`, crate path `afterglow::`), `afterglow-bls` (was `pq-quorum-bls`), `afterglow-client` (was `pq-quorum-client`; move `client/` → `crates/afterglow-client/`). Domain-separation strings inside signed messages (`"pq-quorum-register-v1"` etc.) are **unchanged** (changing them would invalidate existing registrations and gains nothing).

- [ ] **Step 1:** Rename packages, directories and `use` paths; IDL program name `afterglow`, regenerate `idl/pq_quorum.json` as `idl/afterglow.json`. Program id unchanged.
- [ ] **Step 2: Run** `scripts/check-sbf-frames.sh && cargo test --workspace` and the IDL fixture check → PASS.
- [ ] **Step 3:** Import the old repo's history: `git fetch /Users/elon/dev/blueshift/afterglow feat/loadgen:archive/ml-dsa` (keep `master` there too as `archive/ml-dsa-master` if it differs). No files from it land on the trunk in this task.
- [ ] **Step 4:** README retitled "Afterglow", with a one-paragraph overview of program/plugin/sidecar/server (sections for the latter three can say "see Task N" placeholders removed in Task 9 — write real one-liners now). Commit `refactor: rename pq-quorum to afterglow; archive ML-DSA history`.

### Task 3: afterglow-core (message, checkpoint rule, wire types)

**Files:** create `crates/afterglow-core/{Cargo.toml,src/lib.rs,src/message.rs,src/checkpoint.rs,src/api.rs}`.

**Interfaces (produces):**
- `message::{Attestation { slot: u64, block_id: [u8;32], bank_hash: [u8;32] }, ATTESTATION_DOMAIN, ATTESTATION_VERSION = 1, MESSAGE_LEN = 126}`; `Attestation::message_bytes(&self, genesis: &[u8;32]) -> [u8;126]`; `Attestation::parse(msg: &[u8;126], genesis: &[u8;32]) -> Option<Attestation>` (checks prefix, version, genesis). Port from `/Users/elon/dev/blueshift/afterglow/crates/afterglow-core/src/message.rs` (same bytes; keep its exact-layout test).
- `checkpoint::{FinalizedFooter { slot: u64, bank_hash: [u8;32], cert: Option<(u64, [u8;32])> }, CheckpointTracker, WINDOW = 64}`; `CheckpointTracker::new(start_slot: u64)`; `fn push(&mut self, f: FinalizedFooter) -> Vec<Attestation>` — feed finalized footers in slot order; returns each window's checkpoint exactly once, as soon as determined. It remembers `bank_hash` per recent slot (≥ 640 slots) so a certified slot's bank_hash is available; if the certified slot's footer was never seen, that window is skipped (returned nowhere, counted via `fn skipped(&self) -> u64`).
- `api::{AttestationPost { vote: String /*base58*/, slot: u64, message: String /*hex 126 B*/, signature: String /*hex 666 B*/ }, KeyActionPost { vote: String, action: KeyAction }, enum KeyAction { Rotate { new_falcon_pubkey: String, signature: String }, SetBlsRecovery { enabled: bool, signature: String }, CancelReregister { signature: String }, FinishReregister { new_falcon_pubkey: String }, RequestReregister(SignedRegistration-as-JSON) }, LatestResponse { slot, quorum, message_hash }, CheckpointStatus { slot, message_hash, signed_stake, total_stake, state: "pending"|"finalizing"|"finalized"|"expired" }}`; registration body is `afterglow_client::registration::SignedRegistration` JSON (re-export).

- [ ] **Step 1: Failing tests** (`checkpoint.rs`): `boundary_block_certified_in_own_window` (cert for slot 63 recorded at slot 64 → checkpoint 63); `skipped_boundary_uses_first_cert_after` (no block at 63; first finalized block ≥ 63 is 65 with cert for 61 → checkpoint 61); `cert_order_is_by_recording_block` (block 64 carries cert 60, block 66 carries cert 63 → checkpoint 60, never re-emitted as 63); `blocks_without_cert_are_skipped_over` (64, 65 no cert, 66 cert 62 → 62); `emits_each_window_once_across_many_windows` (3 windows); `missing_certified_footer_skips_window` (cert names a slot whose footer was never pushed → nothing emitted, `skipped() == 1`). `message.rs`: `message_layout_is_exact`, `parse_rejects_wrong_genesis_or_prefix`.
- [ ] **Step 2: Run** `cargo test -p afterglow-core` → FAIL. **Step 3: Implement.** **Step 4: Run** → PASS. **Step 5: Commit** `feat(core): attestation message, checkpoint rule, wire types`.

### Task 4: Plugin (footers → Unix socket)

**Files:** create `plugin/{Cargo.toml,src/lib.rs,src/plugin.rs,src/pairing.rs,src/frame.rs}`.

**Interfaces:**
- Frame (fixed 81 B, ruling vs. spec's 72-B sketch: the checkpoint rule needs every finalized footer's cert, not pre-paired attestations): `slot LE8 ‖ bank_hash 32 ‖ has_cert u8 ‖ cert_slot LE8 ‖ cert_block_id 32`. `frame::encode(&FinalizedFooter) -> [u8;81]`, `frame::decode(&[u8;81]) -> Option<FinalizedFooter>` (in afterglow-core if the sidecar needs it — put `encode/decode` in `afterglow-core::checkpoint` and use them from both).
- `pairing.rs`: adapted from the old plugin's `pairing.rs` (`/Users/elon/dev/blueshift/afterglow/crates/afterglow-plugin/src/pairing.rs`): pair `Footer { slot, bank_id, bank_hash, cert }` with `Rooted { slot, bank_id }` and emit `FinalizedFooter` for rooted banks (in slot order), instead of attestations.
- Config JSON: `{ "libpath": ..., "socket": "/run/afterglow/footers.sock", "max_queue": 4096 }`.

- [ ] **Step 1: Failing tests:** `frame_roundtrip`; `pairs_footer_with_rooted_bank` and `emits_in_slot_order`; `drops_frames_when_sidecar_absent` (writer thread with no listener: `send()` returns immediately, drop counter increments, never blocks; bounded queue).
- [ ] **Step 2: Run** `cargo test -p afterglow-plugin` → FAIL. **Step 3: Implement** (geyser callbacks only enqueue into a bounded channel; a writer thread connects/reconnects to the socket and writes frames). Same `agave-geyser-plugin-interface` version as the old plugin. **Step 4: Run** → PASS; `cargo build --release -p afterglow-plugin` builds the cdylib. **Step 5: Commit** `feat(plugin): forward finalized footers to the sidecar`.

### Task 5: Sidecar

**Files:** create `sidecar/{Cargo.toml,src/main.rs,src/config.rs,src/source.rs,src/signer.rs,src/poster.rs,src/commands.rs}`.

**Interfaces:**
- `source::{FooterSource}` trait: `async fn next(&mut self) -> anyhow::Result<FinalizedFooter>`; impls `SocketSource` (listens on the Unix socket, decodes frames) and `RpcSource` (polls finalized slots and reads each block's footer: bank_hash + block-final cert. Confirm the exact RPC method/fields against the local validator in Task 9; until then implement against the documented Agave RPC and gate behind `--source rpc:<url>`). `GeyserSource` is optional: implement only if a stream exposing footers is readily available; otherwise leave the variant out and note it in README.
- `signer::Signer { falcon_sk, vote, genesis }`: `fn sign(&self, a: &Attestation) -> AttestationPost` (standard randomized Falcon, 666-byte padded — reuse the client's padding helper).
- `poster::Poster`: POST `/v1/attestations`, retry with backoff until the attestation's slot is 640 slots old, then drop; at most one post task per window.
- Commands (clap): `keygen --out <file>`; `register --voter <kp> --vote <pk> --falcon <file> --server <url> [--out <file>]`; `rotate --falcon <file> --new-falcon <file> --vote <pk> --server <url> --rpc <url>`; `enable-bls-recovery|disable-bls-recovery --falcon <file> --vote <pk> --server <url> --rpc <url>` (read the current counter from the FalconKey via RPC, sign with `afterglow_client::registration::sign_*`); `run --config <toml>` (default). `/health` + Prometheus on a configurable port (footers_seen, windows_signed, posts_ok, posts_failed, windows_skipped).
- [ ] **Step 1: Failing tests:** `socket_source_reads_frames`; `run_loop_signs_each_window_once` (fake source + fake server via a local axum router: 3 windows → exactly 3 POSTs, each signature verifies with `afterglow_client::quorum::signature_valid` against the prepared key); `poster_gives_up_after_640_slots`; `register_command_writes_valid_payload` (`--out`, BLS signature verifies with `solana-bls-signatures`).
- [ ] **Step 2: Run** `cargo test -p afterglow-sidecar` → FAIL. **Step 3: Implement.** **Step 4: Run** → PASS. **Step 5: Commit** `feat(sidecar): checkpoint signer, footer sources, key commands`.

### Task 6: Server — state and ingest

**Files:** create `server/{Cargo.toml,src/main.rs,src/config.rs,src/chain.rs,src/state.rs,src/ingest.rs,src/http.rs,src/ratelimit.rs,src/metrics.rs}`.

**Interfaces:**
- `chain::Chain` trait (async): `slot() -> u64`, `epoch_of(slot) -> u64`, `stake_set(epoch) -> Option<OwnedStakeSet>` (from `current`/`previous`), `falcon_key(vote) -> Option<(prepared_key [u8;1024], counter u64)>`, `latest() -> Option<(slot, quorum, message_hash)>`, `genesis() -> [u8;32]`, `send_v1(tx: Vec<u8>) -> Signature`, `confirm(sig) -> bool`, `quorum_account(addr) -> Option<Vec<u8>>`. Impls: `RpcChain` (reqwest JSON-RPC; port helpers from `/Users/elon/dev/blueshift/afterglow/crates/afterglow-aggregator/src/rpc.rs`) and `FakeChain` (tests).
- `state::State`: candidates `HashMap<(u64 /*slot*/, [u8;32] /*msg hash*/), Candidate { message: [u8;126], epoch, total_stake, signers: BTreeMap<u16 /*rank*/, (Pubkey, [u8;666])>, signed_stake, status }>`, per-window per-vote candidate count, FalconKey cache, stake-set cache.
- `ingest::accept(state, chain, post: AttestationPost) -> Result<Accepted, Reject>`; `Reject` codes: `BadEncoding, WrongGenesis, SlotMismatch, TooOld, NotNewerThanLatest, NoStakeSet, NotStaked, NotRegistered, BadSignature, TooManyCandidates, RateLimited`.
- HTTP: `POST /v1/attestations` (202 / 4xx with code), `GET /v1/latest`, `GET /v1/checkpoints/:slot`, `GET /health`, `GET /metrics`. Rate limiter ported from the old aggregator's `ratelimit.rs` (per vote + per IP).
- [ ] **Step 1: Failing tests** (FakeChain): `accepts_valid_attestation_and_accumulates_stake`; `rejects_wrong_genesis`, `rejects_slot_mismatch`, `rejects_older_than_640`, `rejects_not_newer_than_latest`; `rejects_epoch_without_stake_set`; `rejects_unstaked_vote`, `rejects_unregistered_vote`, `rejects_bad_signature`; `duplicate_post_is_idempotent`; `two_messages_same_slot_are_separate_candidates`; `third_candidate_per_vote_per_window_rejected`; `http_returns_codes` (axum test client).
- [ ] **Step 2: Run** `cargo test -p afterglow-server` → FAIL. **Step 3: Implement.** **Step 4: Run** → PASS. **Step 5: Commit** `feat(server): in-memory attestation ingest`.

### Task 7: Server — finalizer, purger, paid endpoints

**Files:** create `server/src/{finalizer.rs,purger.rs,submit.rs}`; modify `http.rs`, `main.rs`.

**Interfaces:**
- `finalizer::tick(state, chain, payer) -> Option<Finalized>`: pick the newest candidate with slot > latest and signed_stake ≥ 60% (`afterglow::THRESHOLD_BPS`); `afterglow_client::quorum::plan_batches` with the stake set and an accept predicate over cached signatures; build `open` (if the quorum account is missing) + `verify` batches with `afterglow_client::ix` and `tx::build_v1(payer, ixs, blockhash, VERIFY_CU, DEFAULT_LOADED_DATA_LIMIT, priority_fee)`; send sequentially, confirm each; if a batch fails, drop the signers in that batch from the candidate, re-plan, continue. One finalization in flight; abandon older candidates once a newer one finalizes. `init_latest` once at startup if `Latest` is missing.
- `purger::tick(state, chain, payer)`: drop candidates older than 640 slots; `close` quorum accounts this server opened once `latest.slot > quorum.slot`.
- `POST /v1/registrations` (SignedRegistration JSON) and `POST /v1/key-actions` (KeyActionPost): only for votes in the current stake set; ≤ 1 per vote per epoch; build with `afterglow_client::ix`, `REGISTER_CU`/`LIGHT_CU`, send, return the signature.
- Metrics: candidates, finalize_latency_slots, tx_failures, payer_balance, epochs_without_stake_set.
- [ ] **Step 1: Failing tests** (FakeChain recording sent txs and simulating program outcomes by decoding instruction data): `finalizes_with_fewest_signers` (10 equal stakes → 6 signers in rank order, 2 verify txs, open first); `skips_older_candidate_when_newer_reaches_threshold`; `bad_signature_batch_is_replanned_without_offender`; `does_not_finalize_below_threshold`; `purger_expires_and_closes_superseded`; `registration_endpoint_rejects_unstaked_and_second_per_epoch`.
- [ ] **Step 2: Run** `cargo test -p afterglow-server` → FAIL. **Step 3: Implement.** **Step 4: Run** → PASS. **Step 5: Commit** `feat(server): finalizer, purger and paid endpoints`.

### Task 8: Load generator

**Files:** move/adapt `/Users/elon/dev/blueshift/afterglow/crates/afterglow-loadgen` → `loadgen/` (keep what fits: ids, stats, prom; drop ML-DSA/token parts).

**Interfaces:** `afterglow-loadgen --server <url> --validators N --windows W [--mock-chain]`: synthesizes N validators with Falcon keys (and, with `--mock-chain`, starts the server against FakeChain-compatible mock RPC from the old `mockrpc.rs`), posts one attestation per validator per window; reports ingest p50/p99 latency, accepted/rejected counts and time-to-threshold.
- [ ] **Step 1: Failing test:** `loadgen_smoke` (N = 50, W = 2 against an in-process server with mock chain → all accepted, threshold reached each window).
- [ ] **Step 2–4:** run → FAIL; implement; run → PASS. Also run `--validators 700 --windows 5` once and record numbers in the ledger. **Step 5: Commit** `feat(loadgen): retarget at the v2 server`.

### Task 9: Live runs, README, push

**Files:** `crates/afterglow-client/examples/e2e.rs` (extend) or `scripts/e2e-local.sh`, `README.md`.

- [ ] **Step 1: Local:** `solana-test-validator` with `--bpf-program 9N2Y… target/deploy/afterglow_program.so --bpf-program Stakes3chUwJJn6hX3Ts5oBP9nJCjd6HRRLyFa1mzYH <so built from blueshift-gg/epoch-stakes-program @ a14dd59> --slots-per-epoch 64` (or larger if checkpoints need more room), epoch-stakes crank from that repo, ≥ 3 BLS vote accounts with stake (reuse the e2e helpers), the plugin loaded into the test validator if `--geyser-plugin-config` works there (else the sidecar's RPC source), sidecars registered through the server, server running. Expected: `GET /v1/latest` advances at least twice; record slots, tx sizes, CU. Confirm the RPC footer method here.
- [ ] **Step 2: Devnet:** `solana program deploy --url devnet --program-id deploy/pq_quorum-keypair.json target/deploy/afterglow_program.so` (upgrade in place); re-check the existing FalconKey `oRhUD6gMz4TVom5CwybqZZhzsDZoQyMzn7LXBFsxvec` parses; register one more vote account through the server; republish the IDL (`npx @solana-program/program-metadata@0.11.2 write idl …`).
- [ ] **Step 3: README:** operator guide (plugin config, sidecar config and commands, BLS recovery advice), server guide (config, endpoints, metrics, funding), epoch-boundary gap note, costs, live-run results.
- [ ] **Step 4:** Run the full suite + `scripts/check-sbf-frames.sh` → PASS. Commit `docs: v2 README and live runs`.
- [ ] **Step 5: Push (after the final whole-branch review is clean):** merge `feat/pq-quorum` into `master`; `gh repo create blueshift-gg/afterglow --private`; `git remote add origin git@github.com:blueshift-gg/afterglow.git` (or https); `git push -u origin master` and `git push origin archive/ml-dsa` (and `archive/ml-dsa-master` if created). Do not push the gitignored keypairs.
