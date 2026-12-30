# Afterglow follow-ups: Swagger and Firedancer run

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Ship an OpenAPI spec plus an interactive Swagger page that explains how the coordinator's API works inside. Then prove one sidecar works against a real Firedancer node.

**Architecture:** The coordinator derives its OpenAPI document from its handlers and types with `utoipa`. It serves Swagger UI from vendored assets, so there are no CDN or network fetches at build time or in the browser. The Firedancer run is a script, `scripts/fd/`. It builds Firedancer on the shared x86 Linux host `bella`, runs a local Firedancer cluster with the RPC tile, and points an Afterglow sidecar and coordinator at it.

**Tech Stack:** Rust, axum 0.8, utoipa 5, utoipa-swagger-ui (vendored), Firedancer (full client, `fddev`), Python 3 cluster harness.

**Spec:** `docs/superpowers/specs/2026-12-30-afterglow-split-design.md`. This plan covers Part 6.1 (Firedancer) and the Part 10 gate "One sidecar against a Firedancer node … produces signatures the coordinator accepts". The Swagger endpoint is a user request of 2026-12-30: "a swagger endpoint that shows how the API works under the hood", for both the coordinator and afterglow-api.

## Global Constraints

- No `Co-Authored-By` or "Generated with" lines in commits. Never push.
- The full test command passes: `cargo build-sbf --manifest-path program/Cargo.toml --arch v3 && cargo test --workspace`.
- Don't touch the program, `HighWater`, or `/Users/elon/dev/blueshift/solana-falcon512`.
- **bella is shared.** Another user's `solana-test-validator` runs there on 8899/8900, along with k3s, fireactions (8080), and other users' sessions.
  - Work only under `/root/afterglow-fd/`.
  - Use ports that nothing is listening on. Check with `ss -ltnp` first.
  - Use Firedancer's socket network provider on `lo`. Never XDP, and never `ethtool` on a real NIC, because that can cut SSH.
  - Reserve only the hugepages the run needs, and release them afterwards (`fddev configure fini all`, or the equivalent).
  - Stop only the processes you started, by PID.
  - Leave nothing running and leave sysctls as you found them. Record the before/after values.

## Review Focus

1. The OpenAPI document drifts from the router: a route without a spec entry, or the reverse. A test must compare them.
2. The Swagger page must work offline, with no CDN `<script>` tags.
3. Firedancer's RPC answers differ in shape from Agave's: `getAccountInfo` base64 encoding and the context slot, `getBlocks` range limits, and errors for slots below the node's first available block. The sidecar must handle them or fail safe, never sign unchecked.
4. The Firedancer run claims success from logs alone. Success must be read from the coordinator's `/v1/checkpoints/{slot}`, plus onchain state when the topology allows it.
5. Leftover state on bella after the run: processes, hugepages, sysctls, ports.

---

### Task 1: Coordinator OpenAPI and Swagger UI

**Files:**
- Modify: `coordinator/Cargo.toml`, `coordinator/src/http.rs`, `coordinator/src/stream.rs`, `crates/afterglow-core/src/api.rs` (derive `ToSchema` behind a `openapi` feature of afterglow-core, enabled by the coordinator), `README.md`
- Create: `coordinator/src/openapi.rs`
- Test: `coordinator/src/tests.rs`

**Interfaces:**
- Produces:
  - `GET /openapi.json`: an OpenAPI 3.1 document.
  - `GET /docs`: Swagger UI from vendored assets (`utoipa-swagger-ui` with its `vendored` feature), reading `/openapi.json`.
  - `afterglow_core::api` types implement `utoipa::ToSchema` when the `openapi` feature is on.
- Covers every route in `http.rs`: `/health`, `/metrics`, `POST /v1/attestations`, `POST /v1/registrations`, `POST /v1/key-actions`, `/v1/latest`, `/v1/boot`, `/v1/checkpoints/{slot}`, `/v1/stream`.
- **"Under the hood".** Each operation's `description` says what the coordinator does internally, in a few plain sentences:
  - For attestations:
    - The checks, in order: genesis, slot window (448), Latest, rate limits, the Falcon key cache and its generation, signature verification.
    - How stake accrues.
    - The state machine pending → final_offchain → finalized, and expired/superseded.
    - When it opens and verifies onchain.
    - What 202, 409, 422 and 429 mean, and what `boot_id` and `lock_recommended` mean.
  - For `/v1/stream`: SSE, event name `checkpoint`, state changes sent immediately, stake changes coalesced to 200 ms, 15 s keep-alive, lagging behaviour.
  - The document's top-level `info.description` gives the end-to-end flow (sidecar → coordinator → program) and the 60% stake threshold.
- Every request and response body uses the real types, with examples.

- [ ] **Step 1: Failing tests**
```rust
#[tokio::test] async fn openapi_documents_every_route()      // set of (method, path) in /openapi.json == the router's
#[tokio::test] async fn openapi_schemas_match_wire_json()     // CheckpointStatus/AttestationAccepted/CheckpointEvent schema property names == serde output keys
#[tokio::test] async fn docs_page_is_served_offline()         // GET /docs → 200 html; no "http://" or "https://" script src
```
  - For the route list, keep one `const ROUTES: &[(&str, &str)]` used both to build the router and to check it in the test, or an equivalent single source.
- [ ] **Step 2: Run, see FAIL.** `cargo test -p afterglow-coordinator openapi docs_page`
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run, see PASS.** Then run the full test command.
- [ ] **Step 5: README.** Add a section "API reference": `/docs` and `/openapi.json`.
- [ ] **Step 6: Commit.** `git commit -am "coordinator: OpenAPI document and Swagger UI"`

### Task 2: Firedancer + sidecar end-to-end run on bella

**Files:**
- Create: `scripts/fd/README.md`, `scripts/fd/run.sh` (or `run.py` reusing `scripts/cluster/run.py` helpers), and any Firedancer config `scripts/fd/*.toml`
- Modify: `sidecar/src/*` only if Firedancer's RPC differs in a way the sidecar must handle. Every change needs a unit test in the sidecar's mock RPC that reproduces the Firedancer answer.
- Modify: `README.md` live-runs section

**Approach. Decide it and justify it in the report.**
- Pin the Firedancer commit you use and record it.
- The topology must let the coordinator accept the Firedancer sidecar's signatures. That means its vote account is registered with a Falcon key on the cluster the coordinator watches, and it holds stake in the epoch-stakes set.
- **Preferred:**
  - A local cluster whose genesis comes from `scripts/cluster/afterglow-cluster.rs`, with the Afterglow and epoch-stakes programs at genesis, and a Firedancer validator holding enough stake that its signature is required for 60%.
  - Firedancer and Alpenglow: if the Firedancer commit can't run an Alpenglow cluster, use a TowerBFT genesis (the sidecar reads `finalized`, so it works under both).
  - If Firedancer's RPC tile lacks methods the coordinator or crank need (sendTransaction, getProgramAccounts, …), add an Agave RPC node that follows the same cluster for them. The sidecar must read only Firedancer's RPC.
- **Fallback, if a Firedancer-led local cluster isn't feasible:** a Firedancer node following devnet with the sidecar in `--dry-run` or a mock-coordinator mode. That proves the RPC compatibility part of the gate (reads, rooted check, signing) but not acceptance. Report it as DONE_WITH_CONCERNS, with exactly what stood in the way.

- [ ] **Step 1: Prepare bella.** Record `ss -ltnp`, `/proc/meminfo` HugePages and the sysctls Firedancer touches. Build Firedancer at the pinned commit under `/root/afterglow-fd/`, and build the Afterglow binaries and epoch-stakes from this branch, copied over with `rsync`.
- [ ] **Step 2: RPC compatibility probe.** Against Firedancer's RPC tile, call:
  - `getAccountInfo(SysvarS1otHashes…, {commitment: finalized, encoding: base64})`
  - `getBlocks(a, b, {commitment: finalized})`, including a range starting below the first available block
  - `getGenesisHash`

  Save the raw answers to `scripts/fd/fixtures/` and add sidecar unit tests that parse them (`firedancer_fixtures_parse`). If the sidecar mis-handles any of them, fix the sidecar with a test first.
- [ ] **Step 3: Run.**
  - **Expected:** at least three consecutive checkpoints reach `finalized` on the coordinator's `/v1/checkpoints/{slot}`, with the Firedancer sidecar's vote among the signers and required for 60%.
  - Also run a sidecar restart: no double-sign, and the baseline rule holds.
  - Record slots, signatures and the Firedancer commit in the README live-runs section.
- [ ] **Step 4: Clean bella.** Stop the processes by PID, release hugepages, restore sysctls, and check that `ss -ltnp` and HugePages match Step 1. Put the before/after in the report.
- [ ] **Step 5: Full test command, then commit.** `git commit -am "Firedancer end-to-end run with the sidecar"`

### Task 3: afterglow-api plan requires OpenAPI

**Files:**
- Modify: `docs/superpowers/plans/2026-12-30-afterglow-api.md` (Global Constraints and Task 4)

- [ ] **Step 1:** Add to Global Constraints: "The API serves `GET /openapi.json` and `GET /docs` (Swagger UI, vendored assets), generated with utoipa from the handlers and the response types, using the same pattern as the coordinator. Each operation's description explains where its data comes from: the indexer decoding program transactions, the coordinator stream passthrough, the getProgramAccounts snapshot, and how locked and pq-final are computed."
- [ ] **Step 2:** Add these tests to Task 4 Step 1: `openapi_documents_every_route`, `docs_page_is_served_offline`.
- [ ] **Step 3:** Add notes carried from the core plan's Task 6 review to Task 5:
  - Upsert stream events by `(slot, message_hash)`; duplicate `finalized` events can arrive.
  - Aged-out candidates now emit `expired`, but a coordinator restart drops its candidates with no event. So age out non-terminal rows by slot after 448 slots.
- [ ] **Step 4: Commit.** `git commit -am "api plan: OpenAPI and stream notes"`
