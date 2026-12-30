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

### Task 4: Per-client binaries and production packaging

The user asked (2026-12-30): "having afterglow-agave and afterglow-firedancer so you can just build the correct binary for whatever you want and run that, and then handle making this simple to add the system deal or whatever else you would need to run this in production". This reverses spec Part 6's "one binary, one config" line. Design calls by the controller:

**Files:**
- Restructure `sidecar/` into a library crate (`afterglow-sidecar`, lib only) holding all shared logic: run loop, sessions/baseline, HighWater, poster, health/metrics, and every shared subcommand (keygen, register, rotate, disable/enable-bls-recovery, request/finish/cancel-reregister, status).
- Create `agave/` (bin `afterglow-agave`) and `firedancer/` (bin `afterglow-firedancer`). Each is a thin `main.rs` plus its adapter and a client-specific config.
- Move the adapters out of the library, or put them behind features, so each binary contains only its own.
- Create `packaging/systemd/afterglow-agave.service`, `packaging/systemd/afterglow-firedancer.service`, `packaging/config/agave.toml.example`, `packaging/config/firedancer.toml.example`, and `scripts/install.sh`.
- Modify `README.md` (per-client operator guide), the spec (Part 6 naming line, plus a "Packaging" subsection), `scripts/cluster/run.py`, `scripts/fd/*` and `scripts/e2e-local.sh` to use the new binaries.

**Interfaces:**
- **`afterglow-agave`.** Config `/etc/afterglow/agave.toml` with `coordinator`, `vote`, `falcon_key`, `genesis_hash`, `rpc` (required), and `metrics_bind`. No `client` key. Subcommands: `run` (default), `check`, `status`, and the key commands.
- **`afterglow-firedancer`.** Config `/etc/afterglow/firedancer.toml` with the same fields, except `rpc` is optional, plus `fd_config_path`.
  - The tap is found at a fixed path, `/usr/local/libexec/afterglow/afterglow-fd-tap`. Tests may override it through a hidden flag or env var, never through the config file.
  - The binary checks the tap's ownership and permissions (the final-review fix), and the tap's built-for commit against the running validator's bootinfo (existing).
- **Old configs.** An old `sidecar.toml` with `client` or `server` is rejected with a clear error naming the right binary. The `afterglow-sidecar` binary name is removed, since nothing is in production.
- **`check`.** Verifies config parse, key files, read/write access to the slot-record directory, the lock not being held, RPC reachability and genesis match (Agave), tap start plus hello plus genesis match (Firedancer, then the tap is stopped), the coordinator's `/v1/boot`, and registration status (`FalconKey` exists and matches the local public key; reported as unknown if there's no RPC). Each failure exits non-zero with a specific message.
- **`scripts/install.sh agave|firedancer [--fd-src DIR] [--user U] [--prefix P] [--dry-run]`.** Idempotent. It:
  - builds a release binary;
  - for Firedancer, builds the tap against `--fd-src` and installs it with `install -o root -g root -m 0755` into libexec;
  - creates the service user (Agave: a dedicated `afterglow` system user; Firedancer: the validator's user from its config, never root);
  - creates `/etc/afterglow` (0750) and `/var/lib/afterglow`;
  - installs the example config if none exists, never overwriting;
  - installs the systemd unit;
  - runs `check`;
  - prints the next steps (keygen, register, `systemctl enable --now`). It does not start the service itself.
- **systemd units:** `Restart=always`, `RestartSec=5`, `NoNewPrivileges=yes`, `ProtectSystem=strict`, `ProtectHome=yes`, `PrivateTmp=yes`, `ReadWritePaths=` the key/state directory, journald logging, and `After=` the validator's unit (documented as a placeholder to edit).
  - The Firedancer unit runs as the validator's user, and must be able to read the hugetlbfs mounts under `ProtectSystem`. Verify on bella.

- [ ] **Step 1: Failing tests.**
  - `agave_config_rejects_client_key`
  - `firedancer_config_requires_fd_config_path`
  - `old_sidecar_config_names_the_right_binary`
  - `check_reports_each_failure` (one case per check, with mock RPC, mock coordinator and fake tap)
  - `firedancer_tap_path_not_configurable`
  - Keep every existing sidecar test passing, moved into the library or the bins.
- [ ] **Step 2: Implement the split.** The shared safety logic must be byte-for-byte the same behaviour: run the whole existing suite.
- [ ] **Step 3: Packaging.** Add `install.sh` with `--dry-run` printing every action, the units and the example configs, plus `shellcheck` and `systemd-analyze verify` on the units where available.
- [ ] **Step 4: Live install on bella.** Same rules, using throwaway prefix/user/paths, and remove everything after.
  - For both clients: `install.sh` (to a temp prefix, with the unit installed under a temp name), `check` passing, and the service started via `systemd-run` or the unit, posting to a local coordinator.
  - Then rerun `scripts/fd/cluster.sh all` and `scripts/cluster/run.py` with the new binaries. At least 3 consecutive finalized checkpoints, with the Firedancer signature required, as before.
  - Clean bella and record before/after.
- [ ] **Step 5: Full test command, then commit.** `git commit -am "afterglow-agave and afterglow-firedancer binaries, install script, systemd units"`

### Task 5: CI (runs before Task 4)

The user agreed (2026-12-30) that the repo needs CI, since it has no `.github/workflows` today. Because the workflow only runs once pushed, pushing is the user's call.

**Files:**
- Create: `.github/workflows/ci.yml`
- Modify: `README.md` "Build and test" (CI badge optional)

**Requirements:**
- Triggers: `push` to master and `pull_request`. Runner: `ubuntu-latest`. Cache cargo with `Swatinem/rust-cache`. Pin every action to a full commit SHA.
- Jobs:
  - **test:** install the Agave/Solana platform tools at the version the repo's build uses (read it from the docs or scripts; pin it). Then `cargo build-sbf --manifest-path program/Cargo.toml --arch v3`, `cargo test --workspace`, and `scripts/check-sbf-frames.sh`.
  - **lint:** `cargo clippy --workspace --all-targets -- -D warnings`. If the program's two known warnings stay, exclude them narrowly, never with a blanket allow. Also `cargo fmt --check` on every crate except `program/` (not fmt-clean, by prior ruling), or make program fmt-clean in a separate commit if that's trivial.
  - **idl:** `node idl/check.mjs` (or the repo's IDL check), with Node pinned.
  - **tap:** `firedancer-tap/` C compiles. A syntax/compile check against headers is enough if a full Firedancer build is too heavy for CI; say which.
  - **scripts:** `shellcheck` on `scripts/**/*.sh`.
- No secrets, no deploys, no network access to clusters.
- Check the workflow locally with `actionlint`, installed into the scratchpad if missing. If feasible, run the test job with `act` on bella in a throwaway directory, under the same bella rules.

- [ ] **Step 1:** Write `ci.yml`.
- [ ] **Step 2:** Run `actionlint` until clean, then run each job's commands locally and on bella where practical. Record the results.
- [ ] **Step 3:** Commit: `git commit -am "CI: build, test, lint, IDL, tap compile, shellcheck"`

### Task 6: Production readiness docs and monitoring (after Task 4)

The user asked for all production gaps to be closed (2026-12-30). This task covers the ones that are documents, config files, or measurements. Deploying is Plan 4, which asks at every live step.

**Files (create):**
- `docs/ops/runbooks.md`, written for operators, per client:
  - first install (pointing at `install.sh`);
  - backing up the Falcon key with `<vote>.slot` and `<vote>.posts.json`, and why the slot file must travel with the key;
  - moving to a new host without double-signing;
  - key rotation;
  - locking (`disable-bls-recovery`) and what it changes: post-quantum-final reporting only, while finalization already counts unlocked keys;
  - lost key with BLS recovery on (the reregister flow, with epochs);
  - lost key after locking (no recovery; what that means);
  - each `/health` red reason, with its meaning and fix;
  - Firedancer upgrade (rerun the installer; what a commit mismatch looks like);
  - coordinator unreachable.

  Also, for us:
  - coordinator payer top-up;
  - coordinator restart/deploy;
  - epoch-stakes stalls;
  - a checkpoint stuck in `final_offchain`;
  - an emergency stop (what to do if a client bug is suspected).
- `docs/ops/cost-model.md`, the SOL per day to run the coordinator on mainnet. Sources:
  - CU and size per verify batch: measure with Mollusk (5 signatures per transaction) and use the live numbers from the README.
  - Transactions per checkpoint as a function of the signer count needed for 60%, using a realistic mainnet stake distribution: fetch `getVoteAccounts` from public mainnet RPC (read-only) and compute the minimum signer count reaching 60%, plus the count if every staked validator signs.
  - Windows per day (64 slots at about 400 ms).
  - Base fee plus a priority fee range, and rent locked or reclaimed per quorum.

  Give a table for low, expected and all-sign cases, plus the payer balance to keep and the alert threshold to set. Show the arithmetic.
- `docs/ops/upgrade-authority.md`: a proposal, not a decision. It covers the options for the program's upgrade authority:
  - a Squads multisig (threshold and members are the user's to fill);
  - a timelock;
  - freezing after a soak period.

  For each, what it protects and what it costs, a recommendation, and the exact CLI steps to transfer authority. Run nothing.
- `monitoring/prometheus/afterglow-rules.yml`: alert rules for the coordinator, the sidecar (operator-facing examples), the API and epoch-stakes-service. Use the real metric names from the code: grep `metrics.rs` in each crate. Cover:
  - no finalized checkpoint for N minutes;
  - payer balance below threshold;
  - `/health` down;
  - `finalize_giveups` rising;
  - stream down;
  - the sidecar's `posts_rejected` rising, `source_down`, and `rooted_check_waits` rising.

  Check it with `promtool check rules` if available (install into the scratchpad).
- `monitoring/grafana/afterglow-coordinator.json` and `afterglow-sidecar.json`: dashboards on those metrics.
- `docs/audit/README.md`, the package an external auditor needs:
  - scope: the program, the sidecar's signing path, the Firedancer tap, the coordinator's finalizer, and solana-bls 0.0.0 usage;
  - commit hashes;
  - the threat model from spec Part 2, with each threat mapped to the code that enforces it;
  - invariants with file:line;
  - known limits (phase 2 not built, upgrade authority, Firedancer/Agave divergence);
  - build and test instructions;
  - previous internal reviews and what they found (from the ledgers).
- Modify `README.md`: link these docs.

- [ ] **Step 1:** Write each file from the code, not from memory. Every metric name, command and file:line must exist at HEAD.
- [ ] **Step 2:** Run `promtool check rules` and validate the dashboard JSON (`jq`). Spot-check the cost model's numbers with one re-measurement.
- [ ] **Step 3:** Commit: `git commit -am "ops: runbooks, cost model, upgrade authority proposal, monitoring, audit package"`

### Task 7: Program id → `Afterg1owgMvi2UpoXsuQUsFYPEXR7MXJQfv3T5B1xGQ` (runs right after the final-review fix pass, before Task 5)

The user (2026-12-30): "I will be deploying on all clusters to this address Afterg1owgMvi2UpoXsuQUsFYPEXR7MXJQfv3T5B1xGQ". On 2026-12-30 that address had no account on mainnet, devnet or testnet. Deploys are fresh, not upgrades of the old devnet program at `9N2YhE1G6m2ZVUj7VTeG1NTEsnQZdgq1zp2pa72xggRc`. The user holds the keypair. Never generate or request it.

**Files:**
- `crates/afterglow/src/lib.rs` (`ID` bytes and doc comment)
- `idl/build.mjs`, `idl/afterglow.json` (regenerate)
- `scripts/cluster/afterglow-cluster.rs`, `scripts/e2e-local.sh`, `scripts/fd/cluster.sh`
- `README.md`
- `docs/superpowers/plans/2026-12-30-afterglow-deploy.md`: deploy steps become fresh deploys at this address on each cluster. The user runs them with their keypair, and validators register again.
- Leave the 2026-12-27 historical docs alone, or add a one-line note. Don't rewrite history.
- Any test fixture or constant derived from the id (PDAs such as `latest` and `event_authority`, IDL fixtures): regenerate. Never hand-edit derived bytes.

**Requirements:**
- Local runs (test validator, cluster scripts, Mollusk) load the program at the new address without its keypair: use `--bpf-program <addr> <so>`, or `--upgradeable-program <addr> <so> <local authority>`, or the genesis fixture.
- A test pins the id: `program_id_is_afterglow_vanity`, asserting the base58 of `afterglow::ID` equals the address.
- `grep -r 9N2YhE1G` over code, scripts and IDL returns nothing outside the historical docs.

- [ ] **Step 1:** Write the failing test.
- [ ] **Step 2:** Change the id, regenerate the IDL and fixtures, and update the scripts and docs.
- [ ] **Step 3:** Run the full test command, `node idl/check.mjs`, and `scripts/e2e-local.sh` (local test validator on free ports, stopped by PID).
- [ ] **Step 4:** Commit: `git commit -am "Program id: Afterg1owgMvi2UpoXsuQUsFYPEXR7MXJQfv3T5B1xGQ"`
