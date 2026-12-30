# Afterglow deploy (devnet first) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Container images, k8s manifests and deploy workflows for `afterglow-coordinator` and `afterglow-api` per network, the API's Postgres databases, the devnet program upgrade to message v2, and the release gates.

**Architecture:** Follows `/Users/elon/dev/blueshift/is-solana-quantum-yet` (`Dockerfile`, `k8s/base/{deployment,service,ingress}.yaml` rendered with `envsubst` from `${REGISTRY}/${IMAGE_NAME}:${TAG}`, `.github/workflows/deploy.yml` pushing to ghcr and applying with the `KUBE_CONFIG` secret). New: one overlay directory per network under `k8s/<network>/`, since that repo has a single environment.

**Tech Stack:** Docker (multi-stage Rust build), Kubernetes, GitHub Actions, Traefik ingress (as `infrastructure/traefik`), cert-manager, Postgres (`infrastructure/postgres`).

**Spec:** `docs/superpowers/specs/2026-12-30-afterglow-split-design.md` (Parts 4, 5, 9, 10, 12).

**Depends on:** `2026-12-30-afterglow-core.md` and `2026-12-30-afterglow-api.md` complete.

> **Superseded in part, 2026-12-31.** Dean: nothing we deploy may affect
> anything else we deploy. Tasks 1 and 2 are done differently from the text
> below, and `k8s/README.md` is now the rollout guide:
> - one workflow, release tag, namespace, deployer, GitHub environment and set
>   of secrets per service and network; a push to `master` deploys nothing;
> - the coordinator is at `<network>.afterglow.blueshift.gg` and the API at
>   `api.afterglow.blueshift.gg/<network>/`, under one wildcard DNS record;
> - Task 3 Step 1: the database is created by hand, not through the
>   infrastructure repo, whose workflow would upgrade the shared Postgres;
> - Task 3 Step 2 (the program) is done: README, Deployments;
> - still to do: CI that tests a new coordinator against the last released
>   sidecar and API, once there is a release.

## Global Constraints

- Every step that changes a live system (deploying the program, applying manifests, creating databases, setting GitHub secrets, funding keys) is done **only after asking the user**, step by step. Mainnet steps are out of this plan entirely (spec 9: mainnet only with Dean).
- Keys (spec 12): GitHub Actions secrets → plain k8s secrets; balances a few SOL; low-balance alerts and red `/health` below threshold.
- One deployment per network per service; coordinator `replicas: 1`, `strategy: Recreate` (in-memory state, one fee payer); API `replicas: 1` (single indexer writer).
- Never commit keypairs (`deploy/pq_quorum-keypair.json` stays untracked).
- No attribution lines in commits.

## Review Focus

1. A pod restart must not need a manual step: the coordinator recreates `Latest` only if missing and the API resumes from its stored cursor: checked by deleting each pod once on devnet (Task 4, Step 3).
2. Secrets missing or misnamed: the pod must fail fast with the variable's name in the log, not run half-configured: `make` a dry run with one secret removed (Task 2, Step 3).
3. The ingress serves `/health` for the uptime monitor but nothing writable from outside for the API; the coordinator's POST routes are public by design (sidecars post to them) and rate-limited as now (Task 2).
4. The image build must be reproducible from the lockfile: `cargo build --locked` in the Dockerfile (Task 1).
5. The devnet program upgrade leaves old v1 quorums unreadable by the new coordinator: they are ignored, not crash the purger (Task 3, Step 2).

---

### Task 1: Container images

**Files:**
- Create: `Dockerfile.coordinator`, `Dockerfile.api`, `.dockerignore`

- [ ] **Step 1**: Multi-stage builds (`rust:1-bookworm` builder with `cargo build --release --locked -p afterglow-coordinator` / `-p afterglow-api`; `gcr.io/distroless/cc-debian12:nonroot` runtime, user 65532, port 8080). The API image copies nothing extra (migrations are embedded by `sqlx::migrate!`).
- [ ] **Step 2**: `docker build -f Dockerfile.coordinator .` and `docker build -f Dockerfile.api .` succeed; `docker run --rm <img> --help` prints usage.
- [ ] **Step 3**: Commit: `git commit -am "deploy: container images for coordinator and api"`

### Task 2: Manifests and workflow

**Files:**
- Create: `k8s/base/coordinator/{deployment,service,ingress}.yaml`, `k8s/base/api/{deployment,service,ingress}.yaml`, `k8s/devnet/env`, `k8s/testnet/env`, `k8s/mainnet/env` (network name, hostnames, RPC secret names; mainnet file exists but its job is disabled), `.github/workflows/deploy.yml`, `k8s/README.md`

**Interfaces:**
- Hostnames: `coordinator.<network>.afterglow.blueshift.gg`, `api.<network>.afterglow.blueshift.gg` (cert-manager issuer as the existing ingresses use). Namespace `afterglow-<network>`.
- Secrets per network (k8s secret `afterglow-<network>`): `rpc-url`, `ws-url`, `payer-keypair` (coordinator), `database-url` (API). GitHub secrets: `<NETWORK>_RPC_URL`, `<NETWORK>_WS_URL`, `<NETWORK>_COORDINATOR_PAYER`, `<NETWORK>_AFTERGLOW_DATABASE_URL`.
- Workflow: on push to `master` touching `coordinator/`, `api/`, `crates/`, `Cargo.lock`, `Dockerfile.*`, `k8s/` (plus `workflow_dispatch` with a `network` input): build both images, push to ghcr, then a matrix job per enabled network (`devnet`, later `testnet`) that renders `k8s/base` with `k8s/<network>/env` via `envsubst` and applies it. Prometheus scrape annotations as in the pattern.

- [ ] **Step 1**: Write the files. `kubectl apply --dry-run=client -f <rendered>` passes for devnet and testnet.
- [ ] **Step 2**: `k8s/README.md` lists every secret, how to create the payer key (`solana-keygen new`), the uptime-monitor URLs (`https://coordinator.<network>…/health`, `https://api.<network>…/health`).
- [ ] **Step 3**: Run each binary locally with one required env var unset; expected: exits non-zero naming the variable (fix the config loaders in their crates if not, with a test).
- [ ] **Step 4**: Commit: `git commit -am "deploy: k8s manifests and workflow per network"`

### Task 3: Databases and devnet program upgrade (ask before each step)

**Files:**
- Modify (infrastructure repo, its own branch and PR): `infrastructure/postgres/init-configmap.yaml` (databases `afterglow_devnet`, `afterglow_testnet`, users `afterglow_devnet_user`, `afterglow_testnet_user`), workflow env for the new passwords, README runbook section "Adding a database to the running cluster" with the exact `kubectl exec … psql` commands.

- [ ] **Step 1**: Prepare the infrastructure PR; **ask the user** before pushing it and before running the runbook SQL on the live cluster.
- [ ] **Step 2**: Program: **ask the user**, then deploy the Plan 1 build fresh at `Afterg1owgMvi2UpoXsuQUsFYPEXR7MXJQfv3T5B1xGQ` on devnet, testnet and mainnet (not an upgrade of the old devnet test program). The user runs `solana program deploy` with the address keypair, which only they hold. Then `init_latest` creates `Latest` (v2 message), validators register their Falcon keys again, and verify with `idl/check.mjs --url <cluster>`. The old devnet program and its quorums are abandoned.
- [ ] **Step 3**: Record the deploy signature, ProgramData hash and slot in the README live-runs table. Commit.

### Task 4: Devnet rollout and release gates

- [ ] **Step 1**: **Ask the user**, then set the devnet GitHub secrets, fund the coordinator payer (2 SOL devnet), run the workflow for devnet.
- [ ] **Step 2**: Point the devnet validator sidecar(s) at `https://coordinator.devnet.afterglow.blueshift.gg`. Expected: checkpoints reach `finalized`; API `/v1/checkpoints` lists them with signers; `/v1/stream` shows live events.
- [ ] **Step 3**: Release gates (spec 10), each recorded in the README:
  - delete the coordinator pod mid-window: no checkpoint lost (re-posting);
  - delete the API pod: it resumes from its cursor, no duplicate rows;
  - break each `/health` (point RPC at a dead URL; drain payer below threshold on a test key): goes 503 with the reason, back to 200 after;
  - one sidecar against a Firedancer node on devnet or testnet produces signatures the coordinator accepts (operator-assisted; ask the user which node).
- [ ] **Step 4**: Testnet: repeat Steps 1–3 with the testnet env, after asking.
