# Afterglow (v2) design: program, sidecar, server

> **Superseded in part, 2026-12-30:** the sidecar, plugin and server parts are replaced by [the split design](2026-12-30-afterglow-split-design.md).

> **Note, 2026-12-30:** the program id in this document is superseded by `Afterg1owgMvi2UpoXsuQUsFYPEXR7MXJQfv3T5B1xGQ`, deployed fresh on every cluster.

> **Amendment, 2026-12-27.** (1) Footer frames are 89 bytes and carry
> `parent_slot` (`slot ‖ parent_slot ‖ bank_hash ‖ has_cert ‖ cert_slot ‖
> cert_block_id`), not 72 bytes: ruled during Task 3 so the checkpoint
> tracker can detect gaps. References to a 72-byte frame below are
> superseded. (2) Footers come only from the geyser plugin (user decision):
> Agave JSON-RPC exposes neither a block's bank hash nor its block-final
> certificate. The sidecar config takes `socket = "<path>"`; there is no RPC
> or Geyser-stream source.

## Intent

Post-quantum finality checkpoints for Solana, proven onchain. Every 64 slots,
validators sign the finalized checkpoint block with Falcon-512. A Blueshift
server collects the signatures and, once signers hold >= 60% of the epoch's
stake, proves it onchain with as few signatures as possible, advancing the
program's "latest verified QC". One private repo, `afterglow`, holds all of it.

This replaces the first Afterglow (ML-DSA-44 geyser plugin signing every slot,
Postgres-backed aggregator, identity-key registration). The program side is the
pq-quorum work, already built, reviewed and run on devnet; it is renamed.

## Goals

- **Program** (pq-quorum, renamed): Falcon key registry per vote account (BLS-authorized,
  Falcon rotation, delayed BLS recovery, Falcon-signed `set_bls_recovery`), quorums over
  the Afterglow message checked against the live epoch-stakes program
  (`Stakes3chUwJJn6hX3Ts5oBP9nJCjd6HRRLyFa1mzYH`, `current`/`previous` accounts), `Latest` PDA.
- **Sidecar**, run by each validator: gets finalized block footers, signs one checkpoint per
  64-slot window with Falcon, posts it to the server; one-time commands to register the
  Falcon key (BLS-signed) and to disable BLS recovery.
- **Server**, run by Blueshift: accepts attestations, keeps each checkpoint candidate for 640
  slots, finalizes onchain with the smallest signer set once >= 60% of stake has signed,
  closes superseded quorums, submits registrations for validators.
- A tiny optional geyser plugin that forwards footers to the sidecar.

## Non-goals

- Durability. The server is in-memory and best effort (user decision): a restart loses
  pending candidates; finalized checkpoints are onchain.
- Onchain staleness or cadence enforcement (offchain only, by design).
- Historical checkpoints older than 640 slots; signing any slot other than the checkpoint.
- Explorer rendering (Codama IDL accepted as-is).
- Mainnet deploy (with the user only).

## Anti-goals

- A server that can forge or inflate a quorum: the program checks every signature, key and
  stake; the server is only a relay and fee payer.
- Validators needing their identity or authorized-voter key on a hot path: the BLS key
  (derived from the authorized voter) is needed only for the one-time registration.
- Two validators signing different checkpoint blocks for the same window because of a skipped
  slot (the checkpoint rule must be deterministic from the finalized chain).

## Constraints and facts

- TXv1 (4 KiB) is active on devnet and mainnet. Verify batch = 5 Falcon signatures, 3,787 B,
  878k–917k CU. Register: 1,852 B, ~287k CU (after the BLS speed-up). Mainnet: 690 staked
  validators; 58 signers reach 60% → 12 verify transactions per checkpoint.
- Afterglow message (126 B): `"afterglow-attestation" ‖ 1 ‖ genesis_hash ‖ slot LE ‖ block_id ‖ bank_hash`.
  Validators sign it with standard Falcon-512 (random nonce, 666-byte padded signature).
- Footers: a geyser plugin receives `notify_block_footer` (bank_hash, block-final cert with
  block_id) and `update_bank_status`; the old plugin's `pairing.rs` pairs them into finalized
  `(slot, block_id, bank_hash)`. Geyser is the only footer source (see amendment 2).
- Stake set: epoch-stakes `current` (9rWmn3hLqDRk1o336UPsqCi7hsBys2mAdRcDtMPWDQVa) and
  `previous` (526DWBGBhZJDnsXDNJGHsroXbtQ9TN82WCNLZN4efk7Y), read with `pq_quorum::stakes::StakeSet`.
- Program id `9N2YhE1G6m2ZVUj7VTeG1NTEsnQZdgq1zp2pa72xggRc` (keypair local, gitignored) stays.

## Approaches (decided)

- **Repo:** pq-quorum becomes `afterglow` (chosen). Alternatives: build into the old afterglow
  repo (more deletion: Postgres, outbox, uploads, ML-DSA), or subtree-merge both histories
  (more git work for little gain). Old repo history kept as branch `archive/ml-dsa`.
- **Footer source:** pluggable; a tiny geyser plugin forwarding over a local socket is the
  default, RPC and Geyser-stream sources also supported (user: "both work").
- **Server state:** in-memory, best effort (user).
- **Signatures:** standard Falcon, 5 per transaction (decided earlier); smallest bitmap =
  highest-stake valid signers first (minimal count, also minimal transactions).

## Design

### Workspace (`afterglow`)

```
program/                 afterglow-program (was pq-quorum-program)
crates/afterglow/        reader crate: ids, layouts, messages, StakeSet (was pq-quorum)
(solana-bls)            onchain BLS verification, now its own repo: github.com/blueshift-gg/solana-bls
crates/afterglow-client/ instruction builders, registration payloads, planner, TXv1 (was pq-quorum-client)
crates/afterglow-core/   shared offchain types: the 126-byte Attestation message, wire API
                         types (attestation/registration JSON), checkpoint rule
plugin/                  afterglow-plugin: tiny geyser plugin, footers → local socket
sidecar/                 afterglow-sidecar: binary
server/                  afterglow-server: binary
loadgen/                 afterglow-loadgen: retargeted load generator (server ingest)
idl/                     Codama IDL (program renamed in it)
```

Rename every `pq-quorum*` crate/package and `pq_quorum` path; program id unchanged. Docs,
README and IDL say Afterglow.

### Checkpoint rule (crates/afterglow-core) — user-approved

Window w's boundary is slot `B = 64w + 63`. Its checkpoint is **the block named by the first
block-final certificate recorded in a finalized block with slot >= B** (walking the finalized
chain in slot order from B). Every validator sees the same finalized chain and footers, so all
pick the same block; it may sit slightly before B. This matches what the old `pairing.rs`
emits (certificate slots only): the certified slot's block_id comes from the certificate and its
bank_hash from that slot's own footer. Pure function over a stream of finalized footers
`(slot, bank_hash, cert: Option<(slot, block_id)>)`, unit-tested with skipped boundaries,
certificates arriving late, and multiple windows.

### Plugin (plugin/)

Geyser plugin enabling `block_footer_notifications` and bank status. Reuses the old
`pairing.rs` (pure pairing engine) to emit finalized `(slot, block_id, bank_hash)` and writes
them as fixed 72-byte frames (slot LE ‖ block_id ‖ bank_hash) to a Unix socket configured in
its JSON config; drops frames if the sidecar isn't connected (never blocks the validator).
No keys, no network.

### Sidecar (sidecar/)

- Config: server URL, vote account, Falcon key file, genesis hash (or fetched from RPC once),
  plugin socket path.
- Keeps the last ~2 windows of finalized footers in memory; applies the checkpoint rule; for
  each window signs `Attestation::message_bytes` once with Falcon and POSTs
  `{vote, slot, message, signature}` to the server; retries with backoff for up to 640 slots,
  then drops. Never signs a block more than 640 slots old. Signs each window at most once per
  process (in-memory set).
- Commands:
  - `keygen --out <file>`: Falcon-512 keypair (raw PQClean bytes, like the client helpers).
  - `register --voter <keypair> --vote <pubkey> --falcon <file> --server <url>`: builds
    `SignedRegistration` with `afterglow_client::registration::sign_register` (BLS from
    `derive_from_signer(voter, b"alpenglow")`) and POSTs it; `--out` writes it instead.
  - `disable-bls-recovery` / `enable-bls-recovery --falcon <file> --vote <pubkey> --server <url>`:
    Falcon-signed payload (reads the current counter from the FalconKey account via RPC), POSTed
    to the server for submission. `rotate` likewise.
  - `run` (default): the signing loop.
- Exposes `/health` and Prometheus metrics (footers seen, windows signed, posts ok/failed).

### Server (server/)

- In-memory state:
  - stake sets: `current`/`previous` StakeSet fetched by RPC, refreshed when the epoch changes;
  - FalconKey cache: vote → prepared key + counter, fetched on first sight, refetched on a
    failed verify or epoch change;
  - candidates: `(slot, sha256(message)) → { message, epoch, signers: rank → signature, signed_stake }`;
  - `latest`: the program's Latest slot (polled).
- `POST /v1/attestations {vote, slot, message, signature}`:
  1. reject unless message is 126 B with the Afterglow prefix/version and this cluster's
     genesis hash, its slot equals `slot`, and `slot` is no older than 640 slots and greater
     than `latest`. *(My call: the server has no footer source and does not re-derive the
     checkpoint; it groups by (slot, message). Honest validators all sign the same checkpoint,
     so only it can reach 60%. Spam is bounded because every attestation must be a valid
     signature from a registered, staked validator; each vote may have at most 2 candidates
     per 64-slot window.)*
  2. vote must be in the stake set for epoch_of(slot) and have a registered FalconKey;
  3. `afterglow_client::quorum::signature_valid(prepared_key, message, signature)`;
  4. store under the candidate; idempotent for repeats.
  Rate limits per vote and per IP; body size cap.
- Finalizer (per candidate, when `signed_stake * 10_000 >= total * 6_000`):
  `plan_batches` (highest stake first, stops at 60%) → `open` (if not open) → `verify` batches
  as TXv1 with priority fee and CU limits from the client constants → confirm `Latest` moved
  or the quorum is final. Only finalize candidates with slot > latest; if a newer candidate
  finalizes first, abandon older ones. *(My call: one finalization in flight at a time; when
  behind, skip to the newest candidate that has 60%. ~10.7M CU per 12.8 s window is well
  inside cluster capacity.)* Retry failed batches (re-plan excluding signers whose
  batch failed verification). `init_latest` once at startup if missing.
- Purger: drop candidates older than 640 slots; close superseded quorum accounts the server
  opened (rent back to the server keypair).
- `POST /v1/registrations` (SignedRegistration JSON) and `POST /v1/key-actions`
  (rotate / recovery / cancel / finish payloads): server builds and submits the transaction,
  paying fees and rent; returns the signature. *(My call: only for vote accounts in the
  current stake set; at most one registration/key action per vote per epoch, plus per-IP
  limits.)*
- `GET /v1/latest`, `GET /v1/checkpoints/<slot>` (pending/finalized status, signed stake %),
  `/health`, Prometheus metrics (candidates, signed stake, finalize latency, tx failures,
  SOL balance).
- Config: RPC URL, payer keypair, bind address, priority fee, cluster genesis hash.
- Port from the old aggregator where it fits: HTTP/axum skeleton, rate limiting, RPC helpers,
  metrics. No Postgres, no outbox, no object store.

### Load generator (loadgen/)

Retarget the old loadgen at the new server ingest: N synthetic validators (test FalconKeys
against a local validator or a mocked RPC), one attestation each per window; report ingest
latency and finalize latency. Builder's call how much of the old one survives.

### Live runs

Epoch boundaries: a checkpoint in epoch E can only finalize once the epoch-stakes `current`
account holds E (the program checks the slot's epoch; `previous` holds E-1, whose weights are
not epoch E's consensus stakes). The production crank runs every 30 minutes, so up to ~30
minutes of checkpoints per epoch (~every 2 days) expire unfinalized. Accepted for now (user);
a future epoch-boundary crank microservice will close the gap. The server does nothing special
beyond rejecting attestations whose epoch has no stake set yet (metric for it).

Local test validator with both programs (afterglow + the epoch-stakes program `.so` built from
blueshift-gg/epoch-stakes-program @ a14dd59 at its real address) and the epoch-stakes crank:
create BLS vote accounts, run sidecars against a footer source (plugin on the test validator if
practical, otherwise RPC), run the server, see `Latest` advance at least twice. Devnet:
redeploy the program (hint format and Pinocchio 0.12 changed), register via the server.

### Repo and cleanup

- Merge `feat/stakes-p12` into `feat/pq-quorum` (trunk; it has the BLS speed-up), resolve
  conflicts, full test run; `master` is the default branch. *(My call.)* Devnet: upgrade the
  deployed program in place (FalconKey layout is unchanged; the one test registration stays valid).
- Fix review minors carried forward: `mul_small` guard/visibility, iso zero-denominator and
  2-torsion add tests, plan doc hint semantics, CI grep for SBF stack-frame overflow messages.
- Import the old afterglow history as `archive/ml-dsa`.
- Rename, add the new crates, push to the private GitHub repo `blueshift-gg/afterglow` (user).
- Remove the `pq-quorum-p12` worktree; the local `epoch-stakes` repo is deleted only with the
  user's go-ahead.

## Left to the builder

- Socket framing details beyond the frame layout.
- HTTP framework details, metric names, rate-limit numbers, retry/backoff constants.
- How the server detects finalization (poll Latest vs. websocket).
- Loadgen depth.
