# Afterglow

Afterglow is an Agave geyser plugin that makes a validator sign each finalized
block's `(slot, block_id, bank_hash)` with a post-quantum signature (ML-DSA-44)
and send it to an aggregator. A validator's ML-DSA key is bound to its Solana
identity by a one-time registration signed with the identity key.

Crates: `afterglow-core` (formats and crypto), `afterglow-plugin` (the geyser
plugin, `cdylib`), `afterglow-cli` (the `afterglow` operator tool),
`afterglow-aggregator` (the aggregator service).

## Build

```
cargo build --release -p afterglow-plugin   # target/release/libafterglow_plugin.so on Linux
cargo build --release -p afterglow-cli      # target/release/afterglow
```

The toolchain is pinned by `rust-toolchain.toml` (rustup installs it). TLS
uses rustls with `aws-lc-rs`, so the build compiles `aws-lc-sys`: a C
toolchain (`cc`) is required, and `cmake` if `aws-lc-sys` falls back to its
CMake build (unusual targets, or `AWS_LC_SYS_CMAKE_BUILDER=1`).

## Operator flow

Register (steps 1-4) before enabling the plugin (step 5): see the 4xx note
under *Requirements and behaviour*.

1. Generate the ML-DSA key file and note the public key it prints:

   ```
   afterglow keygen --out /etc/afterglow/afterglow.key
   ```

2. Build the registration message. It binds the genesis hash, your identity,
   the ML-DSA key (by SHA-256) and the SHA-256 of your API token (derived
   from the key file) together. Get the genesis hash from the
   target cluster with `solana genesis-hash --url <CLUSTER_RPC_URL>`:

   ```
   afterglow registration-message --key /etc/afterglow/afterglow.key \
     --identity <IDENTITY_PUBKEY> --genesis <GENESIS_HASH> > registration.txt
   ```

   The message (version 2) looks like this; the hashes are lowercase hex:

   ```
   afterglow-registration v2
   genesis: <BASE58_GENESIS_HASH>
   identity: <BASE58_IDENTITY_PUBKEY>
   mldsa44-sha256: <64 hex chars>
   api-token-sha256: <64 hex chars>
   timestamp: <UNIX_SECONDS>
   ```

3. Sign it with the validator identity key as a Solana off-chain message
   (version 0, the default). The output is the base58 signature:

   ```
   solana sign-offchain-message -k /path/to/identity.json "$(cat registration.txt)"
   ```

   The message contains newlines, so it is signed as an off-chain message in
   UTF-8 format. A Ledger may require blind signing enabled for this.

4. Register with the aggregator. The CLI checks that the message matches your
   key file and that the signature verifies before sending anything:

   ```
   afterglow register --key /etc/afterglow/afterglow.key \
     --message-file registration.txt --signature <BASE58_SIGNATURE> \
     --aggregator https://aggregator.example.com
   ```

   Exit code 0 on a 2xx response (body printed to stdout); otherwise exit 1
   with the response body on stderr.

5. Add the plugin to the validator. Copy `examples/plugin-config.json`, set
   `libpath`, `aggregator_url`, `key_file`, `genesis_hash` and `identity`, then
   start the validator with:

   ```
   --geyser-plugin-config /path/to/plugin-config.json --rpc-port <PORT>
   ```

## Requirements and behaviour

- **`--rpc-port` is required.** Without it the validator emits no root
  notifications to plugins, so the plugin signs nothing. It logs a warning
  after 60 s of certificates with no roots.
- **ABI.** Geyser plugins are loaded as a Rust `cdylib` with no stable ABI.
  The plugin is built against Agave `v5.0.0-alpha.2`
  (`agave-geyser-plugin-interface =8.0.0`) with rustc 1.99.1 (pinned in
  `rust-toolchain.toml`). It must be built with the same rustc and the same
  interface version as the validator it is loaded into. It has not yet been
  run against a live cluster.
- **Config `identity` must equal the registered identity.** Every batch is
  sent under the config's `identity` and checked against the key registered
  for it; `genesis_hash` must be the same value used at registration.
- **4xx batches are dropped, not retried.** If the aggregator answers a batch
  with a 4xx other than 429 (for example because the identity is not
  registered yet, or 401 because the token does not match the current
  registration), that batch is discarded and logged. A 401 means you rotated
  the key or registered a different key file: re-register with this key
  file. 429, 5xx and transport errors are retried with backoff. So register
  before enabling the plugin.
- **Use HTTPS for `aggregator_url`.** Every batch carries the validator's API
  token in its `Authorization` header. The plugin logs a warning at load if
  `aggregator_url` is plain `http://` to a host other than loopback
  (`127.0.0.1`, `::1`, `localhost`).
- **Registration v1 is no longer accepted.** Aggregator databases holding v1
  registrations from before ingest authentication fail to load: wipe dev
  databases created before this change and re-register.
- **Bundle storage layout changed.** Bundles are now stored at
  `bundles/{slot:020}/{sha256}.bin`; the old `bundles/{slot:020}.bin` keys
  are not read. Object stores written before this change must be wiped
  (together with the database); no deployment exists, so there is no
  migration.
- **Config limits.** Optional limits are checked on load: `max_tracked_slots`
  must be at least 64; `pair_timeout_ms`, `max_batch`, `flush_interval_ms`,
  `max_queued_attestations` and `event_channel_capacity` must be greater
  than 0.
- **Logging.** Logs go through the validator's logger (prefix `afterglow`).
  A stats summary is logged every 60 s when counters change.
- **Key file.** A raw 32-byte seed, mode `0600`. `keygen` creates it that way
  and refuses to overwrite; the plugin and CLI refuse to load a key file with
  any group or other permission bits.
- **Plugin config `name`.** Optional; Agave's plugin host reads it, the plugin
  ignores it. Unknown keys are otherwise rejected.
- **Certificate slots only.** Only slots for which a certificate is observed
  are signed. Gaps in the finalized slot list are expected. A signed block
  vouches for its ancestors, so consumers should not treat a missing
  attestation for a slot as a missing or invalid block.

## Running the aggregator

The aggregator is the `afterglow-aggregator` binary. It verifies attestations,
tallies stake per slot, and freezes a bundle in an object store once a slot
reaches the stake threshold.

```
cargo build --release -p afterglow-aggregator
target/release/afterglow-aggregator --config /etc/afterglow/aggregator.toml
```

Start-up order: load and validate the config; connect to Postgres and apply
migrations; check that the RPC node's genesis hash equals `genesis_hash`
(otherwise exit 1, naming both hashes); fetch the epoch schedule; load
registered keys; take one stake snapshot; then serve. The process stops
gracefully on SIGINT or SIGTERM, waiting up to 10 s for background work.
`RUST_LOG` sets the log level (default `info`); the database URL is never
logged.

### Config reference

`examples/aggregator.toml` is a commented template. Unknown keys are rejected.
Keys without a default are required.

| Key | Default | Meaning |
| --- | --- | --- |
| `listen_addr` | `0.0.0.0:8080` | HTTP listen address |
| `database_url` | required | Postgres URL; `AFTERGLOW_DATABASE_URL` overrides it |
| `genesis_hash` | required | base58; must equal the RPC node's `getGenesisHash` |
| `rpc_url` | required | Solana JSON-RPC endpoint (stake and epoch data) |
| `threshold_bps` | `6000` | stake fraction (1..=10000) needed to finalize a slot |
| `conflict_threshold_bps` | `2000` | stake fraction on a second message that marks a slot conflicting |
| `hot_window_secs` | `604800` | how long attestation rows stay in Postgres before archiving; must be at least three epochs at 400 ms per slot plus one day (604800 on mainnet), the time a slot can still receive attestations, or start-up fails |
| `workers` | `2` | verification worker loops |
| `claim_batch` | `512` | rows a worker claims per pass |
| `max_batch_items` | `256` | max attestations per submitted batch (at most 512, which keeps a batch under the 2 MiB body limit) |
| `rate_limit_per_sec` | `50` | sustained verified attestations per second per identity |
| `rate_limit_burst` | `20000` | rate limit burst size; must be at least `max_batch_items` |
| `verify_wait_ms` | `1000` | how long an ingest request waits for a verification slot before answering 503 `busy`; must be greater than 0 |
| `min_rotation_interval_secs` | `600` | minimum time between key rotations of one identity |
| `max_clock_skew_secs` | `300` | allowed registration timestamp skew into the future |
| `stake_poll_secs` | `30` | seconds between epoch/stake polls |
| `prune_interval_secs` | `300` | seconds between prune passes |
| `upload_interval_ms` | `500` | the uploader sleeps `upload_interval_ms` after a pass that found fewer than 64 due rows or removed none; also the base of the per-row retry backoff (`upload_interval_ms * 2^attempts`, at most 5 minutes) |
| `db_max_connections` | `16` | Postgres connection pool size |
| `[object_store]` | required | `kind = "local"` with `path`, or `kind = "s3"` (below) |

All numeric values except the two `*_bps` fields must be greater than 0.

### Postgres

Any Postgres 14+ reachable by `database_url`. Migrations run at start-up.
For development and tests, `scripts/dev-postgres.sh` runs a local server in
`target/dev-postgres` (port 54329, trust auth):

```
scripts/dev-postgres.sh start
export DATABASE_URL=$(scripts/dev-postgres.sh url)
cargo test --workspace
scripts/dev-postgres.sh stop
```

Tests that need Postgres use `DATABASE_URL`. Core, plugin and CLI tests do not.

### Object store

Bundles are content-addressed: each is written once to
`bundles/{slot:020}/{sha256}.bin`, where `{sha256}` is the lowercase hex
SHA-256 of the bundle bytes, and never rewritten or deleted. If a slot's
bundle is rebuilt (see "Equivocation re-evaluation" below), the new object
sits next to the old one. Pruned attestations are archived under `late/` and
`evidence/`.

The worker does not write bundles to the object store itself. When a slot is
finalized, its bundle is written to the `bundle_outbox` table in the same
Postgres transaction, so it is durable as soon as the slot is. A separate
uploader task drains the outbox, rows with the fewest failed attempts first,
then oldest, so rows that keep failing never block newer ones. It writes each
bundle to its key and deletes the row once the object holds the same bytes.
Until then `GET /v1/slots/{slot}/bundle` serves it from Postgres. A failed
upload is retried after `upload_interval_ms * 2^attempts` (at most 5
minutes). On shutdown an upload in flight is abandoned; the row stays and is
retried on the next start. A row is never deleted while a different object
sits at its content address; it keeps being served from Postgres and its
`last_error` says why.

If the store is unavailable, finalization continues and the outbox grows.
**Size Postgres disk for store outages.** A bundle holds ~2,420 bytes per
signer (~2.4 MB with ~1,000 signers); at ~2.5 finalized slots per second that
is ~6 MB/s, or ~20 GB per hour of store outage. Alert on
`afterglow_bundle_outbox_rows` (growing) and
`afterglow_bundle_outbox_failing_rows` (non-zero for long). Backoff is per
row (at most every 5 minutes each), so retry load during an outage still
grows with the backlog: after an hour (~8,000 rows) that is ~27 retries/s,
each reading its bundle from Postgres.

```
[object_store]
kind = "s3"
bucket = "afterglow-bundles"
region = "us-east-1"
# endpoint = "http://localhost:9000"   # optional, for S3-compatible stores
# allow_http = false
```

S3 credentials come from the standard `AWS_*` environment variables.
**The S3 backend must support conditional PUT (`If-None-Match`).** Bundles are
written with `PutMode::Create` so they are never overwritten; without
conditional PUT support the uploader fails and retries. `kind = "local"` stores
files under `path`.

Bundles and archive objects are kept forever by default: the aggregator never
deletes them. To expire them, configure lifecycle rules on the object store
(for example an S3 lifecycle policy on the `late/` and `evidence/` prefixes).

Archive objects under `late/` and `evidence/` are content-addressed. After a
crash the same record can appear in more than one object, so consumers must
dedupe by `(slot, identity, block_id, bank_hash, signature)`.

### Metrics

`GET /metrics` (Prometheus text format):

- `afterglow_attestations_enqueued_total`
- `afterglow_attestations_rejected_total{reason}`
- `afterglow_signatures_valid_total`, `afterglow_signatures_invalid_total`
- `afterglow_slots_finalized_total`, `afterglow_slots_conflicting_total`
- `afterglow_pending_rows` (gauge: attestations waiting for a worker, refreshed every 10 s)
- `afterglow_bundle_outbox_rows` (gauge: bundles not yet uploaded to the object store, refreshed every uploader pass)
- `afterglow_bundle_outbox_failing_rows` (gauge: outbox rows with at least one failed upload)
- `afterglow_bundle_uploads_total{result}` (`created`, `already_present`, `error`, `mismatch`)
- `afterglow_registrations_total`
- `afterglow_stake_snapshot_epoch` (gauge: latest epoch with a stake snapshot)

`/metrics` and `/healthz` are unauthenticated; do not expose them publicly.

## Aggregator API

Errors are `{"error": "<snake_case_code>", "message": "<text>"}`. 32-byte values
and 64-byte signatures are base58; ML-DSA keys and signatures are padded
standard base64; slots, epochs and stakes are JSON numbers. Response bodies may
gain fields, so clients must ignore unknown ones; request bodies reject
unknown fields.

| Endpoint | Success | Errors (status `code`) |
| --- | --- | --- |
| `POST /v1/registrations` | 200 `{identity, registration_id, replaced}` | 400 `bad_json`, `bad_public_key`, `bad_registration`, `wrong_genesis`, `timestamp_in_future`; 401 `bad_identity_signature`; 409 `stale_registration`; 429 `rotation_too_soon` |
| `POST /v1/attestations` | 202 `{queued, rejected: [{index, reason}]}` | 400 `bad_json`, `empty_batch`; 401 `unauthorized`; 403 `unregistered`; 413 `batch_too_large`; 429 `rate_limited`, `concurrent_request`; 503 `not_ready`, `busy` |
| `GET /v1/slots/{slot}` | 200 status, tallies, bundle reference | 400 `bad_slot`; 404 `unknown_slot` |
| `GET /v1/slots/{slot}/bundle` | 200 bundle bytes (`application/octet-stream`, `ETag` = bundle SHA-256), or JSON with `Accept: application/json`; `Cache-Control: no-cache`. Served from Postgres until uploaded, then from the object store | 400 `bad_slot`; 404 `not_finalized`; 409 `conflicting` |
| `GET /v1/finalized?from=&limit=` | 200 `{slots, next}`; `limit` 1..=1000 (default 100) | 400 `bad_from`, `bad_limit` |
| `GET /v1/validators` | 200 current registered keys | |
| `GET /v1/epochs/{epoch}/stakes` | 200 stake snapshot | 400 `bad_epoch`; 404 `unknown_epoch` |
| `GET /v1/epochs/{epoch}/registry` | 200 registry entries and hash | 400 `bad_epoch`; 404 `unknown_epoch` |
| `GET /metrics`, `GET /healthz` | 200 | |

Any endpoint can also return 500 `internal`.

Notes:

- **Ingest authentication.** `POST /v1/attestations` requires
  `Authorization: Bearer <api_token>`, where `api_token` is the lowercase hex
  of the 32-byte token derived from the key file (the plugin does this for
  you). The token must hash to the `api-token-sha256` of the identity's
  current registration. A missing, malformed or wrong header gives 401
  `unauthorized`. Checks run in this order: `bad_json`/`empty_batch`/
  `batch_too_large`, 403 `unregistered`, 401 `unauthorized`, 503 `not_ready`,
  429 `rate_limited`, then (only if some item needs verification) 429
  `concurrent_request` and 503 `busy`. Rotating the key rotates the token.
- **Attestations are acknowledged (202) only after the rows are committed.**
  Per-item rejections are listed in `rejected` by index, checked in this
  order: `bad_signature_length`, `slot_out_of_range` (outside epochs
  current−1..=current+1), `unstaked`, `too_many_messages`,
  `bad_signature`. Unregistered or unauthenticated requests are refused before
  any ML-DSA work. An item whose (slot, block_id, bank_hash) the aggregator
  already holds for that validator is not verified again, costs nothing and
  counts in `queued`. Every other item is verified against the identity's
  current registered key before it is stored; an item that fails is
  rejected as `bad_signature` and is not stored. A validator may have at most
  one row per (slot, block_id, bank_hash) and at most 2 distinct messages per
  slot; a third distinct message is rejected as `too_many_messages` without
  verification. `queued` counts the items that passed or were already held.
  Verification runs on a bounded pool; if no slot frees up within
  `verify_wait_ms` the request fails with 503 `busy` and the plugin retries.
  Only one request per identity may be verifying at a time: a second one
  that has items to verify is refused with 429 `concurrent_request` (the
  plugin retries). A request whose items are all already held is never
  refused this way.
- **Stake check.** An item's identity must have positive stake in the stake
  snapshot of the item's epoch or, if that epoch has no snapshot yet (for
  example the next epoch), in the latest earlier snapshot. With no such
  snapshot at all, the item is `unstaked`. Registration itself stays open to
  unstaked identities.
- **Rate limit.** Each identity has a token bucket (`rate_limit_per_sec`,
  `rate_limit_burst`). A batch is refused with 429 `rate_limited` only when
  the bucket holds less than one token. Otherwise, before verification, it is
  charged one token for every item that needs ML-DSA verification, whether
  the item then passes or fails, which may leave the bucket in debt (down to
  `-rate_limit_burst`). If the request then fails with 503 `busy`, the charge
  is refunded. Items already held for that validator and items refused
  before verification cost nothing. Only the holder of the API token can
  spend a validator's budget.
- **Slot status** is one of `pending`, `finalized`, `conflicting`,
  `no_stake_snapshot`. A `conflicting` slot carries a reason:
  `multiple_messages`, `conflict_after_finalization`, or
  `equivocation_after_finalization`. The last means a bundled signer
  equivocated and the bundle could not be rebuilt for the frozen message
  with enough honest stake.
- **The conflict rule.** A slot is `conflicting` when a message other than the
  leading one gathers at least `conflict_threshold_bps` of the epoch's total
  stake (default 2000, 20%). This holds before and after finalization. A
  smaller minority message does not block finalization; the slot is reported
  with `disputed: true`.
- **Equivocators are excluded everywhere.** An identity that signed two
  different messages for a slot counts toward no tally and is in no bundle.
- **Equivocation re-evaluation.** Whenever new signatures for a slot are
  processed, the slot is re-evaluated with equivocators excluded, because an
  equivocation found later can change an earlier decision:
  - A finalized slot whose bundle contains a signer that has since
    equivocated gets a fresh bundle from the frozen message's current honest
    signers if they still meet the threshold (late honest signatures count);
    otherwise it becomes `conflicting` (`equivocation_after_finalization`).
  - A `multiple_messages` slot whose second message no longer has
    `conflict_threshold_bps` of honest stake is finalized if the leader meets
    the threshold, and otherwise goes back to `pending`.
  - A `conflict_after_finalization` or `equivocation_after_finalization` slot
    is finalized again only with the message it was first frozen with, and
    only if that message meets the threshold with no honest conflict.
    Otherwise it stays `conflicting`.

  Honest dissent (a second message with at least `conflict_threshold_bps` of
  non-equivocating stake) always keeps a slot `conflicting`.
- **Bundles are content-addressed; pin them by SHA-256.** Late honest
  signatures never change a bundle on their own, but a slot's bundle can be
  replaced when a bundled signer equivocates. `GET /v1/slots/{slot}/bundle`
  is therefore served with `Cache-Control: no-cache` and an `ETag` equal to
  the bundle's SHA-256 (also `bundle.sha256` in `GET /v1/slots/{slot}`).
  Every bundle ever served is uploaded to the object store at
  `bundles/{slot:020}/{sha256}.bin` and stays there, except one whose
  content address already holds different bytes: that bundle is kept and
  served from Postgres (its outbox row's `last_error` says why) until an
  operator resolves it. Consumers that need a stable reference should record
  the SHA-256.

### `/v1/finalized` has gaps by design

Only slots for which the plugin observed a certificate are signed, so the
finalized list is not contiguous. A signed block vouches for its ancestors. To
check a slot that is not listed, take the next PQ-finalized slot after it and
walk back through its `block_id` chain (parent links) until you reach the slot.
A missing entry does not mean a missing or invalid block.

### Verifying a bundle offline

Fetch the bundle, `GET /v1/epochs/{epoch}/registry` and
`GET /v1/epochs/{epoch}/stakes`, then use
`afterglow_core::bundle::verify_bundle`:

```rust
// registry_resp: RegistryResponse, stakes_resp: StakesResponse (from the two GETs);
// expected_genesis and schedule (an EpochSchedule) describe the cluster you trust.
let bundle = Bundle::decode(&bundle_bytes)?;
assert_eq!(bundle.genesis_hash, expected_genesis);
assert_eq!(bundle.epoch, schedule.get_epoch(bundle.attestation.slot));
let entries: Vec<_> = registry_resp.entries.iter().map(|e| e.to_entry()).collect();
let stakes: HashMap<[u8; 32], u64> =
    stakes_resp.stakes.iter().map(|e| (e.identity, e.stake)).collect();
let signed = verify_bundle(&bundle, &entries, &stakes, stakes_resp.total_stake, 6000)?;
```

It checks the registry hash, every registration's identity signature, and
every ML-DSA signature, and returns the signed stake computed from the stakes
**you supply**; the bundle's own stake fields are ignored. Take the stake
snapshot from a source you trust (for example your own RPC node's
`getVoteAccounts` for that epoch). `verify_bundle` trusts the bundle's own
`genesis_hash` and `epoch`, so **callers must check that `genesis_hash` is the
cluster they expect and that `epoch` equals the epoch of
`bundle.attestation.slot` under that cluster's epoch schedule** (as in the
snippet above).

### Known limits

- A single aggregator instance. Registry appends are serialized with Postgres
  advisory lock `1`, and the bundle uploader reads outbox rows without
  locking them.
- A slot is re-evaluated only when new signatures for it are processed; there
  is no background sweep. The pruner never deletes rows of a slot that can
  still receive signatures (its epoch + 1 >= the current epoch), plus one
  epoch of margin for signatures accepted just before the epoch turned, so every
  re-evaluation sees all of the slot's rows, and identities recorded as
  equivocators for a slot stay excluded even if their rows are gone. Once a
  slot's epoch is two or more behind the current one, ingest refuses it and
  its status is final.
- A key rotated in epoch E+1 is not in epoch E's registry, so its late
  attestations for E slots do not count.
- Stake is snapshotted once per epoch and never borrowed across epochs. If
  the aggregator was down across an epoch boundary, it takes the snapshot
  mid-epoch when it comes back; activated stake is fixed within an epoch, so
  this is equivalent. An epoch is `no_stake_snapshot` only if the aggregator
  missed it entirely.

### Before mainnet

- **No load test at the target rate has been run yet.** The design target is
  ML-DSA-44 verification of 2,500 or more signatures per second sustained
  (each signature is now verified twice: at ingest and in the worker). Run a
  load test at or above that rate, with a production-like Postgres and object
  store, before relying on the aggregator on mainnet. See *Load testing*.

## Load testing

`afterglow-loadgen` (crate `crates/afterglow-loadgen`, not published) drives a
real aggregator binary with a real Postgres at mainnet scale and reports
whether it keeps up.

What it simulates:

- `--validators` staked validators (default 1,000) with deterministic
  identities, ML-DSA-44 keys and stakes derived from `--seed`. Stakes are
  `1000 SOL · e^(6u)` per validator (u uniform), so the top 20% hold about
  70%; the start-up line prints how many validators hold 33.4% and 60%.
- A mock Solana JSON-RPC (`--rpc-listen`) answering the four methods the
  aggregator calls: `getGenesisHash` (SHA-256 of `"afterglow-loadgen-genesis"`
  and the seed), `getEpochSchedule` (432,000 slots, no warmup),
  `getEpochInfo` (the current simulated slot) and `getVoteAccounts`.
- Every validator registered through `POST /v1/registrations` (a real
  identity-signed off-chain message).
- One slot every `--slot-ms` (default 400) from slot `epoch · 432000 + 1000`.
  Each validator signs a slot with probability `--participation` (default
  0.97), after a uniform delay in `[0, --max-sign-delay-ms]` (default 300), and
  submits it through its own instance of the plugin's `Sender`, so batching,
  retries, timeouts and queue limits are the plugin's. At the defaults that is
  about 2,425 signatures per second, each verified twice by the aggregator.
- Signing runs on `--sign-threads` (default 4) threads. The report shows the
  time they spent signing and counts signatures that were ready more than one
  slot late, so a slow generator is not mistaken for a slow aggregator.

Run it on a fresh database: the loadgen refuses to start if the aggregator
already has finalized slots in its range. The aggregator needs one open file
per validator connection, so raise `ulimit -n` (the loadgen raises its own
limit, and a spawned aggregator inherits it).

```
cargo build --release -p afterglow-aggregator -p afterglow-loadgen
scripts/dev-postgres.sh start
psql -h localhost -p 54329 -U afterglow -d postgres \
  -c 'DROP DATABASE IF EXISTS loadgen' -c 'CREATE DATABASE loadgen'
ulimit -n 65536
target/release/afterglow-loadgen run --validators 1000 --duration-secs 600 \
  --database-url postgres://afterglow@localhost:54329/loadgen \
  --write-aggregator-config target/loadgen/aggregator.toml \
  --spawn-aggregator target/release/afterglow-aggregator
```

With `--spawn-aggregator` the loadgen starts the mock RPC, writes the
aggregator config (listen address from `--aggregator`, `rpc_url`, the
genesis hash, `database_url`, a local object store next to the config),
starts the aggregator with it (output in `target/loadgen/aggregator.log`),
waits for `/healthz`, registers, waits until `GET
/v1/epochs/{epoch}/registry` lists every validator, drives load for
`--duration-secs`, and stops the aggregator at the end. To run the aggregator
yourself (another host, tuned config, profiler), leave out
`--spawn-aggregator`, start the loadgen first (it serves the RPC and waits up
to `--wait-aggregator-secs` for `/healthz`), then start the aggregator with
the written config or `examples/loadgen-aggregator.toml` (its genesis hash is
the one for `--seed 1`; the loadgen prints the hash for other seeds). Point
`--aggregator` / `--aggregator-metrics` at it.

Every `--report-secs` (default 10) it prints one line:

| Field | Meaning |
| --- | --- |
| `t` | seconds since load started |
| `slots` | slots produced |
| `sigs (+n/s)` | signatures handed to senders, and the rate over the interval |
| `sender sent/retries/drop_ovf/drop_rej` | summed `SenderStats` of all senders (`DEAD=n` if sender threads died) |
| `agg fin` | produced slots listed by `/v1/finalized` |
| `newest`, `lag` | newest finalized slot; newest produced minus newest finalized |
| `pending` | `afterglow_pending_rows` (rows awaiting the verification worker) |
| `outbox` | `afterglow_bundle_outbox_rows` (bundles not yet uploaded) |
| `enq`, `rej` | `afterglow_attestations_enqueued_total` and `afterglow_attestations_rejected_total` by reason, since the load started |
| `lat` | cumulative p50/p95/p99/max from producing a sampled slot (every `--sample-every`-th) to `/v1/slots/{slot}` reporting it finalized, polled every 200 ms. It includes the signing delay (up to 300 ms) and the sender's flush interval (400 ms) |
| `sign_busy`, `late` | seconds the signing threads spent signing; signatures ready more than one slot late |

After `--duration-secs` it stops producing, waits up to 30 s for the senders
to deliver everything, then up to 30 s for the aggregator to finalize the
remaining slots, and prints a summary with, on its last line, the same
numbers as one JSON object (including the loadgen's own CPU seconds).

Pass criterion (exit code 0): at least 99% of the produced slots whose
participants hold `--threshold-bps` (default 6000, the aggregator's
`threshold_bps`) of the stake are finalized, and no sender dropped an
attestation (queue overflow or a rejected batch) or still had one queued at
shutdown. Otherwise it prints the reasons and exits 1 (also 1 on errors).

## Development

```
cargo test --workspace   # aggregator tests need DATABASE_URL (see above)
```
