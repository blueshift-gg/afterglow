# Afterglow: post-quantum attestations of Alpenglow finality

Date: 2026-12-22

## Intent

Alpenglow finalizes blocks with BLS aggregate signatures, which are not
quantum-safe. Afterglow adds a parallel, quantum-safe record of finality:
each participating validator signs every block for which it sees a
finality certificate, using its own ML-DSA-44 (FIPS 204) key, and sends that
signature to an aggregator. The aggregator collects signatures per slot,
weighs them by stake, and publishes a bundle anyone can verify once a slot
has signatures covering enough stake ("PQ-finalized").

**Only certificate slots are signed (decided).** Ancestors finalized
implicitly, without their own certificate, are not signed. They are still
covered: each block's `block_id` commits to its parent's, so a PQ-finalized
block vouches for its whole ancestry. `/v1/finalized` therefore has gaps by
design, and the API docs must say so. Consumers checking an uncovered slot
walk back from the next PQ-finalized descendant.

**Built for mainnet scale (decided).** Assume ~1,000+ signing validators and
a certificate on most slots: on the order of 500 GB/day of raw ML-DSA
signatures (~2.4 KB each). Storage and bundle design below follow from this.

## Goals

- A geyser plugin that runs inside an unmodified Agave (Alpenglow) validator,
  learns finalized blocks from block footers, signs them with ML-DSA-44, and
  posts the signatures to the aggregator.
- An aggregator HTTP service that registers validators' ML-DSA keys,
  accepts and verifies attestations, tracks stake per epoch, decides when a
  slot is PQ-finalized, and serves verifiable bundles.
- A shared crate defining the signed message, the crypto wrapper and the API
  types, so plugin and aggregator cannot drift.

## Non-goals

- Patching Agave. No new validator callbacks; the plugin uses only the stock
  geyser interface.
- Sub-block latency. Attestations trail finality by one or more blocks (the
  finality certificate rides in a later block's footer).
- Checking whether the local validator itself voted. The certificate bitmap
  can omit validators who did vote, and the bitmap index mapping is not yet
  established. Deferred; may be added later as an informational field.
- Replacing or verifying the BLS certificates.

## Anti-goals

- Anything that can stall, slow or crash the validator. Geyser callbacks
  must return immediately; no network or disk I/O on the callback path.
- The plugin touching the validator identity keypair.
- Signing anything other than finalized blocks, or anything ambiguous about
  which cluster or block it refers to.

## Constraints and facts established

- Target: `agave-geyser-plugin-interface` 8.0.0. It provides
  `notify_block_footer(ReplicaBlockFooterInfoVersions, bank_id)`, gated by
  `block_footer_notifications_enabled()`. The payload is
  `VersionedBlockFooter::V1(BlockFooterV1)` with `bank_hash`,
  `block_producer_time_nanos`, `block_user_agent`, and
  `block_final_cert: Option<BlockFinalizationCert>` (`slot`, `block_id`,
  `final_aggregate`, `notar_aggregate`). The certificate in a footer
  finalizes an *earlier* slot than the footer's own.
- Bank-scoped statuses (`Rooted`, `Confirmed`, `Processed`, `Dead`) arrive
  via `update_bank_status(slot, parent, status, bank_id)`.
- Geyser plugins are dynamically loaded Rust dylibs with no stable ABI: the
  plugin must be built with the same Agave interface version and rustc as
  the validator it loads into. The release process must document the
  matching validator version.
- Agave delivers `Rooted` (and other bank statuses) to geyser plugins only
  when the validator runs with `--rpc-port`; without it footers arrive but
  roots never do, and the plugin can sign nothing. Operators must enable
  it, and the plugin warns when it sees certificates but no roots
  (verified: docs/superpowers/notes/2026-12-22-agave-verification.md).
- Under Alpenglow votes are not transactions, so the plugin has no view of
  the validator's own votes.

## Approaches considered

1. **Plugin-only, reading finality from block footers. Chosen.** Works on a
   stock validator, single artifact for operators. Costs: attestation lag of
   one or more blocks; signing and network code live inside the validator
   process (mitigated by the anti-goals above).
2. Patched Agave exposing Votor vote/certificate events. Immediate, exact
   "I voted" check, but every operator must run a fork. Rejected for
   adoption.
3. Thin plugin forwarding footers to a local sidecar that holds the key and
   does network I/O. Best isolation, but two things to deploy. Kept as the
   upgrade path: the plugin's signer/sender should sit behind a boundary
   that could later move out of process.

## Design

### Workspace

One Cargo workspace in this directory:

- `afterglow-core` (lib): attestation message encoding, ML-DSA-44
  sign/verify wrapper, registration message, API request/response types.
- `afterglow-plugin` (cdylib): the geyser plugin.
- `afterglow-aggregator` (bin): the HTTP service.
- `afterglow-cli` (bin), operator tooling: generate an ML-DSA key, build the
  registration message, submit a signed registration. May be folded into
  another crate at the builder's discretion.

### The attestation message

A fixed, domain-separated byte encoding, defined once in `afterglow-core`:

```
domain tag      "afterglow-attestation"   (fixed bytes)
version         u8 = 1
genesis_hash    [u8; 32]   cluster the block belongs to
slot            u64 LE
block_id        [u8; 32]   from the finality certificate
bank_hash       [u8; 32]   from the finalized block's own footer
```

Signed with ML-DSA-44 (pure, not pre-hash) using a FIPS 204 context string
equal to the domain tag. `genesis_hash` comes from plugin config (geyser
does not expose it); the aggregator is configured with the same value and
rejects mismatches.

### Plugin behavior

- **Footer intake:** on `notify_block_footer`, copy what is needed (slot,
  bank_id, bank_hash, and the certificate's slot and block_id if present)
  into owned values and push onto a bounded channel. Nothing else on the
  callback path.
- **Pairing:** a worker thread keeps a bounded map of recent footers keyed
  by bank_id and by slot. When a certificate for slot S with block_id B
  arrives, it needs the bank_hash of the finalized block at S. Use the
  footer belonging to the bank that is rooted at slot S (from
  `update_bank_status(.., Rooted, bank_id)`), so forks and duplicate blocks
  at the same slot resolve to the right footer. If S has exactly one footer
  and no root yet, wait a bounded time for the root before giving up and
  logging the slot as skipped. Each (slot, block_id) is signed at most once.
- **Signing:** produce the message above and sign with the configured key.
- **Sending:** batch attestations and POST to the aggregator from a
  background thread with retry and exponential backoff. The queue is bounded
  and in-memory; on overflow drop the oldest and log/count it. Attestations
  pending at shutdown are lost (acceptable for v1).
- **Config (JSON, as geyser requires):** `libpath`, aggregator URL,
  ML-DSA key file path, genesis hash, validator identity pubkey (sent with
  each batch so the aggregator can look up the registered key), queue and
  buffer limits.
- **Key file:** the 32-byte ML-DSA-44 seed (`xi`), file mode 0600; the
  expanded key is derived at load. Generated by `afterglow-cli`.

### Registration

1. Operator runs `afterglow-cli keygen` → key file + ML-DSA public key.
2. `afterglow-cli registration-message` prints a message binding
   (genesis_hash, validator identity pubkey, ML-DSA public key, the
   SHA-256 of the API token, a timestamp). The message is v2; its
   `api-token-sha256:` line carries that hash.
3. Operator signs it with the identity key using Solana's off-chain message
   signing (`solana sign-offchain-message`), so the identity key never
   touches Afterglow code.
4. `afterglow-cli register` submits message + Ed25519 signature; the
   aggregator verifies and stores it. A newer registration for the same
   identity replaces the old key (key rotation); attestations are checked
   against the key that was registered when they were received.

The API token is `SHA-256("afterglow-api-token" || 0x01 || seed)` of the
ML-DSA key-file seed. The plugin sends it as `Authorization: Bearer <hex>` on
ingest; the aggregator stores only its SHA-256. The hash sits inside the
identity-signed message because the registration request is public through
the registry API: a token issued by the endpoint (or taken from an unsigned
field) could be claimed by anyone replaying that request. Binding the hash
under the identity signature means only the identity holder can set it.
Deriving it from the seed adds no new secret to manage, and rotating the key
rotates the token.

### Aggregator behavior

- **API (HTTP/JSON):**
  - `POST /v1/registrations`: register or rotate a key.
  - `POST /v1/attestations`: batch of {slot, block_id, bank_hash,
    signature} plus the sender's identity pubkey. Each is verified against
    the registered key; invalid ones are rejected individually.
  - `GET /v1/slots/{slot}`: status (pending / PQ-finalized / conflicting),
    stake covered, and when finalized the bundle.
  - `GET /v1/finalized?from=&limit=`: list PQ-finalized slots (gaps
    expected; see Intent).
  - `GET /v1/slots/{slot}/bundle`: the frozen bundle (binary, or JSON via
    `Accept`). (revised 2026-12-23) Served with `Cache-Control: no-cache`;
    the binary carries `ETag: "<bundle sha256 hex>"`. Served from the
    Postgres outbox until uploaded, then from the object store.
  - `GET /v1/validators`: registered identities and keys.
- **Ingest order.** `POST /v1/attestations` checks, in order: body shape and
  size, 403 `unregistered`, 401 `unauthorized` (Bearer token must hash to the
  registration's `api-token-sha256`), 503 `not_ready`, 429 `rate_limited`,
  then per item: length, slot range, stake, already-held, message cap; then,
  if any item needs verification, 429 `concurrent_request`, 429
  `rate_limited` (charge), 503 `busy`, and ML-DSA verification.
- **Per-validator storage rule.** At most one row per (block_id, bank_hash)
  for a given (slot, identity), and at most 2 distinct messages per (slot,
  identity); further ones are rejected per item as `too_many_messages`. An
  item the aggregator already holds is not re-verified or charged and counts
  as queued. Every item that needs ML-DSA verification is charged a
  rate-limit token before it is verified, pass or fail (atomically with the
  balance check, so concurrent requests cannot overspend); the charge is
  refunded if the request ends 503 `busy`. Only the token holder can spend
  the budget.
- **One verifying request per identity.** A request with items to verify
  holds the identity's in-flight slot from the pre-verification filter
  (re-run under the slot) until its rows are committed; a concurrent one is
  refused with 429 `concurrent_request` (the plugin retries). Requests whose
  items are all already held never take the slot. Serializing per identity
  keeps the two-message cap and one row per message exact, even for hedged
  signatures.
- **Bounded wait.** Verification slots are bounded. A request waits at most
  `verify_wait_ms` (default 1000) for one, then fails with 503 `busy`; the
  plugin retries.
- **No trusted chain source for block contents.** The aggregator groups
  signatures by the exact signed message. A slot becomes PQ-finalized when
  one message for it has signatures covering at least the threshold
  (configurable, default 60%) of the epoch's total active stake. If a
  second message for the same slot gets signatures covering at least the
  conflict threshold (see Conflicts below), the slot is flagged
  `conflicting`; all messages are kept as evidence.
- **Stake:** fetched per epoch from a Solana RPC endpoint (`getVoteAccounts`,
  activated stake by node identity) and frozen for that epoch. Only
  validators with stake in that epoch count toward the threshold.
- **Conflicts and equivocation** (designer's call, revised 2026-12-22 with
  the user's approval): a slot is `conflicting`, and never reported as
  PQ-finalized, when a message other than the leading one has signatures
  covering at least `conflict_threshold_bps` of total stake (default 2000 =
  20%, Alpenglow's Byzantine bound). Smaller minority messages are kept as
  evidence and shown as `disputed`, but do not block finalization, so one
  small staked validator cannot halt PQ finality by signing junk. Messages
  signed only by unstaked identities are ignored. A validator that signs two different messages for the
  same slot is recorded as equivocating, and its signatures do not count
  toward any threshold for that slot.
- **Bundle immutability** (designer's call): the bundle is frozen when the
  slot first crosses the threshold. Later valid attestations are stored and
  shown in the slot status, but never change the bundle on their own. A slot
  that later becomes `conflicting` stops being served as PQ-finalized, with
  its status saying why. (revised 2026-12-23) Bundle objects are immutable
  and content-addressed, but a slot's current bundle can be replaced, see
  below; consumers pin bundles by SHA-256.
- **Equivocation re-evaluation** (revised 2026-12-23, after a live trial
  showed order-dependent outcomes): an equivocation can surface after the
  slot was decided, so each worker pass that processes new rows for a slot
  re-evaluates it with equivocators excluded. The safety rule is unchanged: a
  slot is served as finalized only with a bundle whose signers are all
  non-equivocating and hold at least `threshold_bps`, and only while no
  second message has `conflict_threshold_bps` of non-equivocating stake.
  - Pending: conflict -> `conflicting(multiple_messages)`; leader meets the
    threshold -> freeze.
  - Finalized: conflict -> `conflicting(conflict_after_finalization)`. If a
    bundled signer has equivocated, rebuild the bundle from the frozen
    message's current honest signers (including late ones) when they meet
    the threshold, else `conflicting(equivocation_after_finalization)`.
  - Conflicting: an honest conflict keeps it conflicting. Otherwise a
    `multiple_messages` slot freezes its leader if it meets the threshold
    and returns to pending if not; a `conflict_after_finalization` or
    `equivocation_after_finalization` slot freezes again only with its
    originally frozen message, and stays conflicting otherwise.

  There is no background sweep: a slot is re-evaluated only when new rows
  for it arrive. Rows of a slot are never pruned while ingest still accepts
  it (epoch + 1 >= current), nor for one epoch after (margin for rows accepted
  but not yet processed when the epoch turns), and an identity recorded as an equivocator for
  a slot stays excluded from its tallies even if its rows are gone.
  The final outcome does not depend on arrival order, except when
  equivocators' stake was needed to bring the frozen message to the
  threshold and a different message later reaches the threshold with honest
  stake; that cannot happen while Byzantine stake is below 20%.
- **Stake snapshots** (designer's call): at the start of each epoch the
  aggregator fetches and stores that epoch's stakes, and publishes them at
  `GET /v1/epochs/{epoch}/stakes`. If the aggregator missed an epoch's
  snapshot (it was down across the boundary), slots in that epoch are
  stored but marked `no_stake_snapshot` and never PQ-finalized. Stake is
  never borrowed from another epoch. (revised during build) If the
  aggregator was down across an epoch boundary, it takes that epoch's
  snapshot mid-epoch when it comes back; activated stake is fixed within an
  epoch, so this is equivalent. An epoch is `no_stake_snapshot` only if the
  aggregator missed it entirely.
- **Epoch registry** (designer's call): public keys (~1.3 KB) and
  registrations are not repeated per slot. For each epoch the aggregator
  publishes one registry at `GET /v1/epochs/{epoch}/registry`: an ordered
  list of (signer index, identity, stake, ML-DSA public key, registration
  message + Ed25519 signature), plus its hash. A key rotated mid-epoch gets
  a new signer index appended, so indices are stable within an epoch.
- **Bundle** (designer's call): compact binary encoding (defined in
  `afterglow-core`, versioned): the message fields, genesis hash, epoch,
  threshold, the epoch registry hash, a signer bitmap over registry
  indices, and the ML-DSA signatures in index order. A consumer verifies
  it offline with the epoch registry and a trusted stake snapshot. A JSON
  view of the same data is served for debugging, not as the canonical form.
- **Storage** (designer's call): Postgres holds metadata (registrations,
  registries, stake snapshots, slot status, signer sets) and a hot window
  of raw signatures (configurable, default 7 days) while slots are still
  collecting. When a bundle freezes it is written once to S3-compatible
  object storage, keyed by slot (revised 2026-12-23: and content SHA-256,
  `bundles/{slot:020}/{sha256}.bin`, so a rebuilt bundle never overwrites
  an earlier one; old objects are kept); late signatures are appended to a
  per-epoch object rather than rewriting bundles. (revised 2026-12-23) The
  worker does not write the object itself: on finalize the bundle is
  written to a `bundle_outbox` table in the worker's transaction, so it is
  durable in Postgres with the slot, and an uploader task writes it to its
  key asynchronously and then deletes the row. Until uploaded it is served
  from Postgres. A failed upload backs off per row
  (`upload_interval_ms * 2^attempts`, at most 5 minutes), and rows with
  fewer failures are uploaded first. If the store is unavailable,
  finalization continues and the outbox grows: a bundle is ~2,420 bytes per
  signer (~2.4 MB with ~1,000 signers), so at ~2.5 slots per second ~6 MB/s,
  ~20 GB per hour of outage; Postgres disk is sized for that and
  `afterglow_bundle_outbox_rows` / `afterglow_bundle_outbox_failing_rows`
  are alerted on. A row whose key already holds different bytes is kept and
  served from Postgres, never overwritten. After the hot window,
  raw signature rows are deleted (revised 2026-12-23: the hot window must
  cover the three epochs a slot accepts attestations, plus a day, and rows
  of a slot still accepting attestations are never pruned); bundles and late-signature objects are
  retained under a configurable policy (default: forever). Storage sits
  behind a trait so a local filesystem backend can be used in tests and
  dev.
- **Ingest throughput** (revised during build): ML-DSA-44 verification of
  ~2,500+ signatures per second sustained, plus bursts after outages.
  Signatures are verified against the identity's current key on a bounded
  blocking pool (at most one batch per CPU in flight), never on the async
  request handlers, before the durable enqueue and the 202; items that fail
  are rejected individually (`bad_signature`) and never stored. The worker
  re-verifies every stored row as defense in depth, and slot status
  reflects the results afterwards. Rate-limit tokens are charged, before
  verification, for every item to verify (a batch needs one token up front;
  refunded on 503 `busy`); ingest
  requires the validator's API token, so a third party cannot spend that
  validator's budget.
- **Abuse:** attestations from unregistered identities or without the
  matching API token are rejected without verification; per-identity rate
  limits; at most 2 distinct messages per (slot, identity).

### Stack (builder's calls unless noted)

Rust throughout. HTTP server `axum`, client `reqwest` (blocking or a small
dedicated runtime in the plugin; never on the callback thread). ML-DSA from
a maintained FIPS 204 implementation (e.g. RustCrypto `ml-dsa`, `fips204`
or `libcrux-ml-dsa`); pick one, pin it, and test against the NIST KATs.

## Left to the builder

- Verify that `Rooted` under Alpenglow corresponds to finalized blocks, and
  that the rooted bank_id at slot S matches the certificate's block_id at S.
  If the bank's block_id is obtainable, compare directly; if pairing proves
  unreliable, raise it before going further.
- Confirm whether Agave replay validates the certificate inside a footer
  before the footer is passed to geyser. If not, the plugin is trusting the
  block producer, and this must be raised.
- Exact API field names, error formats, pagination.
- Testing strategy for the plugin (unit tests with synthetic footers at
  minimum; an Alpenglow local cluster run if feasible).
- Metrics and logging detail.
