# Afterglow Core, CLI and Plugin Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Build the validator side of Afterglow: a shared core crate, an operator CLI for keys and registration, and a geyser plugin that signs finalized certificate slots with ML-DSA-44 and posts them to the aggregator.

**Architecture:** `afterglow-core` owns every byte format (attestation message, registration message, key file, API JSON types) and the ML-DSA wrapper. The plugin is a cdylib whose geyser callbacks only `try_send` owned events into a channel; a worker thread pairs finality certificates with rooted banks' footers, signs, and hands attestations to a sender thread that batches and POSTs with retry. The aggregator is a separate plan; here it is exercised through a mock HTTP server.

**Tech Stack:** Rust 1.100, `agave-geyser-plugin-interface` 8.0.0, `ml-dsa` 0.1.3 (RustCrypto; `fips204` 0.5.1 as an independent cross-check in tests), `solana-offchain-message` 4.0.0, `ed25519-dalek` 3.0.0, `sha2`, `serde`/`serde_json`, `bs58`, `base64`, `crossbeam-channel`, `reqwest` 0.13 (blocking, rustls), `mockito` (tests), `clap` (CLI).

**Spec:** `docs/superpowers/specs/2026-12-22-afterglow-design.md`

## Global Constraints

- Geyser callbacks never block, allocate unboundedly, or do I/O: they copy into owned values and `try_send`; a full channel drops the event and increments a counter.
- The plugin never reads the validator identity keypair; it only knows the identity *pubkey* from config.
- Only certificate slots are signed. Each `(slot, block_id)` is signed at most once per process.
- `bank_hash` always comes from the footer of the bank reported `Rooted` at the certificate's slot. No root within `pair_timeout_ms` → skip and log; never fall back to an unrooted footer.
- ML-DSA-44, pure mode, `sign_deterministic(message, ctx)` with `ctx = b"afterglow-attestation"`.
- Attestation message bytes, exactly: `b"afterglow-attestation"` ‖ `0x01` ‖ genesis_hash[32] ‖ slot u64 LE ‖ block_id[32] ‖ bank_hash[32] (total 21+1+32+8+32+32 = 126 bytes).
- JSON wire encoding: 32-byte values (pubkeys, hashes) base58; ML-DSA public keys and signatures standard base64 with padding.
- Key file: exactly 32 raw bytes (the ML-DSA seed `xi`), created with mode 0600; the plugin and CLI refuse to load a key file readable by group or other.
- The plugin must be built against the same Agave version and rustc as the validator it loads into; README states the tested validator version.
- No panics may cross the FFI boundary: `on_load` returns `GeyserPluginError` for bad config/key; worker threads catch and log.

## Review Focus

- **Root arrives before the certificate** (the common case: the validator roots S, then a later leader's footer carries S's cert). Expect the attestation to be produced immediately on cert arrival. Test in Task 4.
- **The same certificate appears in several footers** (repeated by successive leaders or on competing forks). Expect exactly one attestation. Test in Task 4.
- **Two banks at the same slot (duplicate block)** with different `bank_hash`. Expect the rooted one's hash, never the other. Test in Task 4.
- **Aggregator unreachable for hours.** Expect callbacks to stay non-blocking, the queue to stay bounded at `max_queued_attestations` (oldest dropped and counted), and delivery to resume when it returns. Test in Task 5.
- **Plugin reload or validator shutdown** (`on_unload`, then possibly `on_load` with `is_reload = true`). Expect threads to stop within 5 s and no panic. Test in Task 6.

---

### Task 1: Verify the two unconfirmed Agave assumptions

No product code. This gates the pairing design.

**Files:**
- Create: `docs/superpowers/notes/2026-12-22-agave-verification.md`

- [ ] **Step 1: Get Agave source matching interface 8.0.0**

Run: `git -C ~/dev/blueshift/agave-upstream fetch --tags origin && git -C ~/dev/blueshift/agave-upstream log --oneline -1 origin/master`
Then find the commit/tag where `geyser-plugin-interface/Cargo.toml` has `version = "8.0.0"` and check it out in a scratch worktree.

- [ ] **Step 2: Answer each question with file:line citations in the notes file**

1. Where is `notify_block_footer` called, and is the footer's `block_final_cert` BLS-verified (against epoch stakes) before that call? 
2. Under Alpenglow, what triggers `SlotNotification::Root` / `update_bank_status(.., Rooted, ..)`? Is it finalization? Is a notification sent for **every** newly rooted slot (including implicitly finalized ancestors), or only the new root?
3. Can a plugin learn a bank's `block_id` (any callback field)? If yes, record which, so Task 4 can also require `rooted bank's block_id == cert.block_id`.
4. Typical ordering: does the Rooted notification for S precede the footer carrying S's certificate?

- [ ] **Step 3: Gate**

If (1) is "not verified" or (2) is "Rooted is not finalization": stop, commit the notes, and report to the user — the design needs revisiting. Otherwise commit and continue. If (3) is yes, add the block_id equality check to Task 4's `resolve` and a test `cert_with_mismatched_block_id_is_skipped`.

```bash
git add docs/superpowers/notes/2026-12-22-agave-verification.md
git commit -m "docs: verify agave footer and root semantics"
```

(`git init` happens in Task 2; if running Task 1 first, run `git init` here and commit the spec and plan too.)

---

### Task 2: Workspace scaffold and attestation message

**Files:**
- Create: `Cargo.toml` (workspace: `crates/afterglow-core`, `crates/afterglow-cli`, `crates/afterglow-plugin`; `resolver = "3"`, shared `[workspace.dependencies]`), `rust-toolchain.toml` (`channel = "1.100.1"`), `.gitignore` (`/target`)
- Create: `crates/afterglow-core/Cargo.toml`, `crates/afterglow-core/src/lib.rs`, `crates/afterglow-core/src/message.rs`
- Test: `crates/afterglow-core/src/message.rs` (`#[cfg(test)] mod tests`)

**Interfaces:**
- Produces:
  - `pub const ATTESTATION_DOMAIN: &[u8] = b"afterglow-attestation";`
  - `pub const ATTESTATION_VERSION: u8 = 1;`
  - `#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)] pub struct Attestation { pub slot: u64, pub block_id: [u8; 32], pub bank_hash: [u8; 32] }`
  - `impl Attestation { pub fn message_bytes(&self, genesis_hash: &[u8; 32]) -> [u8; 126] }`

- [ ] **Step 1: `git init`, commit the existing spec and plan.**

- [ ] **Step 2: Write failing tests**

```rust
#[test]
fn message_layout_is_exact() {
    let a = Attestation { slot: 0x0102030405060708, block_id: [0xBB; 32], bank_hash: [0xCC; 32] };
    let m = a.message_bytes(&[0xAA; 32]);
    assert_eq!(&m[..21], b"afterglow-attestation");
    assert_eq!(m[21], 1);
    assert_eq!(&m[22..54], &[0xAA; 32]);
    assert_eq!(&m[54..62], &[8, 7, 6, 5, 4, 3, 2, 1]);
    assert_eq!(&m[62..94], &[0xBB; 32]);
    assert_eq!(&m[94..126], &[0xCC; 32]);
}

#[test]
fn genesis_changes_message() {
    let a = Attestation { slot: 1, block_id: [0; 32], bank_hash: [0; 32] };
    assert_ne!(a.message_bytes(&[1; 32]), a.message_bytes(&[2; 32]));
}
```

- [ ] **Step 3: Run `cargo test -p afterglow-core`** — Expected: FAIL (unresolved `Attestation`).
- [ ] **Step 4: Implement `Attestation::message_bytes`.**
- [ ] **Step 5: Run `cargo test -p afterglow-core`** — Expected: PASS.
- [ ] **Step 6: Commit** — `git commit -m "feat(core): workspace and attestation message format"`

---

### Task 3: ML-DSA keys, key file, registration message, API types

**Files:**
- Create: `crates/afterglow-core/src/crypto.rs`, `crates/afterglow-core/src/keyfile.rs`, `crates/afterglow-core/src/registration.rs`, `crates/afterglow-core/src/api.rs`, `crates/afterglow-core/src/encoding.rs` (serde helpers: `b58_32`, `b64`)
- Test: in-module tests in each file; `crates/afterglow-core/tests/cross_impl.rs`

**Interfaces:**
- Consumes: `Attestation`, `ATTESTATION_DOMAIN` (Task 2).
- Produces:
  - `crypto.rs`: `pub struct AttestationSigner` with `pub fn from_seed(seed: [u8; 32]) -> Self`, `pub fn public_key(&self) -> Vec<u8>` (1312 bytes), `pub fn sign(&self, a: &Attestation, genesis: &[u8; 32]) -> Vec<u8>` (2420 bytes); `pub fn verify_attestation(public_key: &[u8], a: &Attestation, genesis: &[u8; 32], signature: &[u8]) -> bool` (false on any decode failure, never panics). Uses `ml_dsa::SigningKey::<MlDsa44>::from_seed` and `sign_deterministic(msg, ATTESTATION_DOMAIN)` / `verify_with_context`.
  - `keyfile.rs`: `pub fn generate(path: &Path) -> io::Result<[u8; 32]>` (fails if path exists; `OsRng`; mode 0600 via `OpenOptions::mode` + `create_new`); `pub fn load(path: &Path) -> Result<[u8; 32], KeyFileError>`; `pub enum KeyFileError { Io(io::Error), WrongLength(usize), InsecurePermissions(u32) }`.
  - `registration.rs`: `pub struct Registration { pub genesis_hash: [u8; 32], pub identity: [u8; 32], pub mldsa44_public_key: Vec<u8>, pub timestamp: u64 }`; `pub fn to_message(&self) -> String`; `pub fn parse(message: &str, mldsa44_public_key: Vec<u8>) -> Result<Registration, RegistrationError>` (checks the hash line matches the supplied key); `pub fn verify_identity_signature(message: &str, identity: &[u8; 32], signature: &[u8; 64]) -> bool` (Solana off-chain message, version 0, via `solana_offchain_message::OffchainMessage::new(0, message.as_bytes())` + `verify`).
  - Registration message text, exactly (lines joined by `\n`, no trailing newline; values base58 except hash, which is lowercase hex of SHA-256 of the 1312-byte key — keeps the message under the 1212-byte Ledger limit):
    ```
    afterglow-registration v1
    genesis: <base58>
    identity: <base58>
    mldsa44-sha256: <hex>
    timestamp: <unix seconds>
    ```
  - `api.rs` (serde, `#[serde(deny_unknown_fields)]`):
    - `RegistrationRequest { message: String, identity_signature: String /*base58 64B*/, mldsa44_public_key: String /*base64*/ }`
    - `AttestationWire { slot: u64, block_id: String, bank_hash: String, signature: String }` with `impl AttestationWire { pub fn new(a: &Attestation, sig: &[u8]) -> Self; pub fn decode(&self) -> Result<(Attestation, Vec<u8>), DecodeError> }`
    - `AttestationBatch { identity: String /*base58*/, attestations: Vec<AttestationWire> }`
    - `AttestationBatchResponse { queued: u32 }`
    - Paths: `pub const PATH_REGISTRATIONS: &str = "/v1/registrations"; pub const PATH_ATTESTATIONS: &str = "/v1/attestations";`

- [ ] **Step 1: Write failing tests**
  - `crypto::tests::sign_verify_roundtrip` — signer from `[7; 32]`, verify true; `public_key().len() == 1312`, signature len `2420`.
  - `crypto::tests::verify_rejects_tampering` — flipping one bit in slot, block_id, bank_hash, genesis, or signature → false each.
  - `crypto::tests::verify_garbage_is_false_not_panic` — empty/short key and signature → false.
  - `crypto::tests::deterministic` — signing twice gives identical bytes.
  - `tests/cross_impl.rs::fips204_agrees` — same seed: `fips204` ml_dsa_44 seed-based keygen yields the same public key bytes; `fips204` verifies our signature with the same context; our `verify_attestation` accepts a `fips204` signature.
  - `keyfile::tests::generate_then_load`, `generate_refuses_existing_path`, `load_rejects_wrong_length` (31 bytes → `WrongLength(31)`), `load_rejects_mode_0644` (→ `InsecurePermissions(0o644)`).
  - `registration::tests::message_text_exact` — assert full string for fixed inputs (genesis `[1;32]`, identity `[2;32]`, key `vec![3;1312]`, timestamp `1766400000`).
  - `registration::tests::parse_roundtrip`, `parse_rejects_key_hash_mismatch`, `parse_rejects_unknown_header`.
  - `registration::tests::identity_signature_verifies` — sign `OffchainMessage::new(0, msg)` with an `ed25519-dalek`/solana `Keypair`; verify true; altered message false.
  - `api::tests::attestation_wire_roundtrip` and `batch_json_shape` (assert `serde_json::to_value` equals a literal `json!({...})` with base58/base64 strings).
- [ ] **Step 2: Run `cargo test -p afterglow-core`** — Expected: FAIL (unresolved items).
- [ ] **Step 3: Implement the four modules per Interfaces.**
- [ ] **Step 4: Run `cargo test -p afterglow-core`** — Expected: PASS, including `cross_impl`.
- [ ] **Step 5: Commit** — `git commit -m "feat(core): ml-dsa signer, key file, registration, api types"`

---

### Task 4: Plugin pairing engine (pure, no I/O)

**Files:**
- Create: `crates/afterglow-plugin/Cargo.toml` (`crate-type = ["cdylib", "rlib"]`), `crates/afterglow-plugin/src/lib.rs`, `crates/afterglow-plugin/src/pairing.rs`
- Test: `crates/afterglow-plugin/src/pairing.rs` tests

**Interfaces:**
- Consumes: `Attestation` (Task 2).
- Produces:
  - `pub enum Event { Footer { slot: u64, bank_id: u64, bank_hash: [u8; 32], cert: Option<(u64, [u8; 32])> }, Rooted { slot: u64, bank_id: u64 } }`
  - `pub enum Outcome { Ready(Attestation), Skipped { slot: u64, block_id: [u8; 32], reason: SkipReason } }`, `pub enum SkipReason { NoRootInTime, RootedBankHasNoFooter }`
  - `pub struct PairingConfig { pub pair_timeout: Duration /*default 30s*/, pub max_tracked_slots: usize /*default 4096*/ }`
  - `pub struct Pairer` with `pub fn new(cfg: PairingConfig) -> Self`, `pub fn on_event(&mut self, ev: Event, now: Instant) -> Vec<Outcome>`, `pub fn on_tick(&mut self, now: Instant) -> Vec<Outcome>`.

Behavior: track footers by `bank_id`; rooted `slot -> bank_id`; pending certs `(slot, block_id) -> first_seen`; `signed: HashSet<(slot, block_id)>`. A cert resolves to `Ready` when its slot has a rooted bank whose footer is known (bank_hash from that footer). Pending certs older than `pair_timeout` → `Skipped(NoRootInTime)`; rooted bank with no footer at timeout → `Skipped(RootedBankHasNoFooter)`. When tracked slots exceed `max_tracked_slots`, evict lowest slots from all maps (but keep `signed` entries ≥ the lowest tracked slot).

- [ ] **Step 1: Write failing tests** (all assert on the exact `Vec<Outcome>`):
  - `root_then_cert_resolves_immediately` — Footer(S=10, bank 1, hash H1), Rooted(10, 1), Footer(S=12, bank 3, cert (10, B)) → `[Ready{slot:10, block_id:B, bank_hash:H1}]`.
  - `cert_then_root_resolves_on_root` — cert first → `[]`; then Rooted → `[Ready ..]`.
  - `duplicate_cert_signed_once` — same cert in two later footers → one `Ready` total.
  - `duplicate_block_uses_rooted_bank` — Footer(10, bank 1, H1), Footer(10, bank 2, H2), Rooted(10, 2), cert(10, B) → `Ready` with `H2`.
  - `no_root_times_out` — cert at t0, `on_tick(t0 + 31s)` → `[Skipped{reason: NoRootInTime}]`; a later Rooted produces nothing.
  - `rooted_without_footer_times_out` — Rooted(10, 1) with no footer, cert → after timeout `Skipped{RootedBankHasNoFooter}`.
  - `eviction_bounds_memory` — 10_000 footers with `max_tracked_slots = 100` → internal map lens ≤ 100 (expose `#[cfg(test)] fn tracked_slots(&self) -> usize`).
- [ ] **Step 2: Run `cargo test -p afterglow-plugin pairing`** — Expected: FAIL.
- [ ] **Step 3: Implement `Pairer`.**
- [ ] **Step 4: Run `cargo test -p afterglow-plugin pairing`** — Expected: PASS.
- [ ] **Step 5: Commit** — `git commit -m "feat(plugin): certificate/root pairing engine"`

---

### Task 5: Plugin sender (batching, retry, bounded queue)

**Files:**
- Create: `crates/afterglow-plugin/src/sender.rs`
- Test: `crates/afterglow-plugin/tests/sender.rs` (uses `mockito`)

**Interfaces:**
- Consumes: `AttestationWire`, `AttestationBatch`, `PATH_ATTESTATIONS` (Task 3).
- Produces:
  - `pub struct SenderConfig { pub aggregator_url: String, pub identity: [u8; 32], pub max_batch: usize /*64*/, pub flush_interval: Duration /*400ms*/, pub max_queued: usize /*10_000*/, pub backoff_min: Duration /*250ms*/, pub backoff_max: Duration /*30s*/, pub request_timeout: Duration /*10s*/ }`
  - `pub struct Sender` with `pub fn spawn(cfg: SenderConfig) -> Sender`, `pub fn submit(&self, w: AttestationWire)` (never blocks; on full queue drops the **oldest** queued item), `pub fn stats(&self) -> SenderStats`, `pub fn shutdown(self, deadline: Duration)`.
  - `#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)] pub struct SenderStats { pub sent: u64, pub dropped_overflow: u64, pub dropped_rejected: u64, pub retries: u64 }`

Behavior: a dedicated thread owns a `VecDeque` (drop-oldest needs a deque, not a bounded channel) fed by an unbounded-length-checked handoff (`Mutex<VecDeque>` + `Condvar`). It sends when `max_batch` is reached or `flush_interval` elapses. 2xx → `sent += n`. 429/5xx/transport error → requeue at front and back off exponentially (doubling, capped). Other 4xx → drop batch, `dropped_rejected += n`, log body. Uses `reqwest::blocking::Client`.

- [ ] **Step 1: Write failing tests**
  - `batches_by_size` — 128 submits, mock expects exactly 2 POSTs to `/v1/attestations` each with 64 items; `stats().sent == 128`.
  - `flushes_partial_batch_on_interval` — 3 submits, one POST with 3 items within 1s.
  - `retries_on_503_then_succeeds` — first response 503, then 200 → `sent == n`, `retries >= 1`, no item lost or duplicated in the successful body.
  - `drops_on_400` — 400 → `dropped_rejected == n`, no retry.
  - `overflow_drops_oldest` — mockito returns 503 for `/v1/attestations`; `max_queued = 10`, `max_batch = 64`; submit slots 0..15, each `submit` returns in < 1 ms; `dropped_overflow == 5`. Then remove the 503 mock and add a 200 mock; assert the slots eventually delivered are exactly 5..15.
  - `shutdown_is_prompt` — server down, `shutdown(Duration::from_secs(5))` returns in < 5.5 s.
- [ ] **Step 2: Run `cargo test -p afterglow-plugin --test sender`** — Expected: FAIL.
- [ ] **Step 3: Implement `Sender`.**
- [ ] **Step 4: Run `cargo test -p afterglow-plugin --test sender`** — Expected: PASS.
- [ ] **Step 5: Commit** — `git commit -m "feat(plugin): batching sender with retry and bounded queue"`

---

### Task 6: Geyser plugin wiring and config

**Files:**
- Create: `crates/afterglow-plugin/src/config.rs`, `crates/afterglow-plugin/src/plugin.rs`
- Modify: `crates/afterglow-plugin/src/lib.rs` (export `_create_plugin`)
- Create: `examples/plugin-config.json`
- Test: `crates/afterglow-plugin/tests/plugin.rs`

**Interfaces:**
- Consumes: `Pairer`, `Event`, `Outcome` (Task 4); `Sender`, `SenderConfig` (Task 5); `AttestationSigner`, `keyfile::load`, `AttestationWire` (Task 3).
- Produces:
  - `config.rs`: `#[derive(Deserialize)] #[serde(deny_unknown_fields)] pub struct PluginConfig { pub libpath: String, pub aggregator_url: String, pub key_file: PathBuf, pub genesis_hash: String /*base58*/, pub identity: String /*base58*/, pub pair_timeout_ms: Option<u64>, pub max_tracked_slots: Option<usize>, pub max_batch: Option<usize>, pub flush_interval_ms: Option<u64>, pub max_queued_attestations: Option<usize>, pub event_channel_capacity: Option<usize> /*default 16_384*/ }` (all `Option` fields `#[serde(default)]`; `None` → the defaults in Tasks 4–5); `pub fn load(path: &Path) -> Result<PluginConfig, GeyserPluginError>`.
  - `plugin.rs`: `pub struct AfterglowPlugin` implementing `GeyserPlugin`: `name() == "afterglow"`; `on_load` parses config, loads key, spawns worker thread (owns `Pairer` + `AttestationSigner`, receives `Event`s with `recv_timeout(1s)` for ticks, logs `Skipped`, submits `Ready` to `Sender`); `on_unload` signals stop, joins worker, `sender.shutdown(5s)`. `block_footer_notifications_enabled() -> true`; account/transaction/entry notifications `false`. `notify_block_footer` maps `ReplicaBlockFooterInfoVersions::V0_0_2` → `Event::Footer` (cert from `block_final_cert`: `(cert.slot, cert.block_id.to_bytes())`); `update_bank_status` with `SlotStatus::Rooted` → `Event::Rooted`; both `try_send`, counting drops. Worker body wrapped in `catch_unwind`, logging on panic.
  - `lib.rs`: `#[unsafe(no_mangle)] pub unsafe extern "C" fn _create_plugin() -> *mut dyn GeyserPlugin`.

- [ ] **Step 1: Write failing tests**
  - `config_rejects_unknown_field` and `config_missing_key_file_errors` (`on_load` returns `Err`, no panic).
  - `config_rejects_insecure_key_file` — key mode 0644 → `on_load` `Err`.
  - `end_to_end_footer_root_cert_posts_signed_attestation` — mockito aggregator; temp key via `keyfile::generate`; call `on_load`, then `notify_block_footer(slot 10, bank 1, hash H)`, `update_bank_status(10, .., Rooted, 1)`, `notify_block_footer(slot 12, cert (10, B))`; assert one POST whose `AttestationBatch.identity` matches config and whose single attestation passes `verify_attestation` with the signer's public key and config genesis.
  - `unload_and_reload` — `on_unload` returns within 6 s with aggregator down; a second `on_load(.., is_reload = true)` succeeds.
  - `callbacks_never_block_when_channel_full` — `event_channel_capacity = 1`; 10_000 `notify_block_footer` calls complete in < 100 ms total, and `AfterglowPlugin::dropped_events()` (pub accessor, `u64`) is > 0.
- [ ] **Step 2: Run `cargo test -p afterglow-plugin --test plugin`** — Expected: FAIL.
- [ ] **Step 3: Implement config, plugin, and `_create_plugin`.**
- [ ] **Step 4: Run `cargo test -p afterglow-plugin`** — Expected: PASS.
- [ ] **Step 5: Run `cargo build -p afterglow-plugin --release` and `nm -gU target/release/libafterglow_plugin.dylib | grep _create_plugin`** — Expected: symbol present.
- [ ] **Step 6: Commit** — `git commit -m "feat(plugin): geyser plugin wiring and config"`

---

### Task 7: Operator CLI and README

**Files:**
- Create: `crates/afterglow-cli/Cargo.toml` (bin `afterglow`), `crates/afterglow-cli/src/main.rs`
- Create: `README.md`
- Test: `crates/afterglow-cli/tests/cli.rs` (`assert_cmd`, `mockito`)

**Interfaces:**
- Consumes: `keyfile`, `AttestationSigner`, `Registration`, `verify_identity_signature`, `RegistrationRequest`, `PATH_REGISTRATIONS` (Task 3).
- Produces subcommands:
  - `afterglow keygen --out <path>` → creates key file, prints base64 public key.
  - `afterglow registration-message --key <path> --identity <base58> --genesis <base58> [--timestamp <secs>]` → prints the exact message (timestamp defaults to now).
  - `afterglow register --key <path> --message-file <path> --signature <base58> --aggregator <url>` → parses message, checks its key hash matches `--key`, verifies the Ed25519 signature locally (refuses to submit if invalid), POSTs `RegistrationRequest`, exits 0 on 2xx and prints the response body; non-2xx → exit 1 with body on stderr.

- [ ] **Step 1: Write failing tests**
  - `keygen_creates_0600_file`.
  - `registration_message_matches_core` — output equals `Registration::to_message()` for the same inputs.
  - `register_rejects_bad_signature_without_network` — mock expects 0 calls; exit code 1.
  - `register_posts_request` — sign the message with a test keypair via `OffchainMessage`; mock expects one POST to `/v1/registrations` with matching JSON; exit 0.
- [ ] **Step 2: Run `cargo test -p afterglow-cli`** — Expected: FAIL.
- [ ] **Step 3: Implement with `clap` derive.**
- [ ] **Step 4: Run `cargo test --workspace`** — Expected: PASS.
- [ ] **Step 5: Write `README.md`**: what Afterglow does; operator flow (keygen → registration-message → `solana sign-offchain-message` → register → add plugin to validator with `--geyser-plugin-config examples/plugin-config.json`); the ABI requirement (same Agave version and rustc as the validator; state the version from Task 1); key file permissions; what "certificate slots only" means for consumers.
- [ ] **Step 6: Commit** — `git commit -m "feat(cli): keygen, registration message, register; README"`
