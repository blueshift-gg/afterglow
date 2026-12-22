# Ingest Authentication and Flood Protection Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Make `POST /v1/attestations` cheap to refuse for anyone who is not the registered validator, so junk can no longer buy ML-DSA verification time.

**Architecture:** Each validator gets an API token derived from its ML-DSA seed. The SHA-256 of that token goes into the registration message, which the validator identity signs, so the identity authorizes the token and nothing new has to be stored or exchanged. The plugin sends the token as a bearer header. The aggregator checks it before any per-item work, then skips verification for messages it already holds, caps each validator at two distinct messages per slot, and answers 503 instead of queueing without limit when verification is saturated.

**Tech Stack:** Rust; existing crates only (sha2, hex, axum, sqlx, tokio, reqwest). No new dependencies.

**Spec:** `docs/superpowers/specs/2026-12-22-afterglow-design.md` (Registration, Aggregator behavior). This plan amends the spec; Task 4 writes the amendment into it.

## Why this design (decided in conversation, 2026-12-23)

- Today any client can claim any identity, and the only way to tell is a full ML-DSA verification, so junk costs the aggregator CPU without costing the attacker anything.
- "One write per certificate per validator" alone doesn't fix that: junk is never stored, so slots without a real write stay open to junk forever.
- What fixes it is a cheap sender check before any ML-DSA work. A bearer token is the cheapest.
- **Why the token is derived from the seed:** the plugin and the CLI already hold the seed, so operators get no new secret to manage, and rotating the key rotates the token.
- **Why it's bound through the signed registration message:** the registration request is public (the registry API serves it), so a token handed out by the registration endpoint could be claimed by anyone replaying it.

## Global Constraints

- **Token:**
  - `api_token = SHA-256("afterglow-api-token" ‖ 0x01 ‖ seed)`, where `seed` is the 32-byte ML-DSA key-file seed.
  - `api_token_sha256 = SHA-256(api_token)`.
- **Header:** `Authorization: Bearer <lowercase hex of api_token>`, 64 hex chars.
- **Registration message:** the header line becomes `afterglow-registration v2`, and a sixth line `api-token-sha256: <lowercase hex>` follows the `mldsa44-sha256` line. Exact text:
  `afterglow-registration v2\ngenesis: <b58>\nidentity: <b58>\nmldsa44-sha256: <hex>\napi-token-sha256: <hex>\ntimestamp: <u64>`
  No trailing newline. Canonical-encoding rejection stays. v1 is no longer accepted (nothing is deployed).
- **Ingest order:**
  1. `bad_json`, `empty_batch`, `batch_too_large`
  2. `unregistered` (403)
  3. `unauthorized` (401), when the header is missing, malformed, or doesn't match the identity's *current* registration
  4. `not_ready` (503)
  5. `rate_limited` (429)
  6. per-item checks
- **Per-validator storage rule:** for each (slot, identity), keep at most one row per (block_id, bank_hash) and at most 2 distinct (block_id, bank_hash) messages.
- **Rate limit:** charge every item that reaches ML-DSA verification, whether it passes or fails. Items skipped as duplicates cost nothing. The `has_tokens` pre-check stays.
- **Verification wait:** wait at most `verify_wait_ms` (default 1000; must be > 0) for a permit, then answer 503 `busy`.
- **Error body shape is unchanged:** `ErrorBody { error, message }`. New codes: `unauthorized`, `busy`. New per-item reason: `too_many_messages`.
- **Logging:** never log or `Debug`-print the token. `ApiToken`'s Debug prints `ApiToken(..)`.
- **Git:** commits end with `Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>`. Work on `feat/ingest-auth` off `master`.
- **Tests:** run with `scripts/dev-postgres.sh start` and `DATABASE_URL=$(scripts/dev-postgres.sh url)`. All tests stay green: `cargo test --workspace`.

## Review Focus

1. **Key rotation:** after a validator re-registers, its old token must get 401 and its new token must work immediately, with no restart. The aggregator compares against the current registration only. Test in Task 2.
2. **Plugin restart or retry after a timeout:** the same batch is resent. Already-stored items must not be verified again or charged again, and they still count in `queued`. Test in Task 3.
3. **Equivocation evidence:** a second, different message from the same validator for a slot must still be stored, so the worker sees the equivocation. Test in Task 3.
4. **Aggregator restart:** `KeyCache::load` must rebuild token hashes from the stored registrations. A restart must not lock every validator out. Test in Task 2.
5. **Token never shows in plugin logs:** `SenderConfig` derives Debug. Test in Task 4 asserts that `format!("{:?}", cfg)` doesn't contain the hex token.

---

### Task 1: Core: API token and v2 registration message

**Files:**
- Create: `crates/afterglow-core/src/token.rs`
- Modify:
  - `crates/afterglow-core/src/lib.rs` (add `pub mod token;`)
  - `crates/afterglow-core/src/registration.rs`
  - `crates/afterglow-cli/src/main.rs`
- Update every `Registration { .. }` literal:
  - `crates/afterglow-core/src/registry.rs`
  - `crates/afterglow-core/tests/bundle_verify.rs`
  - `crates/afterglow-cli/tests/cli.rs`
  - `crates/afterglow-aggregator/tests/{common/mod.rs,e2e.rs,registrations.rs}`
- Regenerate all three files in `crates/afterglow-cli/tests/fixtures/solana_cli_*`

**Interfaces:**
- Produces:
  - `afterglow_core::token::ApiToken` (Copy, PartialEq, redacting Debug), with:
    - `ApiToken::from_seed(seed: &[u8; 32]) -> ApiToken`
    - `ApiToken::sha256(&self) -> [u8; 32]`
    - `ApiToken::bearer(&self) -> String` (`"Bearer " + hex`)
  - `afterglow_core::token::parse_bearer(header: &str) -> Option<[u8; 32]>`: accepts exactly `Bearer ` plus 64 lowercase hex chars; returns the raw token bytes.
  - `afterglow_core::token::token_sha256(token: &[u8; 32]) -> [u8; 32]`
  - `Registration` gains the field `pub api_token_sha256: [u8; 32]`. `parse(message, pk)` fills it from the message.

- [ ] **Step 1: Write failing tests in `token.rs`**

```rust
#[test]
fn token_derivation_is_domain_separated_and_stable() {
    let t = ApiToken::from_seed(&[7u8; 32]);
    let mut h = Sha256::new();
    h.update(b"afterglow-api-token");
    h.update([0x01]);
    h.update([7u8; 32]);
    let expected: [u8; 32] = h.finalize().into();
    assert_eq!(t.bearer(), format!("Bearer {}", hex::encode(expected)));
    assert_eq!(t.sha256(), <[u8; 32]>::from(Sha256::digest(expected)));
    assert_ne!(ApiToken::from_seed(&[8u8; 32]), t);
}

#[test]
fn debug_does_not_leak() {
    let t = ApiToken::from_seed(&[7u8; 32]);
    let hex_tok = t.bearer().trim_start_matches("Bearer ").to_string();
    assert!(!format!("{t:?}").contains(&hex_tok));
}

#[test]
fn parse_bearer_strict() {
    let t = ApiToken::from_seed(&[7u8; 32]);
    let raw = parse_bearer(&t.bearer()).unwrap();
    assert_eq!(token_sha256(&raw), t.sha256());
    for bad in ["", "Bearer", "Bearer ", "bearer 00", "Basic abc",
                &t.bearer().to_uppercase().replace("BEARER", "Bearer"), // uppercase hex
                &format!("{} ", t.bearer()), &t.bearer()[..70]] {
        assert!(parse_bearer(bad).is_none(), "{bad:?}");
    }
}
```

- [ ] **Step 2: Update the `registration.rs` tests**
  - `message_text_exact` expects the v2 text from Global Constraints, with `api_token_sha256: [4; 32]` (hex) in `reg()`.
  - Add a test that the v1 text is rejected as `Malformed("unknown header")`.
  - Add a test that a message with the hex uppercased on the `api-token-sha256` line is rejected as non-canonical.
- [ ] **Step 3: Run `cargo test -p afterglow-core`.** Expected: compile failure or FAIL.
- [ ] **Step 4: Implement `token.rs` and the registration changes.**
  - In `parse`, the line pattern becomes 6 lines.
  - The `api-token-sha256` value is parsed as 32 bytes of hex. Canonical form is enforced by the existing `to_message() != message` check.
  - Update every `Registration { .. }` literal in the listed files. Tests that later authenticate should use `ApiToken::from_seed(&seed).sha256()` of the same seed as the ML-DSA key. Elsewhere `[0; 32]` is fine.
- [ ] **Step 5: CLI `registration-message`.** It already loads the key file, so set `api_token_sha256: ApiToken::from_seed(&seed).sha256()`. No new flag. Change `public_key(key)` so both the seed and the public key come from one load.
  - Update `crates/afterglow-cli/tests/cli.rs`: the printed message contains `api-token-sha256: ` plus the expected hex for the test key file.
- [ ] **Step 6: Regenerate the Solana CLI fixture.**
  - Create a throwaway identity: `solana-keygen new --no-bip39-passphrase -o <scratch>/id.json`.
  - Write a v2 message into `solana_cli_message.txt`, keeping the same genesis and the same mldsa44 hash. Use the token hash of seed `[0x11; 32]`, or any fixed value, and timestamp `1766400000`.
  - Sign it: `solana sign-offchain-message -k <scratch>/id.json "$(cat solana_cli_message.txt)"`. The signature goes in `solana_cli_signature.txt`, and `solana-keygen pubkey <scratch>/id.json` goes in `solana_cli_identity.txt`.
  - Update the doc comment on `real_solana_cli_signature_verifies` with the solana-cli version used.
  - If the test also parses the message against a public key, keep that consistent. Don't commit `id.json`.
- [ ] **Step 7: Run `cargo test --workspace`.** Expected: all PASS. Aggregator tests use the DB; start it first.
- [ ] **Step 8: Commit** `feat(core): API token derived from the ML-DSA seed; registration message v2 binds its hash`

---

### Task 2: Aggregator: bearer-token check on ingest

**Files:**
- Modify:
  - `crates/afterglow-aggregator/src/state.rs` (`CurrentKey`, `KeyCache::{load, insert}`)
  - `crates/afterglow-aggregator/src/registrations.rs`
  - `crates/afterglow-aggregator/src/ingest.rs`
  - `crates/afterglow-aggregator/src/worker.rs` (if it calls `insert`)
- Test:
  - `crates/afterglow-aggregator/tests/ingest.rs`
  - `crates/afterglow-aggregator/tests/common/mod.rs`
  - `state.rs` unit test

**Interfaces:**
- Consumes: `token::{parse_bearer, token_sha256, ApiToken}` and `Registration::api_token_sha256` (Task 1).
- Produces:
  - `CurrentKey { registration_id, public_key, api_token_sha256: [u8; 32] }`
  - `KeyCache::insert(identity, registration_id, public_key, api_token_sha256: [u8; 32])`
  - The ingest handler takes `headers: HeaderMap` and needs the bearer header.
  - Test helpers: `post_batch` in `tests/ingest.rs` and `common` send `ApiToken::from_seed(&seed).bearer()` for the item's identity. Add `post_batch_with_auth(st, batch, Option<&str>)` for the negative tests.

- [ ] **Step 1: Write failing tests in `tests/ingest.rs`**
  - `missing_token_is_401_without_rows`: no header → 401, code `unauthorized`, `rows(db) == 0`.
  - `wrong_token_is_401`: another seed's bearer → 401. Malformed header `Bearer xyz` → 401.
  - `unregistered_still_403_before_auth`: unregistered identity, no header → 403 `unregistered`.
  - `rotated_key_old_token_401_new_token_202`:
    - Register seed A, then insert a newer registration with seed B through `KeyCache::insert` and the DB, as the existing rotation tests do.
    - A's bearer gets 401; B's bearer with B-signed items gets 202.
  - `junk_with_valid_token_is_charged`:
    - Replaces `junk_under_victim_identity_does_not_consume_budget`.
    - Set burst = 2 × `max_batch`.
    - Send two full batches of junk with a valid token. Both get 202, with every item `bad_signature`.
    - A third valid batch gets 429 `rate_limited`.
  - Keep `replay_of_stored_signature_costs_nothing` passing; Task 3 supplies its mechanism, so mark it `#[ignore]` with a TODO until Task 3 if it breaks.
  - In the `state.rs` unit test, `KeyCache::load` returns `api_token_sha256` equal to the hash from the stored message.
- [ ] **Step 2: Run `cargo test -p afterglow-aggregator --test ingest`.** Expected: FAIL.
- [ ] **Step 3: Implement.**
  - `registrations.rs` passes `reg.api_token_sha256` to `insert`.
  - `KeyCache::load` also selects `message` and runs `registration::parse(&message, pk)` to recover the hash. A row that fails to parse is a startup error naming the registration id.
  - In `ingest`, after the `unregistered` check: `parse_bearer(header)` then `token_sha256(&raw) == key.api_token_sha256`, else `ApiError::new(StatusCode::UNAUTHORIZED, "unauthorized", "missing or invalid API token")` and a `rejected_total{reason="unauthorized"}` increment.
  - Plain `==` on the hashes is fine: an attacker learns nothing about the token from timing on its hash.
  - Charging moves from `charge(stored)` to `charge(items_verified)` right after verification. Update the module doc comment to match.
- [ ] **Step 4: Run `cargo test -p afterglow-aggregator`.** Expected: all PASS, except any test marked `#[ignore]` above.
- [ ] **Step 5: Commit** `feat(aggregator): require the validator's API token on ingest; charge verified items`

---

### Task 3: Aggregator: dedupe before verification, two-message cap, bounded wait

**Files:**
- Modify:
  - `crates/afterglow-aggregator/src/ingest.rs`
  - `crates/afterglow-aggregator/src/config.rs` (`verify_wait_ms: u64`, default 1000, > 0)
  - `examples/aggregator.toml`
  - the test `config()` helpers in `tests/common/mod.rs`, `tests/ingest.rs` and `tests/registrations.rs`
- Test: `crates/afterglow-aggregator/tests/ingest.rs`

**Interfaces:**
- Consumes: Task 2's authenticated ingest.
- Produces: `Config::verify_wait_ms`.

- [ ] **Step 1: Write failing tests**
  - `resent_batch_skips_verification_and_charge`:
    - Burst = `max_batch`. Post a full valid batch: 202, `queued == max_batch`.
    - Post it again: 202, `queued == max_batch`, `rejected` empty, still 1× rows. It is not 429; that proves it wasn't charged.
    - Un-ignore `replay_of_stored_signature_costs_nothing` and make it pass.
  - `second_message_kept_third_refused`:
    - For one slot, post item for MSG_A, then MSG_B (both valid): both are stored.
    - Then post MSG_C: rejected `too_many_messages`, not stored.
    - Then re-post MSG_A: counted in `queued`, no new row.
  - `in_batch_cap`:
    - One batch with MSG_A, MSG_B, MSG_C for the same slot gives indices 0 and 1 queued and index 2 `too_many_messages`.
    - The same item twice in one batch gives one row and both counted queued.
  - `saturated_verifier_is_503_busy`:
    - Build state with `verify_wait_ms = 50`.
    - Take every permit with `st.verify_permits.clone().acquire_many_owned(n)` (n = available permits) and hold them.
    - Post a valid batch: 503, code `busy`, no rows.
  - `config.rs` unit test: `verify_wait_ms = 0` fails validation.
- [ ] **Step 2: Run the tests.** Expected: FAIL.
- [ ] **Step 3: Implement the pre-verification filter in `ingest.rs`, between the stake pass and the verification pass.**
  - Compute each survivor's `sig_sha256` once and reuse it at insert.
  - Load existing messages with one query:
    ```sql
    SELECT slot, block_id, bank_hash FROM attestations
    WHERE identity = $1 AND slot = ANY($2) GROUP BY slot, block_id, bank_hash
    ```
    It is served by the `(slot, identity, …)` unique index.
  - Walk items in batch order, keeping a per-slot set seeded from that query.
    - If the item's (block_id, bank_hash) is already in the set and was stored before this request, it is a duplicate. It counts in `queued`, with no verification, no charge and no insert.
    - If it was added earlier in this batch, it is also a duplicate, but its `queued` status follows that earlier item.
    - If it's not in the set and the set already holds 2, reject `too_many_messages`.
    - Otherwise add it to the set and send it to verification.
  - **Ruling:** an earlier in-batch item for the same message that later fails verification still claims the slot in the set, so the duplicate is counted `queued` and nothing for it is stored. This is acceptable because it is the validator's own malformed batch and costs only that validator.
  - Simpler, also acceptable: report same-batch duplicates with the outcome of their first occurrence.
  - Concurrent requests for the same identity can each pass the filter, and the existing unique constraint still dedupes identical signatures. Note this in a code comment; it costs only the authenticated validator's own budget.
  - Permit: replace `acquire_owned().await` with
    `tokio::time::timeout(Duration::from_millis(verify_wait_ms), sem.acquire_owned())`.
    On elapse, return `ApiError::new(SERVICE_UNAVAILABLE, "busy", "verification capacity exhausted; retry")` and a `rejected_total{reason="busy"}` increment of `n`.
- [ ] **Step 4: Run `cargo test -p afterglow-aggregator`.** Expected: all PASS with nothing ignored.
- [ ] **Step 5: Commit** `feat(aggregator): skip verification for stored messages, cap two messages per slot, bounded verify wait`

---

### Task 4: Plugin sends the token; docs

**Files:**
- Modify:
  - `crates/afterglow-plugin/src/sender.rs` (`SenderConfig.api_token: ApiToken`; `post` adds `authorization`)
  - `crates/afterglow-plugin/src/plugin.rs` (derive the token from the seed in `on_load` and pass it to `sender_config`)
  - `README.md`
  - `docs/superpowers/specs/2026-12-22-afterglow-design.md`
- Test: `crates/afterglow-plugin/tests/` (whichever file mocks the aggregator with mockito) and `sender.rs` unit tests

**Interfaces:**
- Consumes: `ApiToken` (Task 1).
- Produces: `SenderConfig::new(aggregator_url, identity, api_token: ApiToken)`.

- [ ] **Step 1: Write failing tests**
  - Mockito sender test: the mock requires `Authorization` to equal `ApiToken::from_seed(&seed).bearer()` (`.match_header`). A batch submits and gets delivered.
  - `sender_config_debug_hides_token`: `format!("{:?}", SenderConfig::new(..))` doesn't contain the token's hex.
  - A 401 from the mock is dropped and not retried. This is the existing 4xx behaviour; assert `dropped_rejected == 1`.
- [ ] **Step 2: Run `cargo test -p afterglow-plugin`.** Expected: FAIL.
- [ ] **Step 3: Implement.** On 401, the sender's error log says the token doesn't match the current registration, and the operator should re-register with this key file.
- [ ] **Step 4: Update the docs.**
  - README API section: the `Authorization` header, the new codes `unauthorized` (401) and `busy` (503), the `too_many_messages` reason, `verify_wait_ms`, and the registration message v2 example.
  - README "Before mainnet": remove the ingest flood item.
  - Spec Registration section: the token line, and why it is bound by the identity signature.
  - Spec Aggregator behavior section: the ingest order, the storage rule and the 503.
- [ ] **Step 5: Run `cargo test --workspace` and `cargo clippy --workspace --all-targets -- -D warnings`.** Expected: PASS and clean.
- [ ] **Step 6: Commit** `feat(plugin): send the API token; docs for ingest auth`
