# Falcon key files as `<hash>.json` Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Add a JSON Falcon-512 key file form named `<base58(sha256(pk))>.json`, holding only the secret key, with a constant-time secret-to-public derivation, while the raw PQClean pair keeps working.

**Architecture:** `afterglow-client` gets a `falcon_key` module: constant-time `public_from_secret`, `public_from_prepared` (public data) and `key_name`. The `sidecar` crate gets a `keyfile` module that detects the form (JSON if the first non-whitespace byte is `[`) and reads/writes files; `FalconKeypair` and every command go through it. CLI: `keygen --dir`, new `pubkey`, `--new-falcon` accepts all forms, `status` prints names.

**Tech Stack:** Rust 1.100.1, `pqcrypto-falcon` 0.4 (test oracle and signing), `solana-falcon512` 0.2.1 (prepared form), `sha2`, `bs58` 0.5, `zeroize` 1.9, `serde_json`, Valgrind memcheck in CI.

**Spec:** `docs/superpowers/specs/2026-12-31-falcon-keypair-json-design.md`

## Global Constraints

- Secret key: 1281 bytes, first byte `0x59`. Public key: 897 bytes, first byte `0x09`. Prepared key: 1024 bytes (512 × u16 LE as stored by the program). q = 12289, n = 512.
- JSON key: array of exactly 1281 integers 0..=255, written compact (no spaces), mode 0600, `create_new`, fsynced. Name: `<base58(sha256(pk))>.json`.
- JSON export: array of the 897 public-key bytes, conventionally `<name>.pub.json`.
- Form detection: first non-whitespace byte `[` means JSON, anything else raw. JSON of length 1281 with `0x59` is a secret key, 897 with `0x09` an export, anything else refused.
- Constant-time in `public_from_secret` (decode, NTT, division, inverse NTT): no branch, index, loop bound, `/` or `%` on secret-derived values. One branch on the validity accumulator after all work. Zeroize f, g and all intermediates.
- Forbidden f/g coefficient: -32 (6-bit). Non-invertible f (zero NTT coefficient) is invalid.
- `keygen` writes only JSON; `--out` is removed.
- Raw key: if `<file>.pub` exists it must equal the derived key (refuse otherwise); if missing, derive.
- A JSON key whose filename is not `<name>.json` loads with a warning; `check` shows a warning line, not a failure.
- No attribution lines in commits.

## Review Focus

1. A JSON key file with a trailing newline or pretty-printed whitespace (hand-edited, or written by another tool): must load. Test in Task 4.
2. `falcon_key` pointing at a `.pub.json` export (operator confusion): `run`/`check` must refuse with a message saying it is a public key, not a secret key. Test in Task 4.
3. `keygen --dir` into a directory that already holds that exact key name (practically impossible, but `create_new` must refuse rather than overwrite) and into a missing directory (clear error). Test in Task 5.
4. `--new-falcon` given a raw key whose `.pub` is missing: must derive from the secret, not fail. Test in Task 4.
5. `status` on a vote whose onchain prepared key is not a valid Falcon key's prepared form: must print the onchain hex hash instead of failing. Test in Task 5.

---

### Task 1: Constant-time `public_from_secret` and `key_name` in `afterglow-client`

**Files:**
- Create: `crates/afterglow-client/src/falcon_key.rs`
- Modify: `crates/afterglow-client/src/lib.rs` (add `pub mod falcon_key;`)
- Modify: `crates/afterglow-client/Cargo.toml` (move `bs58 = "0.5"` to `[dependencies]`; add `zeroize = "1.9"`)

**Interfaces:**
- Produces:
  - `pub const SECRET_LEN: usize = 1281; pub const PUBLIC_LEN: usize = 897;`
  - `pub struct InvalidSecretKey;` (implements `std::error::Error`, `Display` = "not a valid Falcon-512 secret key")
  - `pub fn public_from_secret(sk: &[u8]) -> Result<[u8; PUBLIC_LEN], InvalidSecretKey>`
  - `pub fn key_name(public: &[u8]) -> String` = `bs58::encode(sha256(public)).into_string()`

- [ ] **Step 1: Write the failing tests** (in `falcon_key.rs`, `#[cfg(test)] mod tests`)

```rust
#[test]
fn derives_the_generated_public_key() {
    for _ in 0..100 {
        let (pk, sk) = pqcrypto_falcon::falcon512::keypair();
        assert_eq!(public_from_secret(sk.as_bytes()).unwrap().as_slice(), pk.as_bytes());
    }
}

#[test]
#[ignore = "10k keypairs; CI runs it in release"]
fn derives_the_generated_public_key_10k() { /* same loop, 10_000 */ }

#[test]
fn rejects_malformed_secret_keys() {
    let (_, sk) = pqcrypto_falcon::falcon512::keypair();
    let sk = sk.as_bytes().to_vec();
    assert!(public_from_secret(&sk[..1280]).is_err());              // length
    let mut h = sk.clone(); h[0] = 0x5A; assert!(public_from_secret(&h).is_err()); // header
    let mut m = sk.clone(); set_f_coeff(&mut m, 0, 0b100000);      // -32 in f[0]
    assert!(public_from_secret(&m).is_err());
    let mut z = sk.clone(); zero_f(&mut z);                         // f = 0: not invertible
    assert!(public_from_secret(&z).is_err());
}

#[test]
fn key_name_is_base58_sha256() {
    let pk = [0x09u8; PUBLIC_LEN];
    let want = bs58::encode(sha2::Sha256::digest(pk)).into_string();
    assert_eq!(key_name(&pk), want);
    assert!((43..=44).contains(&want.len()));
}
```

`set_f_coeff`/`zero_f` are test helpers that rewrite the 6-bit packed f field (bytes 1..385, big-endian bit order as in PQClean `trim_i8_encode`).

- [ ] **Step 2: Run to verify they fail**

Run: `cargo test -p afterglow-client falcon_key`
Expected: FAIL to compile (`public_from_secret` not found).

- [ ] **Step 3: Implement `public_from_secret` and `key_name` in `falcon_key.rs`**

A port of PQClean `compute_public` (`pqclean/crypto_sign/falcon-512/clean/vrfy.c`: `mq_conv_small`, `mq_add`, `mq_sub`, `mq_montymul`, `mq_div_12289`, `mq_NTT`, `mq_iNTT`, the `GMb`/`iGMb` tables; `codec.c`: `trim_i8_decode` for f and g at 6 bits, `modq_encode`). Differences from PQClean: the -32 check sets `bad |= (w == 0xFFFFFFE0) as mask` with no early return; the zero-coefficient check accumulates the same way; one `if bad != 0 { return Err }` after the inverse NTT. Use `u32` arithmetic and masks only; keep the tables as `static [u16; 1024]` copied from PQClean. Wrap f, g and the NTT buffer in `zeroize::Zeroizing`. F is not decoded.

- [ ] **Step 4: Run the tests**

Run: `cargo test -p afterglow-client falcon_key && cargo test -p afterglow-client --release falcon_key -- --ignored`
Expected: PASS (including 10k).

- [ ] **Step 5: Commit**

```bash
git add crates/afterglow-client
git commit -m "afterglow-client: constant-time Falcon-512 public key from secret key"
```

### Task 2: `public_from_prepared` (recover the onchain key)

**Files:**
- Modify: `crates/afterglow-client/src/falcon_key.rs`

**Interfaces:**
- Consumes: `PUBLIC_LEN`, `modq_encode` from Task 1.
- Produces: `pub fn public_from_prepared(prepared: &[u8; 1024]) -> Option<[u8; PUBLIC_LEN]>` (`prepared` as `FalconKey::prepared_key` holds it: 512 little-endian u16). `None` if any value ≥ q.

- [ ] **Step 1: Write the failing test**

```rust
#[test]
fn recovers_the_public_key_from_its_prepared_form() {
    for _ in 0..100 {
        let (pk, _) = pqcrypto_falcon::falcon512::keypair();
        let prepared = crate::falcon_key::test_prepare(pk.as_bytes()); // via solana_falcon512 try_prepare_pubkey
        assert_eq!(public_from_prepared(&prepared).unwrap().as_slice(), pk.as_bytes());
    }
    assert!(public_from_prepared(&[0xFF; 1024]).is_none());
}
```

Add the same loop at 10,000 as an `#[ignore]` test, as in Task 1. `test_prepare` uses the same call as `sidecar::signer::prepared_key`.

- [ ] **Step 2: Run to verify it fails**

Run: `cargo test -p afterglow-client recovers_the_public_key`
Expected: FAIL to compile.

- [ ] **Step 3: Implement `public_from_prepared`**

`solana-falcon512` 0.2.1 prepares as `prepared[k] = NTT(h)[k] * N_INV mod q`, with its own NTT convention (`src/ntt.rs`: psi = smallest root with psi^512 = -1 mod q, bit-reversed order); its NTT module is private. Public data, so no constant-time care and speed is irrelevant: undo the `N_INV` scaling, then invert that transform directly (an O(n²) evaluation is fine). The round-trip test pins the convention; if the first attempt fails, compare against PQClean's ordering before changing anything else.

- [ ] **Step 4: Run the tests**

Run: `cargo test -p afterglow-client falcon_key && cargo test -p afterglow-client --release falcon_key -- --ignored`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add crates/afterglow-client/src/falcon_key.rs
git commit -m "afterglow-client: recover a Falcon public key from its prepared form"
```

### Task 3: Constant-time check under Valgrind, in CI

**Files:**
- Create: `crates/afterglow-client/tests/ct_valgrind.rs`
- Modify: `crates/afterglow-client/Cargo.toml` (`[dev-dependencies]` for the harness, if a crate is used)
- Modify: `crates/afterglow-client/src/falcon_key.rs` (a `#[cfg(feature = "ctgrind")]` hook that marks the validity accumulator defined just before its one branch)
- Modify: `.github/workflows/ci.yml` (new job `constant-time`)

**Interfaces:**
- Consumes: `public_from_secret` (Task 1).
- Produces: CI job `constant-time` that fails on any secret-dependent branch or memory index in `public_from_secret`; it also runs the two `--ignored` 10k tests in release.

- [ ] **Step 1: Write the harness test**

`ct_valgrind.rs`: generate a key, mark its 1281 bytes undefined (Valgrind client request `VALGRIND_MAKE_MEM_UNDEFINED`), call `public_from_secret`, mark the result defined, assert it equals the generated public key. Outside Valgrind the client requests are no-ops, so the test also passes under plain `cargo test`.

- [ ] **Step 2: Prove the harness catches a leak**

Temporarily add `if sk[1] & 1 == 1 { std::hint::black_box(0); }` at the top of `public_from_secret`, build, and run:
`valgrind --error-exitcode=1 target/release/deps/ct_valgrind-* --test-threads=1`
Expected: exit 1, "Conditional jump or move depends on uninitialised value(s)". Remove the line.

- [ ] **Step 3: Run it clean**

Run: `cargo test -p afterglow-client --release --features ctgrind --test ct_valgrind --no-run` then the `valgrind --error-exitcode=1 …` command above.
Expected: exit 0, "ERROR SUMMARY: 0 errors".

- [ ] **Step 4: Add the CI job**

`constant-time` on `ubuntu-latest`, same Rust install and cache steps as `test`, `sudo apt-get install -y valgrind`, then the Step 3 commands, then `cargo test -p afterglow-client --release falcon_key -- --ignored`.

- [ ] **Step 5: Commit**

```bash
git add crates/afterglow-client .github/workflows/ci.yml
git commit -m "ci: check the Falcon public key derivation is constant-time under Valgrind"
```

### Task 4: Key file forms in the sidecar (`keyfile` module, loading)

**Files:**
- Create: `sidecar/src/keyfile.rs`
- Modify: `sidecar/src/lib.rs` (`pub mod keyfile;`)
- Modify: `sidecar/src/signer.rs` (`FalconKeypair::load`, `load_public` → `keyfile`; keep `save` as the raw writer for tests, `pub(crate)`)
- Modify: `sidecar/Cargo.toml` (`zeroize = "1.9"`)

**Interfaces:**
- Consumes: `public_from_secret`, `key_name`, `SECRET_LEN`, `PUBLIC_LEN` (Task 1).
- Produces:
  - `pub enum KeyFile { Secret { secret: Zeroizing<Vec<u8>>, public: Vec<u8>, json: bool }, Public(Vec<u8>) }`
  - `pub fn read(path: &Path) -> Result<KeyFile>`: detects the form; raw files read `<file>.pub` if present and require it to equal the derived key, else derive.
  - `pub fn read_public(path: &Path) -> Result<Vec<u8>>`: any form; for a raw key reads only `<file>.pub` when it exists (secret untouched), else derives. Replaces `signer::load_public`.
  - `pub fn write_json_secret(dir: &Path, secret: &[u8], public: &[u8]) -> Result<PathBuf>`: writes `<dir>/<key_name>.json` per Global Constraints, returns the path.
  - `pub fn write_json_public(path: &Path, public: &[u8]) -> Result<()>`.
  - `pub fn name_warning(path: &Path, public: &[u8]) -> Option<String>`: for a JSON secret key whose file name is not `<key_name>.json`, the warning text naming the proper name.
  - `FalconKeypair::load(path)` uses `read`, refuses `KeyFile::Public` with "is a public key export, not a secret key", keeps the sign-and-verify probe, and logs `name_warning` via `tracing::warn!`.

- [ ] **Step 1: Write the failing tests** (`keyfile.rs` tests)

```rust
#[test] fn json_and_raw_forms_of_one_key_agree() // write raw via FalconKeypair::save and JSON via write_json_secret; read both; same public, json flag differs
#[test] fn json_key_with_whitespace_and_newline_loads() // pretty-printed "[\n  89,\n ...]\n"
#[test] fn raw_key_without_pub_derives() // delete <file>.pub; read_public and FalconKeypair::load both succeed with the generated public key
#[test] fn raw_pair_with_mismatched_pub_is_refused() // .pub from another key: read() errs, message contains "do not match"
#[test] fn export_is_refused_as_a_secret_key() // write_json_public then FalconKeypair::load errs with "public key export"
#[test] fn export_is_accepted_by_read_public()
#[test] fn bad_json_is_refused() // 1280 values; a value 256; a string element; 897 values with first byte 0x59
#[test] fn renamed_json_key_loads_with_a_warning() // name_warning is Some and contains the key_name
#[test] fn written_json_key_is_0600_compact_and_named() // mode 0o600, no b' ' in file, file_name == key_name(public) + ".json"
```

- [ ] **Step 2: Run to verify they fail**

Run: `cargo test -p afterglow-sidecar keyfile`
Expected: FAIL to compile.

- [ ] **Step 3: Implement `keyfile.rs` and switch `signer.rs` to it**

Parse JSON with `serde_json::from_slice::<Vec<u16>>` then range-check to u8, so 256 is reported as "value out of range" rather than a serde error. Update `signer.rs`'s module doc to describe both forms.

- [ ] **Step 4: Run the sidecar tests**

Run: `cargo test -p afterglow-sidecar`
Expected: PASS (existing tests still use raw keys through `save`).

- [ ] **Step 5: Commit**

```bash
git add sidecar
git commit -m "sidecar: read Falcon keys as <hash>.json or the PQClean pair"
```

### Task 5: CLI, `check` and `status`

**Files:**
- Modify: `sidecar/src/cli.rs` (`Keygen { dir: PathBuf }`; new `Pubkey { file: PathBuf, #[arg(long)] out: Option<PathBuf> }`; `--new-falcon` help text: "A key file, a .pub.json export, or a PQClean key (only its .pub is read)")
- Modify: `sidecar/src/commands.rs` (`keygen`, new `pubkey`, `rotate`/`request_reregister`/`finish_reregister` use `keyfile::read_public`, `status`)
- Modify: `sidecar/src/check.rs` ("key files" line and its fix hint; warning line for a misnamed JSON key)
- Test: existing test modules in `commands.rs` and `check.rs`

**Interfaces:**
- Consumes: `keyfile::{read, read_public, write_json_secret, write_json_public, name_warning}` (Task 4); `key_name`, `public_from_prepared` (Tasks 1-2).
- Produces:
  - `pub fn keygen(dir: &Path) -> Result<PathBuf>`: prints the path alone on stdout.
  - `pub fn pubkey(file: &Path, out: Option<&Path>) -> Result<String>`: returns (and the CLI prints) the name; writes the export when `out` is given.
  - `status` lines: `falcon key: <name>`; mismatch: `DIFFERS from the loaded key (onchain <name>)`, or `(onchain sha256 <hex of prepared>)` when `public_from_prepared` returns `None`.

- [ ] **Step 1: Write the failing tests**

```rust
#[test] fn keygen_writes_a_named_json_key_and_prints_its_path() // returned path == dir/<key_name>.json, file loads
#[test] fn keygen_into_a_missing_dir_fails_clearly() // error mentions the dir
#[test] fn keygen_never_overwrites() // pre-create dir/<name>.json is impractical: test write_json_secret twice with the same key errs "refusing to overwrite"
#[test] fn pubkey_prints_the_same_name_for_every_form() // JSON key, its export, raw pair, raw without .pub -> same String
#[test] fn pubkey_out_writes_an_export_new_falcon_accepts() // rotate test path: export as --new-falcon, posted new_falcon_pubkey == public
#[tokio::test] async fn status_prints_key_names() // loaded name; onchain mismatch shows onchain key's name
#[tokio::test] async fn status_falls_back_to_hex_for_an_unrecoverable_onchain_key() // prepared [0xFF;1024]
#[test] fn check_warns_on_a_misnamed_json_key() // new Outcome::Warn(String), printed as `warn`, does not make the report fail
```

Update existing assertions that expect the old `status` hex line or the `keygen --out` hint.

- [ ] **Step 2: Run to verify they fail**

Run: `cargo test -p afterglow-sidecar`
Expected: new tests FAIL.

- [ ] **Step 3: Implement the commands and CLI changes**

`check`'s fix hint becomes `make one with \`{binary} keygen --dir {dir}\` and set falcon_key to the path it prints`. Both binaries (`agave`, `firedancer`) pick the commands up through the shared `KeyCommand`; check `agave/src/main.rs` and `firedancer/src/main.rs` compile without change, else adapt their dispatch.

- [ ] **Step 4: Run everything**

Run: `cargo test --workspace --locked && cargo clippy -p afterglow-agave --all-targets --locked -- -D warnings && cargo clippy -p afterglow-firedancer --all-targets --locked -- -D warnings`
Expected: PASS, no warnings.

- [ ] **Step 5: Commit**

```bash
git add sidecar agave firedancer
git commit -m "sidecar: keygen --dir, pubkey, and key names in status"
```

### Task 6: Docs, packaging and scripts

**Files:**
- Modify: `README.md` (operator guide install steps, key commands, BLS recovery, `status` example, "key file format" mentions)
- Modify: `packaging/config/agave.toml.example`, `packaging/config/firedancer.toml.example` (`falcon_key = "/var/lib/afterglow/<name>.json"` with a comment that `keygen` prints it)
- Modify: `scripts/install.sh` (next steps: `keygen --dir /var/lib/afterglow`, then set `falcon_key` to the printed path; register uses that path)
- Modify: `docs/ops/runbooks.md`
- Modify: `scripts/e2e-local.sh`, `scripts/cluster/run.py`, `scripts/fd/cluster.sh` (capture the path `keygen --dir` prints; use it for `--falcon` and `falcon_key`)

**Interfaces:**
- Consumes: CLI from Task 5.

- [ ] **Step 1: Update the files**

Mention once in the README that the PQClean pair still works and that the JSON form must be run as the service user (spec 5.5).

- [ ] **Step 2: Verify the scripts and installer**

Run: `bash -n scripts/install.sh scripts/e2e-local.sh scripts/fd/cluster.sh && python3 -m py_compile scripts/cluster/run.py && scripts/install.sh agave --dry-run | grep -- "keygen --dir"`
Expected: no syntax errors; the dry run prints the new keygen step.

- [ ] **Step 3: Run the local end-to-end script if the environment allows** (`scripts/e2e-local.sh`, needs the Alpenglow test validator). Expected: registers and finalizes as before. If it cannot run here, say so in the PR.

- [ ] **Step 4: Commit**

```bash
git add README.md packaging scripts docs/ops/runbooks.md
git commit -m "docs, scripts: Falcon keys as <hash>.json"
```
