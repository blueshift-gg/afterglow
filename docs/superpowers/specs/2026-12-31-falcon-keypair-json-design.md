# Falcon key files as `<hash>.json`: design

Status: draft for review.

## 1. Intent

Operators keep Solana keys as JSON byte arrays, often in files named after
the key (`id.json`, `<pubkey>.json`). Today the sidecar's Falcon-512 key
is two raw PQClean files, `falcon.key` (secret, 1281 B) and
`falcon.key.pub` (public, 897 B), which fits none of that. This change
adds a second key file form in the Solana style: one JSON file, named
after the key, holding only the secret key, with the public key worked
out from it so the two can never disagree. The old form keeps working;
every command tells the two apart by whether the file is JSON. The
sidecar binaries' CLI gets a command that does the same derivation, so an
operator can name or identify any key file, and `status` shows that same
name for the local and the onchain key.

## 2. Goals, non-goals, anti-goals

Goals:

- New key file form: a JSON array of the 1281 secret-key bytes. Any
  filename works; `keygen`'s default name is
  `<base58(sha256(public key))>.json`, as `solana-keygen grind` names
  files after the key. `keygen` writes only this form.
- The old form (`<file>` raw secret key plus `<file>.pub`) keeps working
  everywhere a key file is accepted, with no conversion step.
- For a JSON key, the public key is computed from the secret key.
- One identity for a key everywhere an operator sees it: the base58 name,
  printed by `pubkey` and by `status` for both the loaded and the onchain
  key.
- A CLI command prints any key file's name and can export its public half
  alone.
- The derivation is constant-time with respect to the secret key.

Non-goals:

- Vanity names (`keygen --prefix`). Possible later now that the name is
  visible; not in this change.
- A command to convert old keys to JSON. Old keys keep working; a key
  moves to JSON when it is rotated to a new one.
- Changing how signing works (still `pqcrypto-falcon`), the onchain
  program, the coordinator or the API.
- Hardening the rest of the secret-key path (6.4).

Anti-goals (a failure even if it works):

- A derivation that leaks the secret key through timing.
- A derivation that is subtly wrong, so a key file's name or public key
  does not match what signs: the loader must make that impossible to
  miss (5.3).
- Breaking a running sidecar on upgrade.

## 3. Constraints

- A filename cannot hold the public key: 897 bytes is about 1225 base58
  characters; the limit is 255. The name is therefore the base58 of
  `sha256(public key)` (43 or 44 characters). That hash is what the BLS
  key signs in `register` and re-registration messages
  (`program/src/registry.rs`, `bls::sha256(&[falcon_pk])`) and what a
  pending re-registration stores (`pending_key_hash`). The `FalconKey`
  account itself stores the key only in its 1024-byte prepared form
  (`prepared_key`), so showing the onchain key's name means recovering
  the public key from that form (5.6).
- `pqcrypto-falcon` 0.4 has no secret-to-public function.
- `fn-dsa` 0.4 cannot read PQClean secret keys: its encoding is 1345
  bytes for Falcon-512 (64 more than PQClean's), and `decode` checks the
  length. Checked by experiment.
- `rotate`, `request-reregister` and `finish-reregister` today read only
  `new.key.pub` for the new key, so the new secret never has to be on
  the host that holds the voter key. That property must survive.
- The slot record (`<vote>.slot`), its lock and kept posts live beside
  the key file and are per vote, not per key.

## 4. Approaches

- **A. Port PQClean's `compute_public` to Rust (picked).** About 100
  lines in `afterglow-client`: decode f and g, NTT mod 12289, pointwise
  division, inverse NTT, encode h. No unsafe, no new dependency. Its
  correctness is pinned by byte-for-byte comparison with `pqcrypto-falcon`
  keygen (7.1), and its constant-time property is checked mechanically
  (7.2). Picked because the tests settle both questions and nothing
  outside the repo can change under it.
- **B. FFI to PQClean's internal C functions.** `pqcrypto-falcon`'s static
  library exports `PQCLEAN_FALCON512_CLEAN_compute_public`,
  `..._trim_i8_decode` and `..._modq_encode` (checked with `nm`). About
  30 lines of unsafe Rust over the reference code. Rejected: those
  symbols are not the crate's API and can be renamed or hidden by any
  update.
- **C. `fn-dsa`'s `to_verifying_key`.** Rejected: incompatible encoding
  (section 3).
- **D. Store secret and public key together (2178 bytes), like Solana's
  64-byte keypair.** Rejected by Dean: the file should hold the secret
  key and the public key should be derived.

## 5. Design

### 5.1 File forms and how they are told apart

- **JSON key (new):** a JSON array of exactly 1281 integers in 0..=255,
  the PQClean Falcon-512 secret key encoding unchanged (first byte
  `0x59`). Written compact, no spaces (`[89,3,250,...]`), like
  `solana-keygen`. Any name; `keygen` defaults to
  `<base58(sha256(pk))>.json`, `pk` the 897-byte PQClean public key
  (first byte `0x09`) derived from it. Written with
  mode 0600 and `create_new` (never overwrites), fsynced, as
  `FalconKeypair::save` does today.
- **JSON public-key export (new):** a JSON array of the 897 public-key
  bytes, written by `pubkey --out` (5.4), conventionally
  `<name>.pub.json`. No secret.
- **Raw key (old):** `<file>` holds the 1281 raw secret-key bytes,
  `<file>.pub` the 897 raw public-key bytes. Any name.

Detection: a file whose first non-whitespace byte is `[` is JSON;
anything else is raw. (A raw secret key starts with `0x59`, never `[`.)
A JSON file is then a secret key or an export by its length (1281 or
897) and first byte (`0x59` or `0x09`); anything else is refused.

### 5.2 Derivation (`afterglow-client`)

`public_from_secret(sk: &[u8]) -> Result<[u8; 897]>`, a port of PQClean
`compute_public` plus the decode/encode around it:

1. Check length 1281 and header `0x59` (public facts, may branch).
2. Decode f and g (512 coefficients each, 6 bits, signed) with the
   `trim_i8_decode` rules. The value -32 (-2^5, forbidden) marks an
   invalid key: record it in an accumulator, do not branch. (PQClean's
   own decoder returns early here, a branch on the secret; the port must
   not copy that.)
3. Map to 0..q-1 (`mq_conv_small`), NTT both, divide pointwise
   (`mq_div_12289`, the fixed addition chain for q-2), inverse NTT. A zero
   NTT coefficient of f (f not invertible) is recorded in the accumulator.
4. After all work, one branch on the accumulator: invalid key is an
   error. This reveals only "not a valid key", never which coefficient.
5. Encode h with `modq_encode` (14 bits per coefficient, header `0x09`).
   h is public; encoding needs no constant-time care.
6. Zeroize f, g and every intermediate buffer before returning
   (`zeroize`, already in Cargo.lock).

Constant-time rules for steps 2-4, matching PQClean's own idioms: no
branch, array index, loop bound, division or `%` that depends on a
secret-derived value; reductions by masks (`q & -(x >> 31)`) and
Montgomery multiplication; twiddle tables indexed only by loop counters.

The F part of the secret key is not read (not needed for h).

### 5.3 Loading a secret key (`FalconKeypair::load`)

- JSON key: parse, derive the public key (5.2).
- Raw key: read `<file>`. If `<file>.pub` exists, read it as today; if
  it is missing, derive the public key from the secret instead. When
  both exist, also derive and require the derived key to equal
  `<file>.pub` (refuse otherwise): this catches a mismatched pair and
  exercises the derivation on every old key.
- Either way, keep today's sign-and-verify probe with the final public
  key: a wrong derivation can never reach signing.
- The filename is never checked, for either form.

### 5.4 CLI (both binaries, shared `sidecar` crate)

- `keygen [--out <path>]`: writes a JSON key. If `<path>` is a
  directory, or `--out` is omitted (the current directory), the file is
  `<path>/<name>.json`; otherwise it is `<path>` exactly. Prints the path
  written on stdout (one line, so scripts can capture it). New keys are
  always JSON; `--out` no longer writes the raw pair (Dean: no other
  users yet, breaking existing scripts does not matter).
- `pubkey <file>`: prints the key's name (base58 of the sha256 of the
  public key). Accepts a JSON key, a JSON export, or a raw key (reads
  `<file>.pub` if present, else derives). `pubkey <file> --out <path>`
  also writes the JSON public-key export.
- `--falcon` (register, rotate, key actions): any secret key form.
- `--new-falcon` (rotate, request-reregister, finish-reregister): a JSON
  key (derived), a JSON export, or a raw key, of which only `<file>.pub`
  is read, as today. The export keeps the new secret off the voter-key
  host.

### 5.5 Who reads the secret key

`run`, `check`, `status` and `pubkey` on a JSON key read the secret file,
since no separate public file exists. They already run as the service
user (`sudo -u afterglow …`) in the README and runbooks; that becomes a
documented requirement, rather than adding a public-key config field
(Claude's call, 9). Raw keys with a `.pub` behave as today.

### 5.6 `status`

- `falcon key:` prints the loaded key's name (base58) in place of today's
  hex sha256 of the prepared form.
- `onchain key:` compares the onchain prepared key with the loaded key's
  prepared form, as today, and on a mismatch prints the onchain key's
  name. To get it, recover the onchain public key from `prepared_key`:
  undo the preparation in `solana-falcon512` 0.2.1 (forward NTT scaled by
  N_INV mod q) with an inverse NTT, encode with `modq_encode`, hash. This
  is public data: no constant-time care. It reuses the NTT from 5.2 if
  the representations match; if not, it has its own small inverse.
- The README's `status` example and the runbooks are updated. Hex values
  printed before this change stop matching (only the devnet key, from
  2026-12-31).

### 5.7 Everything else that names key files

`README.md` (operator guide, key commands, BLS recovery, `status`),
`packaging/config/*.toml.example`, `scripts/install.sh` next steps
(`keygen --out /var/lib/afterglow`, then put the printed path in
`falcon_key`),
`docs/ops/runbooks.md`, the `agave` and `firedancer` config docs, and
the test scripts (`scripts/e2e-local.sh`, `scripts/cluster/run.py`,
`scripts/fd/cluster.sh`), which keep `keygen --out <file>` (now JSON).

## 6. Security notes

### 6.1 What is constant-time

The derivation (5.2, steps 2-4) and the zeroizing of its buffers.

### 6.2 The one secret-dependent branch

Valid versus invalid key, once, after all work. It only reveals that the
file is not a key.

### 6.3 What is not, and why that is accepted

- Parsing the JSON: number parsing and the file's length depend on how
  many digits each byte has. This is inherent in the JSON byte-array
  format Solana keypairs use too. It happens once per process start or
  command, locally. Accepted.
- Recovering the onchain key's public key (5.6): public data.
- Signing remains `pqcrypto-falcon` (PQClean "clean", best-effort
  constant-time with emulated floating point). Unchanged.

### 6.4 Out of scope

`pqcrypto-falcon`'s `SecretKey` is not zeroized on drop, and the raw
file bytes pass through ordinary buffers. Unchanged by this design.

## 7. Testing

### 7.1 Correctness

- 10,000 keypairs from `pqcrypto_falcon::falcon512::keypair()`: the
  derived public key equals the generated one byte for byte.
- Prepared-form recovery: for 10,000 keys, prepare (as the program does)
  then recover gives back the public key byte for byte.
- Invalid inputs rejected: wrong length, wrong header, a coefficient of
  -32 in f or g, a non-invertible f; JSON of the wrong length, values
  over 255, non-integers.
- Forms: a JSON key and the same key in raw form give the same name and
  public key; a raw key without `.pub` loads; a raw pair whose `.pub`
  does not match is refused; a JSON export works for `--new-falcon` and
  `pubkey`; a JSON key under any filename loads.

### 7.2 Constant time

A test under Valgrind memcheck (the ctgrind technique): mark the secret
key bytes undefined, run `public_from_secret` on a valid key, mark the
result defined, and require that memcheck reports no conditional jump or
memory access that depends on undefined data. Runs in CI on Linux
(`ubuntu-latest` with `valgrind`). Only the final valid/invalid branch
(6.2) is allowed, by marking the accumulator defined just before it.

## 8. Left to the builder

- Module and function names inside `afterglow-client` and `sidecar`.
- How the ctgrind harness marks memory (the `crabgrind` crate or a few
  lines of the Valgrind client-request ABI), and how CI installs it.
- Exact wording of messages and the README text.

## 9. Calls Claude made (for Dean to check)

- Raw keys without `.pub` load by deriving; raw pairs are cross-checked
  against the derivation.
- No `convert-key` command.
- Commands on a JSON key read the secret file and must run as the
  service user (5.5); no separate public-key config field.
