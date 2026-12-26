# pq-quorum design

## Intent

A public, permissionless Solana program that proves, onchain, that at least
60% of an epoch's stake signed an Afterglow attestation with post-quantum
(Falcon-512) keys.

Two parts:

1. **Registry.** Any validator binds a Falcon-512 public key to its vote
   account. The binding lives in a PDA derived from the vote account and is
   authorized by a BLS signature from the BLS key already stored in that vote
   account (SIMD-0387). Anyone can submit it; the validator only signs.
2. **Quorum.** For a given slot and Afterglow message, anyone submits batches
   of validators' Falcon signatures. The program verifies each against the
   signer's registered key, sets the signer's bit in a bitmap indexed by its
   rank in that epoch's epoch-stakes set, adds its stake, and marks the
   quorum final at >= 60% of the epoch's total stake.

It builds on the live epoch-stakes program
(`Stakes3chUwJJn6hX3Ts5oBP9nJCjd6HRRLyFa1mzYH` on devnet and mainnet, repo
[blueshift-gg/epoch-stakes-program](https://github.com/blueshift-gg/epoch-stakes-program)).
It keeps two accounts at fixed PDAs, `current` (`["stake", "current"]`,
`9rWmn3hLqDRk1o336UPsqCi7hsBys2mAdRcDtMPWDQVa`) and `previous`
(`["stake", "previous"]`, `526DWBGBhZJDnsXDNJGHsroXbtQ9TN82WCNLZN4efk7Y`).
`update` only writes a complete canonical set (every staked vote account,
checked with `sol_get_epoch_stake`, sorted by `(stake desc, vote asc)`,
summing to the cluster total) and rotates `current` into `previous`; if an
epoch was skipped, `previous` is zeroed (`count == 0`). Layout, no
discriminator or status: `epoch u64 @0, total_stake u64 @8, count u16 @16,
supermajority_index u16 @18, ag_slow_index u16 @20 (first i with cumulative
>= 60%), ag_fast_index u16 @22, stakes [u64; n] @24, addresses [32; n] @24+8n`,
then zero padding. (An earlier prototype used per-builder table PDAs with a
"final" status, closable after 3 epochs; that is gone.)

## Goals

- Permissionless registration authorized by each vote account's BLS key, using
  standard Alpenglow BLS signing (validators need no new signing scheme).
- Standard Falcon-512 everywhere: 666-byte padded signatures with their own
  random nonce. Validators' Falcon signers need nothing beyond standard Falcon.
- Quorum proofs in about 12 transactions per slot on mainnet (5 signatures per
  4 KiB TXv1 transaction, highest stake first).
- A `no_std` reader crate so other programs can check a quorum in a few lines.
- A Rust client crate the Afterglow sidecar uses to register validators and
  crank quorums (no standalone CLI; user decided).
- A Codama IDL published via the Program Metadata program (user decided).

## Non-goals

- Changing Afterglow's signer from ML-DSA-44 to Falcon-512 or wiring the
  aggregator to this program. That is Afterglow work; this project takes
  signatures as input.
- Deciding which slots get quorums (every slot, checkpoints, on demand). The
  program is agnostic; see Cost.
- Shared nonces, signature grinding, or denser signature encodings. All were
  considered and dropped (see Approaches).
- Historical epochs: only the epochs held by `current` and `previous` can be
  opened (and verified) against; older epochs cannot.

## Anti-goals

- Any trusted party. Every write is checked against onchain state: the vote
  account's BLS key, the epoch-stakes `current` / `previous` account, and
  signatures.
- A design that fails as soon as a quantum attacker exists. Once a Falcon key is
  registered, a classical signature (BLS) alone must not be able to replace it.
- Non-standard cryptography. Hash-to-curve is RFC 9380 exactly; Falcon is
  round-3 Falcon-512 exactly.

## Constraints

- Mainnet and devnet have Vote State v4, SIMD-0387 (BLS key in vote account)
  and SIMD-0388 (BLS12-381 syscalls) active. As of 2026-12-26 every mainnet
  vote account (637, 100% of stake) and every devnet one (23) has a BLS key set.
- Transactions are TXv1 (SIMD-0385): up to 4096 bytes, **no address lookup
  tables**, compute-unit limit and loaded-accounts-data-size limit must be set
  in the config mask (unset means 0).
- Build for SBPF v3 (`cargo build-sbf --arch v3`, the default). Test with
  Mollusk 0.18.1. Follow epoch-stakes' pins: Agave runtime crates `~4.4`,
  `SBF_OUT_DIR` via `.cargo/config.toml`.
- Pinocchio 0.12 and pinocchio-system 0.7.1, like epoch-stakes-program.
- Falcon verification: `solana-falcon512` (`../solana-falcon512`, published
  crate). Do not modify that repo (it has uncommitted work); depend on the
  published version.
- No `big_mod_exp` syscall (not active on mainnet) and no hash-to-curve
  syscall. SIMD-0388 offers G1/G2 add/sub (no subgroup check), multiply
  (rejects points outside the subgroup), decompress (rejects points outside the
  subgroup), validate, and a pairing product.
- Default branch `master`. Mainnet deploys only with the user.

## Approaches

Decided in conversation:

- **Signature format.** Considered: a shared per-slot nonce (one hash per
  transaction, signatures ~614 B, ~82.7k CU each after the first), plus either
  arithmetic coding of s2 or grinding to a length cap to fit 6 per transaction.
  Dropped for **standard 666-byte signatures, 5 per transaction**: no
  determinism requirement on signers (two different signatures for one shared
  target leak a short lattice vector; a hot spare on different floating-point
  behaviour would do it), no signer changes, fits with room to spare.
- **Pre-hashing the message** to 32 bytes to save one SHAKE absorb
  (~10k CU/signature, ~5%): dropped as not worth it. Validators sign the
  126-byte Afterglow message directly.
- **Where stake comes from.** Considered `sol_get_epoch_stake` directly with a
  registration-index bitmap (fewer bytes, but a quorum must finish inside its
  epoch). With 5 signatures per transaction the byte savings no longer matter,
  so: **the epoch-stakes set, with each signer's rank sent alongside its
  signature.** No per-epoch indexing crank of our own.
- **Registration authority.** Considered Ed25519 from the authorized voter or
  withdrawer (trivial onchain). The user chose **the vote account's BLS key**.
- **Lookup tables** for the Falcon PDAs: ruled out, incompatible with TXv1.

## Registry

### Account: `FalconKey`, PDA `["falcon", vote]`

| Field | Type | Notes |
|---|---|---|
| discriminator | [u8; 8] | `sha256("account:FalconKey")[..8]` |
| vote | Pubkey | the vote account |
| counter | u64 | registrations/rotations so far; replay protection |
| registered_slot | u64 | slot of the last key change |
| pending_key_hash | [u8; 32] | sha256 of a pending re-registration's raw key; zero if none |
| pending_epoch | u64 | epoch the pending re-registration was requested |
| bls_recovery | u8 | 1 = BLS re-registration allowed (default), 0 = disabled by the validator |
| bump | u8 | |
| prepared_key | [u16; 512] (1024 B) | Falcon-512 public key in prepared (NTT) form |

`counter` increases on every successful `register`, `rotate`,
`request_reregister`, `cancel_reregister` and `set_bls_recovery`, and every signed message includes
it, so no signed message can be replayed on the same cluster.

### `register` (first registration)

Accounts: payer (signer, writable), vote account, `FalconKey` PDA (writable),
system program.

Data: the 897-byte Falcon-512 public key, the 96-byte compressed BLS signature,
and hash-to-curve hints (below).

The program:

1. Checks the vote account is owned by the Vote program, is `VoteStateV4`
   (discriminant 3), and has a BLS key (`Option` tag at offset 144 == 1; key at
   145..193). Offsets per `solana-vote-interface` 10.0.0, confirmed against
   mainnet data.
2. Requires the PDA to be uninitialized (rotation is a separate instruction).
3. Builds the registration message:
   `"pq-quorum-register-v1" || program_id || vote || sha256(falcon_pubkey) || counter (u64 LE, 0 here)`.
   Registration always starts with `bls_recovery = 1`.
   `program_id` separates deployments, not clusters: devnet and mainnet share
   one program id, so an operator reusing keys across clusters produces
   signatures valid on both (use distinct keys per cluster).
4. Verifies the BLS signature exactly as Alpenglow's `solana-bls-signatures`
   does for `sign(message)`: public key in G1 (48 B compressed), signature in
   G2 (96 B compressed), DST `BLS_SIG_BLS12381G2_XMD:SHA-256_SSWU_RO_POP_`.
   Check `e(pk, H(m)) == e(g1, sig)` with the pairing syscall. Decompress `pk`
   and `sig` with the syscalls (they enforce subgroup membership).
5. Prepares the Falcon key onchain (`try_prepare_pubkey`, ~99k CU) and stores
   it. Taking the raw key and preparing onchain guarantees the stored form
   matches what the BLS signature committed to.

The validator signs with its BLS keypair, derived from its authorized voter
keypair the way Alpenglow does (`BlsKeypair::derive_from_signer`). The client crate
does this.

### Hash-to-G2 onchain (the hard part)

RFC 9380 `hash_to_curve` for BLS12-381 G2 must be computed in BPF; no syscall
covers it. To keep it to one transaction, the client supplies **hints** and the
program only **verifies** them:

- `expand_message_xmd` with SHA-256: `sol_sha256` syscall.
- `hash_to_field`: four 512-bit -> Fp reductions, in BPF.
- `map_to_curve_simple_swu` on E2' (twice): the expensive step is a square
  root in Fp2. The client supplies `y`; the program checks `y^2 == g(x)` for
  the branch RFC 9380 selects and `sgn0(y) == sgn0(u)`. Exactly one of the two
  SSWU candidates has a square root (Z is a non-square), so a hint cannot pick
  a different point. Inversions are hinted the same way (`a * inv == 1`, with
  the RFC's exceptional cases handled).
- 3-isogeny map to E2 (twice), inversions hinted.
- Add the two points and clear the cofactor with the endomorphism method
  (`[x^2 - x - 1]P + [x - 1]psi(P) + psi^2(2P)`, x = BLS parameter, 64-bit,
  low Hamming weight). The point arithmetic goes through the **G2 addition
  syscall** (no subgroup check, 203 CU; doubling is `add(P, P)`). Multiply can't
  be used: it rejects points outside the subgroup. `psi` is a few Fp2
  multiplications in BPF.

Estimated cost (unmeasured): a few hundred Fp multiplications in BPF, about
150 G2 additions (~30k CU), two decompressions (~5k), a two-pair pairing
(~38.5k), plus ~99k for Falcon key preparation; roughly 300-500k CU in all.
**Measure this first** (see Builder notes). If it exceeds one transaction,
split registration into a staged account across transactions.

Correctness bar: `H(m)` must match `solana-bls-signatures`' hash for random
messages, and RFC 9380's G2 test vectors (`BLS12381G2_XMD:SHA-256_SSWU_RO_`)
with their DST.

### `rotate`

Replaces the Falcon key immediately. Authorized by a **Falcon signature from
the current registered key** over
`"pq-quorum-rotate-v1" || program_id || vote || sha256(new_falcon_pubkey) || counter`.
Data: new 897-byte key + 666-byte signature. Clears any pending
re-registration. A BLS signature alone cannot rotate immediately (anti-goal: a
future quantum attacker could forge BLS).

### Recovery: delayed BLS re-registration (user decided: option b)

For a lost Falcon key or a vote account changing hands.

- `request_reregister`: authorized by the vote account's **current** BLS key
  (same verification as `register`) over
  `"pq-quorum-reregister-v1" || program_id || vote || sha256(new_falcon_pubkey) || counter`.
  Stores `pending_key_hash` and `pending_epoch = current epoch`. A new request
  replaces an older pending one.
- `cancel_reregister`: authorized by a Falcon signature from the **current
  registered key** over
  `"pq-quorum-cancel-v1" || program_id || vote || pending_key_hash || counter`.
  Clears the pending request.
- `finish_reregister`: permissionless once `current epoch >= pending_epoch + 2`.
  Data: the raw 897-byte key; must hash to `pending_key_hash`. Prepares and
  installs it, clears pending, updates `registered_slot`.

`request_reregister` fails while `bls_recovery == 0`.

The current key keeps working for quorums while a request is pending.
Accepted limitation: if a thief registered first, it holds the current Falcon
key and can cancel every request.

### `set_bls_recovery` (user request)

Lets the validator turn BLS re-registration off (or back on). Recovery is on
after every registration: registration can be submitted by anyone, and the
validator should first see its Falcon key working (e.g. sign some quorums)
before giving up the BLS fallback. Turning it off is a deliberate act signed by
the validator's own Falcon key. Authorized only by
a Falcon signature from the **current registered key** over
`"pq-quorum-recovery-v1" || program_id || vote || enabled (u8) || counter`.
Disabling also clears any pending re-registration. Never settable by BLS after
registration: a BLS (or future quantum) attacker must not be able to lock the
operator out or re-open recovery. With recovery disabled, only `rotate` can
change the key, and a lost Falcon key is unrecoverable; that is the validator's
choice.

## Quorum

### Message

Afterglow's attestation message, unchanged (`afterglow-core/src/message.rs`):
`"afterglow-attestation" (21) || version 1 || genesis_hash (32) || slot LE (8) || block_id (32) || bank_hash (32)`
= 126 bytes. Validators sign it with standard Falcon-512 (random 40-byte nonce,
666-byte padded signature, header 0x39).

### Account: `Quorum`, PDA `["quorum", slot LE, sha256(message)]`

| Field | Type | Notes |
|---|---|---|
| discriminator | [u8; 8] | |
| slot | u64 | |
| epoch | u64 | epoch of `slot` |
| table | Pubkey | the epoch-stakes account (`current` or `previous`) passed at open; informational |
| total_stake | u64 | from that stake set |
| signed_stake | u64 | |
| signers | u32 | count of set bits |
| status | u8 | 0 open, 1 final |
| bump | u8 | |
| opener | Pubkey | paid rent; receives it on close |
| message | [u8; 126] | |
| bitmap_len | u32 | ranks covered (`count` of the set) |
| bitmap | [u8; ceil(count / 8)] | bit i = rank i of the set (690 entries -> 87 B) |

Several quorums can exist for one slot (different messages). Consumers decide
what conflicting final quorums mean; with a 60% threshold two can only both
finalize if more than 20% of stake equivocated.

### `open`

Accounts: payer (signer, writable), quorum PDA (writable), epoch-stakes
`current` or `previous`, system program. Data: the 126-byte message.

Checks: message slot == PDA slot; `epoch = epoch_of(slot)` (EpochSchedule);
the stake account is at `current` or `previous` and owned by the stakes
program (`WrongTable`), holds `count` entries (`WrongTable` if shorter),
`count > 0` (`TableNotFinal`, kept from the prototype's "not final") and its
`epoch == epoch` (`WrongEpoch`). Reader: `pq_quorum::stakes::StakeSet`.
Copies `total_stake`, records the stake account's address in `table`,
allocates the bitmap for `count` ranks.

### `verify`

Accounts: quorum (writable), epoch-stakes `current` or `previous`, latest
(writable), then up to 5 `FalconKey` PDAs.
The fee payer is only the transaction's fee payer.

Data: up to 5 × `(rank: u16, signature: [u8; 666])`, in the same order as the
`FalconKey` accounts.

For each item:

1. `FalconKey` owned by this program with the right discriminator.
2. `rank < count` (`BadRank`) and `addresses[rank] == falcon_key.vote` (so the
   PDA belongs to the validator at that rank).
3. If the bit is already set, skip (so a crank racing another crank doesn't
   fail its whole transaction).
4. Verify the Falcon signature over the stored message with the stored prepared
   key (`verify_with_prepared`). A bad signature fails the transaction.
5. Set the bit, add `stakes[rank]` to `signed_stake`.

After the batch: if `signed_stake * 10_000 >= total_stake * 6_000`, set final.
Verifying after final is allowed (adds signers, for completeness) or rejected;
**builder's call**, document it.

The stake account must pass the same address/owner/`count > 0` checks as in
`open`, with `epoch == quorum.epoch` and `total_stake == quorum.total_stake`
(`WrongTable`). It need not equal `quorum.table`: after the stakes program
rotates, the same set lives in `previous`. Since only canonical sets are ever
written, epoch and total pin the set.

Budget per transaction (TXv1): 10 addresses (fee payer, program, quorum, table,
latest, 5 PDAs) = 320 B; 5 × 668 = 3,340 B of data; ~127 B other; **~3,787 B**.
Compute ~5 × 177.7k ≈ 890k CU (measured: 177,746 CU per standard verify with a
prepared key on SBPF v3) plus account checks; the transaction sets its CU limit
accordingly.

### Account: `Latest`, PDA `["latest"]` (the last verified QC)

| Field | Type | Notes |
|---|---|---|
| discriminator | [u8; 8] | `sha256("account:Latest")[..8]` |
| slot | u64 | slot of the latest final quorum |
| quorum | Pubkey | that quorum account |
| message_hash | [u8; 32] | sha256 of its message |
| bump | u8 | |

Created once by a permissionless `init_latest` (payer, latest PDA, system
program). `verify` takes it as a writable account; when a batch turns a quorum
final and `quorum.slot > latest.slot`, it records that quorum. Consumers read
this account to get the newest QC.

### Operating model (user, 2026-12-26)

Validators run a sidecar on Geyser and attest to a checkpoint every 64 slots
(the last block of a leader-schedule window; ~12.8 s at 200 ms blocks). They
publish Falcon signatures to Blueshift's API, which also submits their BLS
registrations. The API accumulates attestations per checkpoint and submits the
quorum onchain once 60% of stake has signed; it drops a checkpoint once it is
640 slots old. **Staleness is offchain only**: the program has no age checks
and assumes validators do not sign checkpoints older than 640 slots. The
program does not enforce the 64-slot cadence either; the sidecar and API
choose the slots (my call, to keep the program lean; easy to add later).

### `close`

A quorum is closable by anyone once it is superseded: `latest.slot >
quorum.slot` (final or not). Rent goes to `opener`. Accounts: quorum (w),
opener (w), latest. Registry PDAs and `Latest` are never closed.

## Reader crate `pq-quorum`

`no_std`, zero-copy: `Quorum::parse(owner, data)`,
`is_final()`, `slot()`, `epoch()`, `message()`, `signed_stake()`,
`total_stake()`, `has_signed(rank)`, and `FalconKey::parse`. `stakes` reads
the epoch-stakes `current` / `previous` layout (the upstream
`epoch-stakes-program` crate cannot be a dependency: under `no-entrypoint` its
`cdylib` fails to link without an allocator or panic handler). Consumers that
care about the exact block check `message()` themselves.

## Client crate `pq-quorum-client` (for the sidecar)

No standalone CLI: the Afterglow sidecar submits transactions. This crate gives
it everything program-specific:

- instruction builders for every instruction;
- `registration`: derive the BLS keypair from the authorized voter keypair
  (`derive_from_signer(voter, b"alpenglow")`), sign the registration or
  re-registration message, compute the hash-to-curve hints; serializable so a
  validator can sign offline and anyone can submit;
- Falcon-signed payloads for rotate, cancel and set_bls_recovery;
- quorum packing: given an epoch-stakes set and `(vote, signature)` pairs,
  drop unregistered signers, order by rank, batch 5 per verify instruction;
- TXv1 transaction building (`solana-message` 6 v1 messages) with the
  compute-unit and loaded-data limits set, and a size check (<= 4096 B).

The end-to-end runs use this crate from an example binary.

## IDL (user decided: Codama)

A Codama IDL built like epoch-stakes' (`idl/build.mjs` writes
`idl/pq_quorum.json`; `idl/check.mjs` decodes real accounts and cross-checks the
raw bytes), published via the Program Metadata program. Solana Explorer does
not render Codama account data today; that is accepted.

## Cost (for the user's cadence decision)

Per quorum on mainnet today: ~60 signers, ~12 transactions, ~10.7M CU,
12 × 5,000 lamports base fees plus priority fees, ~0.003 SOL rent until the next
QC supersedes it. At one checkpoint per 64 slots that is ~170k CU per block on
average.

## Builder notes

- Do the onchain hash-to-G2 first, as its own task, with a CU measurement in
  Mollusk. It decides whether registration is one transaction or staged.
- Cross-check BLS verification end to end against `solana-bls-signatures`
  4.1.0 (sign with a derived keypair, verify onchain).
- Use real mainnet-shaped data in tests: a 690-entry stake set in the
  epoch-stakes `current` layout, Falcon keys from PQClean.
- TXv1 (feature `txv1aq4pp281K9um3tnPgkfX8UqtFT6wcVW3hNezGLL`) is active on
  devnet and mainnet. Mollusk has no transaction size limit, so client tests
  must assert every transaction built is <= 4096 bytes.
- End-to-end run (user decided): a full quorum on a local
  `solana-test-validator`
  where we create the vote accounts (with BLS keys) and stake, so we control
  100% of stake: registration, the epoch-stakes program cranked locally, a
  quorum reaching 60%.
  On devnet: deploy and register a vote account we create (BLS key, no stake),
  proving BLS verification and registration on a real cluster. The client crate's example or a
  test script needs helpers to create such vote accounts and to sign Falcon
  attestations with test keys.
