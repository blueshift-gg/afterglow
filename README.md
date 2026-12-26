# pq-quorum

A Solana program (Pinocchio, SBPF v3) that proves onchain that at least 60% of
an epoch's stake signed an Afterglow checkpoint with post-quantum
(Falcon-512) keys.

Program id: `9N2YhE1G6m2ZVUj7VTeG1NTEsnQZdgq1zp2pa72xggRc`

Design: [docs/superpowers/specs/2026-12-26-pq-quorum-design.md](docs/superpowers/specs/2026-12-26-pq-quorum-design.md)

## What it proves and why you can trust it

Nothing is trusted. Every write is checked against onchain state:

1. **Key binding.** A validator's Falcon-512 key is stored in a PDA
   `["falcon", vote]`. First registration is authorized by a BLS signature from
   the BLS key stored in the vote account itself (SIMD-0387, Vote State v4),
   verified with the BLS12-381 syscalls (SIMD-0388) against RFC 9380
   hash-to-G2. The validator needs nothing beyond the Alpenglow BLS key it
   already has; anyone can submit the transaction.
2. **Stake.** Each signer's rank and stake come from a final
   [epoch-stakes](../epoch-stakes) table, which is itself checked against
   `sol_get_epoch_stake`. The quorum records which table it used.
3. **Signatures.** `verify` checks each Falcon-512 signature over the 126-byte
   Afterglow attestation message against the signer's registered key, sets its
   bit in the quorum bitmap, and adds its stake. At `signed * 10000 >= total *
   6000` the quorum is final, and if its slot is newer than `Latest.slot`,
   `Latest` points at it.

A BLS signature alone (breakable by a future quantum attacker) can never
replace a registered Falcon key immediately. See below.

## Registry

| Instruction | Authorized by | Effect |
|---|---|---|
| `register` | BLS key of the vote account | First registration; `bls_recovery = 1` |
| `rotate` | Falcon signature, current key | Replace the key now; clears any pending re-registration |
| `request_reregister` | BLS key of the vote account | Start a delayed replacement (fails if `bls_recovery = 0`) |
| `cancel_reregister` | Falcon signature, current key | Clear the pending request |
| `finish_reregister` | anyone, from `pending_epoch + 2` | Install the key matching the pending hash |
| `set_bls_recovery` | Falcon signature, current key | Turn BLS recovery off or on; off also clears any pending request |

Every signed message is `"pq-quorum-<action>-v1" ‖ program ‖ vote ‖ … ‖ counter`
and the per-key `counter` increases on each signed action, so nothing replays.

**Delayed recovery.** For a lost Falcon key or a vote account that changed
hands, the BLS key can request a re-registration. It only takes effect two
epochs later, and the current Falcon key can cancel it in the meantime (the
current key keeps working for quorums while a request is pending). Limitation:
if a thief registered first, it holds the current key and can cancel every
request.

**Turning recovery off.** Registration can be submitted by anyone, so recovery
starts enabled. Once a validator has seen its Falcon key work (for example, by
signing some quorums), it can call `set_bls_recovery(false)`, signed by its
Falcon key. From then on only `rotate` changes the key; a lost Falcon key is
unrecoverable. BLS can never set this flag.

Measured (Mollusk): `register` about 1.0-1.09M CU (1,852 B transaction),
`rotate` about 231k CU, `request_reregister` about 1.04M CU.

## Quorum lifecycle

Operating model: validators run a sidecar on Geyser that signs a checkpoint
every 64 slots (the last block of a leader-schedule window, about 12.8 s at
200 ms blocks) and sends the Falcon signature to Blueshift's API. The API also
submits their BLS registrations. It accumulates signatures per checkpoint and
submits the quorum once 60% of stake has signed, and drops a checkpoint once
it is 640 slots old. Staleness is an offchain rule: the program has no age
check and does not enforce the 64-slot cadence.

1. `init_latest`, once: creates the `Latest` PDA `["latest"]`.
2. `open(message)`: creates `Quorum` at `["quorum", slot LE, sha256(message)]`
   against the final epoch-stakes table for the slot's epoch.
3. `verify`, repeatedly: up to 5 `(rank u16, signature[666])` items with the
   signers' `FalconKey` accounts. Already-signed ranks are skipped, so racing
   cranks do not fail. Verifying after finalization is allowed and adds
   signers. The batch that reaches 60% advances `Latest` if the slot is newer.
4. `close`: once `Latest` has a newer slot, anyone can close a quorum; rent
   returns to its opener. Registry accounts and `Latest` are never closed.

Several quorums can exist for one slot (different messages). With a 60%
threshold two can both finalize only if more than 20% of stake equivocated.

Cost: a verify transaction carries 5 signatures, about 878k-917k CU and 3,787 B
(TXv1, no lookup tables). On mainnet (690 validators) 58 signers reach 60%, so
a quorum is 12 verify transactions, about 10.7M CU, plus about 0.003 SOL rent
until the next quorum supersedes it. At one checkpoint per 64 slots that is
about 170k CU per block on average.

## Client crate (`client/`, `pq-quorum-client`)

For the sidecar and API; there is no standalone CLI.

- `ix`: instruction builders for all nine instructions and PDA helpers.
- `registration`: derive the BLS key from the voter keypair
  (`derive_from_signer(voter, b"alpenglow")`), sign register/re-register
  messages with hints (`sign_register`, `sign_reregister`; serializable, so a
  validator can sign offline and anyone can submit), and Falcon-signed payloads
  for rotate, cancel and recovery.
- `quorum::plan_batches`: from an epoch-stakes table and `(vote, signature)`
  pairs, drop unregistered or repeat signers, order by rank and batch 5 per
  `verify` until 60% is reached.
- `tx::build_v1`: TXv1 transactions with the compute-unit and loaded-data
  limits set.

## Reading a quorum from another program

`crates/pq-quorum` is `no_std` and zero-copy. Pass the account's owner and
data; it checks owner, discriminator and length.

```rust
use pq_quorum::Latest;

let latest = Latest::parse(latest_account.owner(), &latest_data)?;
// Check latest_account.key() is the PDA ["latest"] under pq_quorum::ID.
let quorum_key = latest.quorum();
let slot = latest.slot();
let hash = latest.message_hash();

let q = pq_quorum::Quorum::parse(quorum_account.owner(), &quorum_data)?;
assert!(q.is_final());
// To bind to an exact block, compare q.message() yourself.
let signed_stake = q.signed_stake();
let total_stake = q.total_stake();
```

`Latest` is created by anyone, so check the account address is the
`["latest"]` PDA. Use `Quorum::has_signed(rank)` to test an individual
validator (rank is its index in the epoch-stakes table).

## IDL

`idl/pq_quorum.json` is a Codama IDL (not Anchor: the quorum bitmap and the
`verify` item list run to the end of their data without a Borsh length). Solana
Explorer does not render Codama account data today.

```
cd idl
npm install
npm run build                                   # writes pq_quorum.json
node check.mjs --fixtures ../target/idl-fixtures  # decode + cross-check raw offsets
node check.mjs --url <rpc> <address>...           # same, against live accounts
```

The fixtures come from `cargo test -p pq-quorum-program --test idl_fixtures`,
which runs register, init_latest, open and verify in Mollusk. Note the
`Quorum` bitmap: `bitmapLen` is the number of ranks covered, and `bitmap` is
the remaining `ceil(bitmapLen / 8)` bytes.

## Build and test

```
cd program && cargo build-sbf --arch v3
cargo test --workspace
```
