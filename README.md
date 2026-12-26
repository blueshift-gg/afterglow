# Afterglow

A Solana program (Pinocchio 0.12, SBPF v3) that proves onchain that at least 60% of
an epoch's stake signed an Afterglow checkpoint with post-quantum
(Falcon-512) keys.

Afterglow is four parts. **Program** (`program/`): this onchain verifier of
stake-weighted Falcon-512 quorums over 64-slot checkpoints, with Falcon keys
authorized by each vote account's Alpenglow BLS key. **Geyser plugin**
(`plugin/`): runs in the validator and forwards finalized block footers to the
sidecar. **Validator sidecar** (`sidecar/`): signs each window's checkpoint
with the validator's Falcon key and posts it to the server. **Server**:
aggregates signatures and serves quorum status (planned).

Program id: `9N2YhE1G6m2ZVUj7VTeG1NTEsnQZdgq1zp2pa72xggRc`

Design: [docs/superpowers/specs/2026-12-27-afterglow-design.md](docs/superpowers/specs/2026-12-27-afterglow-design.md)

## What it proves and why you can trust it

Nothing is trusted. Every write is checked against onchain state:

1. **Key binding.** A validator's Falcon-512 key is stored in a PDA
   `["falcon", vote]`. First registration is authorized by a BLS signature from
   the BLS key stored in the vote account itself (SIMD-0387, Vote State v4),
   verified with the BLS12-381 syscalls (SIMD-0388) against RFC 9380
   hash-to-G2. The validator needs nothing beyond the Alpenglow BLS key it
   already has; anyone can submit the transaction.
2. **Stake.** Each signer's rank and stake come from the
   [epoch-stakes program](https://github.com/blueshift-gg/epoch-stakes-program)
   (`Stakes3chUwJJn6hX3Ts5oBP9nJCjd6HRRLyFa1mzYH`, devnet and mainnet). It
   keeps two accounts at fixed PDAs, `current`
   (`9rWmn3hLqDRk1o336UPsqCi7hsBys2mAdRcDtMPWDQVa`) and `previous`
   (`526DWBGBhZJDnsXDNJGHsroXbtQ9TN82WCNLZN4efk7Y`), and only ever writes a
   complete canonical set, checked against `sol_get_epoch_stake`, rotating
   `current` into `previous` (zeroed if an epoch was skipped). The program
   accepts only those two addresses, owned by that program, non-empty and for
   the right epoch. The quorum records the account used at open.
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
and the per-key `counter` increases on each signed action, so a signature
cannot be replayed against the same key on the same cluster.
The `pq-quorum-` prefix is kept from the project's earlier name for compatibility
with existing registrations.

**Cross-cluster caveat.** `program` does not separate clusters: devnet and
mainnet use the same program id (`9N2YhE1G6m2ZVUj7VTeG1NTEsnQZdgq1zp2pa72xggRc`).
An operator who reuses the same authorized voter or Falcon keys on two clusters
produces registration and rotation signatures that are valid on both. The
impact is limited to installing that operator's own chosen keys. Use distinct
keys per cluster, or deploy separate program ids.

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
   against whichever of `current` / `previous` holds the slot's epoch
   (`count > 0`); it stores the epoch, the total stake and that address.
3. `verify`, repeatedly: up to 5 `(rank u16, signature[666])` items with the
   signers' `FalconKey` accounts, and `current` or `previous`: whichever now
   holds the quorum's epoch with the same total stake (after the stakes
   program rotates, the set is in `previous`; the address recorded at open
   need not match). Already-signed ranks are skipped, so racing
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

## Sidecar (`sidecar/`, `afterglow-sidecar`)

Each validator runs it next to the geyser plugin. It reads finalized footers,
picks each 64-slot window's checkpoint with
`afterglow_core::CheckpointTracker`, signs the 126-byte attestation with its
Falcon-512 key once, and POSTs it to `<server>/v1/attestations`. A 2xx or 409
(already stored) counts as accepted. Transport errors, 5xx, 408, 425 and 429
are retried with backoff until the checkpoint is 640 slots old. Any other 4xx
is a permanent rejection: it is logged at error level and not retried.

```sh
afterglow-sidecar keygen --out falcon.key        # secret falcon.key, public falcon.key.pub (raw PQClean bytes)
afterglow-sidecar register --voter voter.json --vote <VOTE> --falcon falcon.key (--server <URL> | --out reg.json)
afterglow-sidecar disable-bls-recovery --falcon falcon.key --vote <VOTE> --server <URL> --rpc <RPC>
afterglow-sidecar enable-bls-recovery  --falcon falcon.key --vote <VOTE> --server <URL> --rpc <RPC>
afterglow-sidecar rotate --falcon falcon.key --new-falcon new.key --vote <VOTE> --server <URL> --rpc <RPC>
afterglow-sidecar run --config /etc/afterglow/sidecar.toml   # default command
```

`register` signs with the BLS key derived from the authorized voter
(`derive_from_signer(voter, b"alpenglow")`). The key commands read the
`FalconKey` counter over RPC and refuse to sign if `--falcon` is not the
registered key.

Config (TOML):

```toml
server = "https://afterglow.example.com"
vote = "<vote account>"
falcon_key = "/etc/afterglow/falcon.key"
source = "socket:/run/afterglow/footers.sock"  # same path as the plugin's `socket`
genesis_hash = "<base58>"                      # or `rpc = "<url>"` to fetch it
metrics_bind = "127.0.0.1:9464"                # /health and /metrics
```

Footer sources: `socket:<path>` reads the plugin's 89-byte frames. A partial
frame at disconnect is discarded. The socket is created with mode 0600 and
accepts one connection at a time; a second connection is closed while the
first is live. Run the sidecar and the validator as the same user and keep the
socket directory owned by that user: any process that can connect could feed
fabricated footers. `rpc:<url>` exits at startup because Agave
JSON-RPC does not expose a block's bank hash or block-final certificate
(`getBlock` has only `parentSlot`). There is no Geyser-stream source because
no stream exposing footers is available.

Metrics (`afterglow_sidecar_*`): `footers_seen`, `windows_signed`, `posts_ok`,
`posts_failed` (each failed attempt), `posts_rejected`, `posts_expired`, `windows_skipped`,
`last_footer_slot`. `/health` returns 503 if no footer arrived in 30 s.

## Client crate (`crates/afterglow-client/`, `afterglow-client`)

For the sidecar and API; there is no standalone CLI.

- `ix`: instruction builders for all ten instructions and PDA helpers.
- `registration`: derive the BLS key from the voter keypair
  (`derive_from_signer(voter, b"alpenglow")`), sign register/re-register
  messages with hints (`sign_register`, `sign_reregister`; serializable, so a
  validator can sign offline and anyone can submit), and Falcon-signed payloads
  for rotate, cancel and recovery.
- `quorum::plan_batches`: from an epoch-stakes set
  (`afterglow::stakes::StakeSet::parse_data` over `current` / `previous`
  data) and `(vote, signature)`
  pairs, drop repeat signers and any pair the `accept(&vote, &sig)` predicate
  rejects, order by rank and batch 5 per `verify` until 60% is reached.
  One invalid signature fails a whole `verify` transaction, so screen with
  `quorum::signature_valid(prepared_key, message, sig)`: fetch each signer's
  `FalconKey`, read `FalconKey::parse(..).prepared_key()` and check the
  signature before planning.
- `tx::build_v1`: TXv1 transactions with the compute-unit, loaded-data and
  total priority fee (lamports, `0` = unset) set. It returns
  `Err(TxError::TooLarge)` if the transaction exceeds `MAX_TX_LEN` (4096).

`open` accepts any 126-byte message: it checks only the slot. Consumers must
check the message prefix and version and the genesis hash themselves.

## Reading a quorum from another program

`crates/afterglow` is `no_std` and zero-copy. Pass the account's owner and
data; it checks owner, discriminator and length.

```rust
use afterglow::Latest;

let latest = Latest::parse(latest_account.owner(), &latest_data)?;
// Check latest_account.key() is the PDA ["latest"] under afterglow::ID.
let quorum_key = latest.quorum();
let slot = latest.slot();
let hash = latest.message_hash();

let q = afterglow::Quorum::parse(quorum_account.owner(), &quorum_data)?;
assert!(q.is_final());
// To bind to an exact block, compare q.message() yourself.
let signed_stake = q.signed_stake();
let total_stake = q.total_stake();
```

`Latest` is created by anyone, so check the account address is the
`["latest"]` PDA. Use `Quorum::has_signed(rank)` to test an individual
validator (rank is its index in the epoch-stakes set for `q.epoch()`).
`afterglow::stakes` reads the `current` / `previous` layout (constants,
`StakeSet::parse(address, owner, data)`, `entry(rank)`).

## IDL

`idl/afterglow.json` is a Codama IDL (not Anchor: the quorum bitmap and the
`verify` item list run to the end of their data without a Borsh length). Solana
Explorer does not render Codama account data today.

```
cd idl
npm install
npm run build                                   # writes afterglow.json
node check.mjs --fixtures ../target/idl-fixtures  # decode + cross-check raw offsets
node check.mjs --url <rpc> <address>...           # same, against live accounts
```

The fixtures come from `cargo test -p afterglow-program --test idl_fixtures`,
which runs register, init_latest, open and verify in Mollusk. Note the
`Quorum` bitmap: `bitmapLen` is the number of ranks covered, and `bitmap` is
the remaining `ceil(bitmapLen / 8)` bytes.

## Build and test

```
cd program && cargo build-sbf --arch v3
cargo test --workspace
```

## Live runs

`crates/afterglow-client/examples/e2e.rs` runs the program on real clusters, every program
call in a TXv1 transaction (`tx::build_v1`, sent raw with `sendTransaction`).

```
# Local quorum (solana-cli 4.4.1 test validator, all features active at genesis)
solana-test-validator --slots-per-epoch 64 --ledger <ledger> --rpc-port 18899 \
  --bpf-program Stakes3chUwJJn6hX3Ts5oBP9nJCjd6HRRLyFa1mzYH ../epoch-stakes-program/target/deploy/epoch_stakes_program.so \
  --bpf-program 9N2YhE1G6m2ZVUj7VTeG1NTEsnQZdgq1zp2pa72xggRc target/deploy/afterglow_program.so
cargo run --release -p afterglow-client --example e2e -- local \
  --rpc http://127.0.0.1:18899 --ledger <ledger> --dir <scratch>

# Devnet registration (program deployed with deploy/pq_quorum-keypair.json)
cargo run --release -p afterglow-client --example e2e -- devnet --dir <scratch>
```

`local` creates 4 vote accounts with vote program `InitializeAccountV2`
(BLS key `derive_from_signer(voter, b"alpenglow")` plus proof of possession
over `"ALPENGLOW" ‖ vote`), delegates 75,000 SOL to each, registers them and
the test validator's own vote account (its BLS key is derived the same way
from its vote keypair), brings `current` up to the epoch with
`epoch-stakes-crank` (`--epoch-stakes-bin`, default
`../epoch-stakes-program/target/release/epoch-stakes-crank`), opens a quorum
on an Afterglow message for a block in
that epoch and cranks it as signatures arrive in two waves. The new vote
accounts hold 23% of stake: they do not vote, and non-voting stake above 1/3
would stop a single-node cluster from confirming (the epoch-stakes crank and
blockhashes use `confirmed`). The bootstrap validator holds the other 77%.

Results, 2026-12-26 (sizes are wire bytes; CU from `getTransaction`). These
runs predate Pinocchio 0.12 and the switch to the live epoch-stakes program:
they used the earlier per-builder table prototype
(`66KR3f9vBBs1DRG18E6V7pG7zqyN8ZoKJagQasWWrQp5`).

**Local** (fresh ledger, one pass, 91 s). Feature checks: TXv1, SIMD-0387,
Vote State v4, BLS12-381 syscalls and SIMD-0464 all active at genesis.

| Transaction | Size (B) | CU | Signature |
|---|---|---|---|
| create vote (InitializeAccountV2, 3 signers) | 716 | 36,750 | `kvBcKELTMgjqZLvMNsX36amM21ymvvVkHLrrUR6Ao1Vt4QKrr16kZcaiWPbx3FyGykvSMdVRMMnNe8XmRuqkmGv` |
| stake 75,000 SOL (create + delegate) | 528 | 19,502 | `5U5DKvU2hgTmnWLcvS431Q1DshVV8wk8pLLvMF1kL8YXM5gAkWREqFNMCuYdMakJPBb8ZfmLs9P8zuhj4r7M36Yz` |
| register val0 | 1,852 | 1,052,115 | `2gQJA4FiCxWQyeTm76HUdQPPrETkveFRvszQAcaEyMipAHDypK9z5ESdi3B76EuCisx2DvKSkjTC6ccCMmgeH6En` |
| register val1 | 1,852 | 1,046,655 | `3gR3VwBHgRraisYKEJZDRpmEYfTNKsKNcTEU7WXZr9Z1DHNmtXKhx3m52xFT5AQpRjwDWR64Gi3pv21xZottSU4M` |
| register val2 | 1,852 | 1,090,321 | `4LuJ2DLG6yf36m9zM9zNZTVfmkfWBxEKoNsGWigcd9TCQ4M4UBGPbhfXHx3guNEdTYAAsWmHoS2Afj6hBoYWeYN` |
| register val3 | 1,852 | 1,047,026 | `3jTKenrgLvaZM9euAcXLNBWvTk54FcCwG4Z2gPZZpUPcMeiE3Q6CWrS1BrqHdD2NDGiDmcxoq7YpTKjbUoeXhXj9` |
| register bootstrap | 1,852 | 1,004,477 | `2tXSPZKKJacwHTN1Tj8JqmFYJEMox8whBSQFq6vchANCUtn73GxcD95btSjP5UvudkxvkZycdVEGc7Ddyvnps3Rj` |
| init_latest | 250 | 4,504 | `3wLzUoM2vo1GUHRjfuwXuphEE7kC6ooBKNsBT71hKMNoMPszGPy4VUw4deisxstt6zaWKSdN7KS4hx8Z6RBK6xox` |
| open | 409 | 3,503 | `2Ku32FALzAih4sAAj1FwHXwd6tL2SeeoL1EnXL7HVXBqt1SnbFjfr3XxoD7iRsjKS3EqqwDSkF7UBL3JxTP2mxox` |
| verify, 4 signatures (ranks 1-4) | 3,086 | 714,637 | `36YPuramUm1poWM6JKf9PFc7QpvN2csajk8ZQbsfLfb4Dfoj9tpE8Fv4HNmR4RE4e33X9UW2VJ9hWjPWbxmgTzQL` |
| verify, 1 signature (rank 0) | 983 | 185,452 | `5jB5ZSqqW5Z6TA2nCv3b7bJ8HusaEk3UFJvhuRen7LXFZ5bzAJ1fvisCPVATzQj52cboasgz6PEzEQktSdKJLF6i` |

(The other three create-vote and stake transactions had the same size and CU.)
Table `4zYDr6MhKwcm7jNRnyEy6tg547AUxDhxbfvPgsmhkyUM` (epoch 5): 5 entries,
1,300,077 SOL. After the first verify: 4 signers, 23.08%, not final. After
the second: 5 signers, 100%, final; `Latest` (`HoBjqKSfv72Zo2rrcYcLMq4TVyFsffDuYgoJ5rPk9ChC`)
points at quorum `FEPFY5WG5X2EZkaPeixmUmVhRMPVvWBm7B9ARVJDgryd` (slot 320).
`idl/check.mjs --url` passes on the quorum, `Latest` and a `FalconKey`.

**Devnet.** SIMD-0464 (`InitializeAccountV2`) is not active on devnet, so the
vote account is created with `InitializeAccount` + `Authorize(VoterWithBLS)`
(SIMD-0387) in one transaction; the BLS key is stored immediately.

| Item | Value |
|---|---|
| Program | `9N2YhE1G6m2ZVUj7VTeG1NTEsnQZdgq1zp2pa72xggRc` (ProgramData `5q5ayoDbVgVV32rDjxGY1VGfDGLQbwMCRhyDDoqThmgT`), deploy `3tzx4nj64yV4NQRMYqDmNZtX6d7gF4Mgr7CQL8er3TmTFmBMCT1p9G9ER1KM4ZH7Nw2Lr79JUgvYkwiVSdK4Dofa` |
| Vote account | `AGUHkUT8cSnRfvF63K3krbuovmhL5kE5fXLHbW9hwQFg` (voter `JCp2fmoE7zDE375Fb3st5ujw24yEy9wfBy6anK8ihE7b`) |
| create vote | 920 B, 38,850 CU, `429RD1PQtfF8hF3GFrgS4Ta2SNHKTRnNvkYYCSqkg3braPbN7zJeZHati1Zkj7aTkdR6W8JKnnxY8U3FhporHiUK` |
| register | 1,852 B, 1,005,358 CU, `3N4ewoXzif8jdWq9j1KUQ9a8G86ozFqMPDcLQi3TgR4gmiRGcLxnN2b8S3U3KeeDLJHiaFghv42bpHVjpTexxeS2` |
| FalconKey | `oRhUD6gMz4TVom5CwybqZZhzsDZoQyMzn7LXBFsxvec`: vote, counter 1, bls_recovery 1, no pending, prepared key match |
| IDL (program-metadata, seed `idl`) | `78Tuk2EAFznjeenML6iRE9TdHKaSBXk6zVFxmQMw4xZy`; `check.mjs --url` passes on the FalconKey |
| Cost | deploy 0.504 SOL (ProgramData rent 0.502), vote account + FalconKey 0.013, IDL 0.011 |

Loaded-accounts-data limit: the program's ProgramData (195 KB) counts against
it, so `tx::DEFAULT_LOADED_DATA_LIMIT` is 512 KiB; 128 KiB failed live with
`MaxLoadedAccountsDataSizeExceeded`.
