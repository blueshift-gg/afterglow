# Afterglow

A Solana program (Pinocchio 0.12, SBPF v3) that proves onchain that at least 60% of
an epoch's stake signed an Afterglow checkpoint with post-quantum
(Falcon-512) keys.

Afterglow is three parts. **Program** (`program/`): this onchain verifier of
stake-weighted Falcon-512 quorums over checkpoints (every 64 slots by default), with Falcon keys
authorized by each vote account's Alpenglow BLS key. **Validator sidecar**
(`sidecar/`): reads finalized bank hashes from the operator's own node over
JSON-RPC, signs each checkpoint with the validator's Falcon key and
posts it to the coordinator. The validator itself runs unmodified. **Coordinator**
(`coordinator/`): collects the signatures, finalizes each checkpoint onchain once
60% of stake has signed, and submits registrations and key actions for
validators.

Validators: see the [operator guide](#operator-guide).
Running the coordinator: see the [coordinator guide](#coordinator-guide).
Running the read-only API: see the [API guide](#api-guide).

Program id: `Afterg1owgMvi2UpoXsuQUsFYPEXR7MXJQfv3T5B1xGQ`

Current design: [docs/superpowers/specs/2026-12-30-afterglow-split-design.md](docs/superpowers/specs/2026-12-30-afterglow-split-design.md).
Operating it: [runbooks](docs/ops/runbooks.md), [mainnet cost](docs/ops/cost-model.md), [upgrade authority proposal](docs/ops/upgrade-authority.md), [alert rules and dashboards](monitoring/). For auditors: [docs/audit](docs/audit/README.md).
Original design (its message format and Geyser plugin are superseded): [docs/superpowers/specs/2026-12-27-afterglow-design.md](docs/superpowers/specs/2026-12-27-afterglow-design.md)

## What it proves and why you can trust it

Nothing is trusted. Every write is checked against onchain state:

1. **Key binding.** A validator's Falcon-512 key is stored in a PDA
   `["falcon", vote]`. First registration is authorized by a BLS signature from
   the BLS key stored in the vote account itself (SIMD-0387, Vote State v4, or v5 of SIMD-0701),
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
3. **Signatures.** `verify` checks each Falcon-512 signature over the 94-byte
   Afterglow attestation message against the signer's registered key, sets its
   bit in the quorum bitmap, and adds its stake. At `signed * 10000 >= total *
   6000` the quorum is final, and if its slot is newer than `Latest.slot`,
   `Latest` points at it.

A BLS signature alone (breakable by a future quantum attacker) can never
replace a registered Falcon key immediately. See below.

### The guarantee

A finalized checkpoint for `(slot, bank_hash)` means: validators holding at
least 60% of the epoch's stake each replayed the chain up to `slot`, computed
`bank_hash` themselves, saw their own node finalize (and root) it, and signed
it with a Falcon key registered for their vote account. The bank hash comes
from the `SlotHashes` sysvar of the node's own finalized bank, read over its
own JSON-RPC: nothing comes from a certificate, a leader or a third party.
It is a canary for the ledger, not a second consensus: Alpenglow never waits
for Afterglow.

If BLS is broken and an attacker forges certificates for a block that cannot
be replayed, or whose bank hash is wrong, honest nodes never root it, their
sidecars stop signing, and Afterglow stops finalizing. Different blocks shown
to different nodes split the signatures, and the program finalizes only the
first bank hash at a slot. A devnet checkpoint cannot be opened on mainnet
(the `SlotHashes` check at `open`). **Not stopped:** a forged certificate for
a *valid* block that honest validators did not vote for, shown to every node
first. Every node replays and roots it, so the ledger is still valid, but the
attacker chose between valid histories.

**Locked stake.** Falcon keys are registered with BLS, and by default BLS can
also replace a key after a two-epoch delay. So a checkpoint's post-quantum
strength is the stake of its signers whose keys are **locked**: BLS recovery
off (`set_bls_recovery(false)`) and no re-registration pending. The
coordinator reports `signed_stake` and `locked_stake` for every checkpoint; a
checkpoint is **PQ-final** when `locked_stake` alone reaches 60%. This is
reported, not enforced: the program finalizes at 60% of signed stake. Once one
of a key's signatures is in a finalized quorum, the sidecar logs the command
that locks it ([lock prompt](#lock-prompt)).

**Known limits.**

- **Registration is BLS-only.** Nothing protects a vote account that has not
  registered before BLS breaks. The defence is registering early.
- **The program's upgrade authority** can rewrite every rule. Until it is a
  post-quantum key or removed (program made immutable), the guarantee rests
  on whoever holds it.
- **Snapshot boot.** A node started from a snapshot holds up to 512
  `SlotHashes` entries it did not compute, and nothing over RPC says where
  they end. The sidecar signs a window only if both its checkpoint block and
  the block that closes it are newer than the session's baseline, the newest
  finalized slot of the session's first poll (see
  [sessions](#operator-guide)). So a restart costs a few checkpoints, never a
  signature over a hash the node did not compute.
- **Root only after replay.** Both clients root (and so list in `getBlocks`
  at `finalized` commitment) only blocks they replayed themselves; this was checked in their code (split
  design, Appendix A) and is re-checked on each new major client version.
- **Agave's `finalized` is not its root**: it moves on a finalization
  certificate alone. The sidecar's rooted check (`getBlocks`) closes this.

## Registry

| Instruction | Authorized by | Effect |
|---|---|---|
| `register` | BLS key of the vote account | First registration; `bls_recovery = 1` |
| `rotate` | Falcon signature, current key | Replace the key now, at most once per 10,000 slots (counted from when the current key was installed, registration included); clears any pending re-registration |
| `request_reregister` | BLS key of the vote account | Start a delayed replacement (fails if `bls_recovery = 0`) |
| `cancel_reregister` | Falcon signature, current key | Clear the pending request |
| `finish_reregister` | anyone, from `pending_epoch + 3` | Install the key matching the pending hash; `counter` increases |
| `set_bls_recovery` | Falcon signature, current key | Turn BLS recovery off, for good; clears any pending request |

Every signed message is `"pq-quorum-<action>-v1" ‖ program ‖ vote ‖ … ‖ counter`
and the per-key `counter` increases on each signed action, so a signature
cannot be replayed against the same key on the same cluster.
The `pq-quorum-` prefix is kept from the project's earlier name for compatibility
with existing registrations.

**Cross-cluster caveat.** `program` does not separate clusters: devnet and
mainnet use the same program id (`Afterg1owgMvi2UpoXsuQUsFYPEXR7MXJQfv3T5B1xGQ`).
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
Falcon key. This is one way: nothing turns recovery back on, not even the Falcon
key, so a thief of it cannot reopen the BLS route. From then on only `rotate`
changes the key; a lost Falcon key is unrecoverable.

Measured: `register` about 275k-302k CU (1,852 B transaction; live, see
[Live runs](#live-runs)), `rotate` about 231k CU (Mollusk).
`request_reregister` runs the same BLS check as `register`.

## Quorum lifecycle

Operating model: validators run a sidecar that signs the checkpoints of the
coordinator's **cadence** (every slot that is a multiple of 64 by default,
about 12.8 s apart at 200 ms blocks) and sends the
Falcon signature to Blueshift's API. The API also submits their BLS
registrations. It accumulates signatures per checkpoint and submits the
quorum once 60% of stake has signed, and drops a checkpoint once it is 448
slots old (`CANDIDATE_LIFETIME`). Onchain, `open` only requires the slot to
be in the cluster's SlotHashes sysvar (the newest 512 slots); the program
does not know the cadence at all.

**The cadence.** Sidecars must agree on which slots to sign, or their
signatures spread over different slots and none reaches 60%; and signing
every slot would flood the verifier. So the coordinator announces a cadence
at `GET /v1/cadence`: `{modulo}`, and the checkpoints are exactly the slots
with `slot % modulo == 0` (32 to 4,096; 64 unless the operator sets
`CADENCE`). A skipped multiple has no checkpoint: that window is simply not
finalized, and the next multiple is the next chance. It is set once
and rarely changed: a change takes effect when the coordinator restarts with
it, and costs at most the checkpoint in flight. A sidecar fetches it when it
starts, at each new session, when the coordinator restarts (a new boot id)
and every minute, signs nothing until it has one, refuses one out of bounds,
and treats a 404 (an older coordinator) as 64. (A 0.2.0 coordinator's
`{window}`, which meant the last block of each window, is refused.)
The coordinator verifies only the cadence's checkpoints: it refuses any
other slot before looking at the signature.
Anyone can run a coordinator with a more or less aggressive cadence and
point sidecars at it; the program does not care.

1. `init_latest`, once: creates the `Latest` PDA `["latest"]`.
2. `open(message)`: creates `Quorum` at `["quorum", slot LE, sha256(message)]`
   against whichever of `current` / `previous` holds the slot's epoch
   (`count > 0`); it stores the epoch, the total stake and that address.
   The message's `(slot, bank_hash)` must be in this cluster's SlotHashes
   sysvar (read with `sol_get_sysvar`), else `UnknownSlotHash` (25): devnet
   and mainnet share the program id, so this keeps another cluster's
   message from being opened, and proves the bank hash onchain.
3. `verify`, repeatedly: up to 5 `(rank u16, signature[666])` items with the
   signers' `FalconKey` accounts, and `current` or `previous`: whichever now
   holds the quorum's epoch with the same total stake (after the stakes
   program rotates, the set is in `previous`; the address recorded at open
   need not match). A key can only add its rank for a slot at or after the one
   it was registered at. Already-signed ranks are skipped, so racing
   cranks do not fail. Verifying after finalization is allowed and adds
   signers. The batch that reaches 60% advances `Latest` if the slot is newer.
4. `close`: once `Latest` has a newer slot, anyone can close a quorum; rent
   returns to its opener. It can never be opened again: `open`
   refuses a slot at or below `Latest`'s. Until something newer is final, an
   unfinished quorum stays open and can still finalize: `open` already checked
   its bank hash. Registry accounts and `Latest` are never closed.

Several quorums can exist for one slot (different messages). With a 60%
threshold two can both finalize only if more than 20% of stake equivocated.

Cost: a verify transaction carries 5 signatures, about 840k-918k CU and 3,821 B
(TXv1, no lookup tables); one signature is about 167k-185k CU and 1,017 B. On
mainnet (690 validators) 58 signers reach 60%, so a quorum is about 12 verify
transactions (plus `open`, 410 B: 5,302 CU in Mollusk, 5.8k-6.9k CU live, the
rest being the `SlotHashes` search), about 10.7M CU, plus about 0.0011
SOL rent until the coordinator closes it, 640 slots after a newer quorum is
`Latest` (about eleven quorums, 0.012 SOL, held at a time). At one
checkpoint per 64 slots that is about 170k CU per block on average.

**Epoch-boundary gap.** A checkpoint in epoch E can only finalize once the
epoch-stakes `current` account holds E (`open` checks the slot's epoch;
`previous` holds E-1). The production crank runs every 30 minutes, so up to
about 30 minutes of checkpoints at the start of each epoch (about every
26 hours) expire unfinalized: the coordinator answers 503 `NoStakeSet` and counts
`afterglow_coordinator_epochs_without_stake_set_total`, the sidecars retry until
the checkpoint is 448 slots old. Accepted for now; an epoch-boundary crank
would close the gap.

## Operator guide

The sidecar runs next to an unmodified validator. There is one binary per
client; build and install the one your node runs. They share everything
that keeps a signature safe (sessions, the rooted check, the slot record,
kept posts, the key commands) and differ only in how they learn what their
node rooted (spec 6.1):

- **`afterglow-agave`**: the node's JSON-RPC. Start the validator with
  `--rpc-port` and keep RPC on localhost (`--rpc-bind-address 127.0.0.1`).
  Config `/etc/afterglow/agave.toml`. Described below.
- **`afterglow-firedancer`**: `afterglow-fd-tap`, which reads the replay
  tile's rooted blocks from Firedancer's shared memory, read-only. No RPC
  needed. Config `/etc/afterglow/firedancer.toml`. See
  [Firedancer](#firedancer) below.

The Afterglow program is `Afterg1owgMvi2UpoXsuQUsFYPEXR7MXJQfv3T5B1xGQ` on
mainnet-beta, devnet, testnet and edgenet (see [Deployments](#deployments)).
Each cluster has its own coordinator and genesis hash:

| Cluster | `genesis_hash` | Public RPC (Firedancer's optional `rpc` only) |
|---|---|---|
| mainnet-beta | `5eykt4UsFv8P8NJdTREpY1vzqKqZKvdpKuc147dw2N9d` | `https://api.mainnet-beta.solana.com` |
| devnet | `EtWTRABZaYq6iMfeYKouRu166VU2xqa1wcaWoxPkrZBG` | `https://api.devnet.solana.com` |
| testnet | `4uhcVJyU9pJkvQyS88uRDiswHXSCkY3zQawwpjk2NsNY` | `https://api.testnet.solana.com` |
| edgenet | `AE5oKD8UMTERYvmqBFaUepp6YFXUHzaeZfsxm4swKqFC` | `https://edgenet.solana.com` |

### Install and run (systemd)

On the validator's host (Linux, systemd), from a clone of this repository,
with a Rust toolchain for the user running `sudo`. `install.sh` builds the
binary, creates the service user and directories, installs the example
config (never over an existing one) and the systemd unit, runs `check`, and
prints these same next steps. It does not start anything. `--dry-run`
prints every action and file without changing anything.

**Agave**, as a dedicated `afterglow` user:

```sh
sudo scripts/install.sh agave
sudoedit /etc/afterglow/agave.toml            # coordinator, vote, genesis_hash, rpc (your node)
sudo -u afterglow afterglow-agave keygen --out /var/lib/afterglow   # prints the key file, <name>.json
sudoedit /etc/afterglow/agave.toml            # falcon_key = the printed path
sudo afterglow-agave register --voter <authorized-voter.json> --vote <VOTE> \
  --falcon /var/lib/afterglow/<name>.json --coordinator <COORDINATOR URL>
sudo systemctl edit --full afterglow-agave    # After=: your validator's unit
sudo -u afterglow afterglow-agave check       # every line "ok"
sudo systemctl enable --now afterglow-agave
journalctl -u afterglow-agave -f
```

**Firedancer**, as the validator's own user (the `user` in its Firedancer
config; never root). `--fd-src` is your Firedancer checkout **at the exact
commit the validator runs**, built (`./deps.sh` and `make`); the tap is
built there and installed root-owned at
`/usr/local/libexec/afterglow/afterglow-fd-tap`:

```sh
sudo scripts/install.sh firedancer --fd-src ~/firedancer --user <validator user>
sudoedit /etc/afterglow/firedancer.toml       # coordinator, vote, genesis_hash, fd_config_path
sudo -u <validator user> afterglow-firedancer keygen --out /var/lib/afterglow   # prints the key file, <name>.json
sudoedit /etc/afterglow/firedancer.toml       # falcon_key = the printed path
sudo afterglow-firedancer register --voter <authorized-voter.json> --vote <VOTE> \
  --falcon /var/lib/afterglow/<name>.json --coordinator <COORDINATOR URL>
sudo systemctl edit --full afterglow-firedancer   # After=: your validator's unit
sudo -u <validator user> afterglow-firedancer check   # starts the tap once, then stops it
sudo systemctl enable --now afterglow-firedancer
journalctl -u afterglow-firedancer -f
```

Rerun `install.sh` to upgrade (and with `--fd-src` after every Firedancer
upgrade: the tap must match the validator's commit), then
`systemctl restart` the service. A rerun keeps your config and your unit,
edits included; delete the unit first to get the packaged one. The units
(`packaging/systemd/`) run `Restart=always` with `NoNewPrivileges`,
`ProtectSystem=strict`, `ProtectHome`, `PrivateTmp` and only
`/var/lib/afterglow` writable; they log to the journal. Example configs with
every key explained are in `packaging/config/`. The Firedancer unit has
`ProtectHome=read-only`, not `yes`, because Firedancer keeps its ledger, with
the `genesis.bin` the tap reads, under `/home` by default.

**In one directory, without systemd or root** (Agave; to try it out, or to run
it under your own supervisor). Run it as the user that will run the sidecar:

```sh
mkdir afterglow && cd afterglow
afterglow-agave init      # asks for your node's RPC URL, vote account and voter keypair
afterglow-agave check
afterglow-agave run
```

`init` asks your node which network it is on, makes the Falcon key, writes
`agave.toml` and, given the voter keypair, registers the key. It checks
everything first and never overwrites a config or key. For scripts, every
question is a flag, and `--json` prints one JSON object (`config`, `falcon_key`,
`key_name`, `network`, `coordinator`, `vote`, `registered`,
`registration_error`) and asks nothing:

```sh
afterglow-agave init --dir /srv/afterglow --rpc http://127.0.0.1:8899 --vote <VOTE> --voter <authorized-voter.json> --json
```

It exits non-zero if anything fails, including a registration that was asked
for. Without `--config`, the commands use the `agave.toml` in the current
directory if it belongs to you, or else `/etc/afterglow/agave.toml`.

**With cargo only.** The binary alone, without a clone, from crates.io or from
GitHub (the same code; `version` prints the commit either way). Pick a GitHub
release from the `sidecar-v*` tags:

```sh
cargo install --locked afterglow-agave
# or
cargo install --locked --git https://github.com/blueshift-gg/afterglow --tag <sidecar-vX.Y.Z> afterglow-agave
```

Then set it up with `init` (above), or use it to upgrade an installed service:

```sh
~/.cargo/bin/afterglow-agave version
# To upgrade the service: it runs a root-owned copy, not the one in your home.
sudo install -o root -g root -m 0755 ~/.cargo/bin/afterglow-agave /usr/local/bin/afterglow-agave
sudo systemctl restart afterglow-agave
```

`afterglow-firedancer` installs the same way, but still needs the tap, which
`install.sh --fd-src` builds. A first install is better done with `install.sh`
from the same tag: cargo does not create the service user, the locked-down key
directory, the config or the sandboxed unit.

**`check`** verifies everything `run` needs and signs nothing: the config
parses, the key files are a matching Falcon-512 pair, the key's directory
takes a new file and its slot record parses, no sidecar holds the lock,
`metrics_bind` is free, the source works (Agave: RPC is on `genesis_hash`'s
cluster and answers for `SlotHashes` and `getBlocks`;
Firedancer: the tap and the validator's config pass the trust checks, the
tap starts, says hello and reports `genesis_hash`, then is stopped), the
coordinator answers `/v1/boot`, and the vote's `FalconKey` holds the local
key (`unknown`, not a failure, with no `rpc`). It prints one line per check
and exits non-zero if any failed. Run it as the service user: the lock
check fails while the service itself runs.

**From `afterglow-sidecar`.** That binary is gone. Its config is refused
with a message naming the binary it belongs to: rename `server` to
`coordinator`, drop `client` (and `fd_tap_path`: the tap's path is fixed),
and move the file to `/etc/afterglow/agave.toml` or
`/etc/afterglow/firedancer.toml`. The key, slot record and kept posts stay
valid where they are; `falcon_key` points at them (a key pair in the old `falcon.key` and
`falcon.key.pub` form still loads; see [Falcon key files](#falcon-key-files)).

The `agave` adapter calls only `getAccountInfo` (`SlotHashes`, at `finalized`),
`getBlocks` (at `finalized`) and `getGenesisHash`, plus `getAccountInfo` on
its own `FalconKey`. Every 3 seconds it reads the `SlotHashes` sysvar with
`getAccountInfo` at `finalized` commitment. The entries are the finalized
bank's ancestors' `(slot, bank hash)`, newest first, so each entry is the
parent of the one before it.

**The checkpoint rule.** An entry whose slot is a multiple of the cadence's
modulo (by default `slot % 64 == 0`) is a checkpoint. With blocks 62 and 65
and none between, 64 was skipped and its window has no checkpoint. The
block after the checkpoint must itself be in `SlotHashes`, which delays each
signature by about one block.

**Sessions.** The sidecar signs only blocks it watched its node replay. A
session starts when the sidecar starts and again after any failed poll; its
first poll sets a baseline and signs nothing. After that, a checkpoint is
signed only if both it and the block after it are newer than the
baseline. On Agave the baseline includes the block after the newest
`SlotHashes` entry: a bank's `SlotHashes` ends at its parent, so that block
is the bank the first poll read, possibly the snapshot's own. A node booted from a snapshot holds up to 512 `SlotHashes` entries
it never computed, and nothing over RPC says where they end, so checkpoints
that were final while the sidecar or its node was down are never signed: a restart
costs a few checkpoints, never a signature over a hash the node did not
compute.

**Rooted check.** Before signing, the sidecar also asks `getBlocks` at
`finalized` commitment whether the node rooted both the checkpoint and the
block after it. If not, it signs nothing that poll and retries on the next.

### Firedancer

Firedancer's RPC tile answers HTTP 501 to `getBlocks` (and to most methods
that write or scan), so the `agave` path cannot run there: its rooted check
never passes and it signs nothing. `afterglow-firedancer` runs
`afterglow-fd-tap --config <validator config> tap` instead. The tap
rebuilds the validator's topology from its config like `firedancer monitor`,
maps the replay tile's `replay_out` link read-only (the pages are mapped
`PROT_READ`) and polls it as an unregistered consumer, so the validator
never waits on it. It streams each replayed block (`slot_completed`: slot,
parent, block id, parent block id, bank hash) and each new root
(`root_advanced`). Firedancer roots a block only when it is both finalized
and replayed by this node (`try_advance_root`), so on each new root the
sidecar walks the block ids back to the previous root and signs the
windows closed on that path, with the same sessions, baseline and slot
record as on Agave. If the tap is overrun, exits, sends anything it cannot
parse, or a root's bank hash differs from its replayed block's, the session
ends and a new tap starts with a new baseline. The genesis hash comes from
the validator's own `genesis.bin`, which the tap hashes; a mismatch with
`genesis_hash` stops the sidecar.

Build the tap inside your Firedancer checkout, **at the exact commit the
validator runs** (it reads the validator's memory with the struct layouts it
was compiled with, and refuses to attach to another commit or topology
layout). Rebuild it whenever you upgrade Firedancer:

```sh
# What `scripts/install.sh firedancer --fd-src <checkout>` does for the tap:
bin=$(/path/to/afterglow/firedancer-tap/build.sh <checkout>)   # prints the binary's path
sudo install -d -o root -g root -m 0755 /usr/local/libexec/afterglow
sudo install -o root -g root -m 0755 "$bin" /usr/local/libexec/afterglow/afterglow-fd-tap
```

`build.sh` copies `firedancer-tap/` to `src/app/afterglow-fd-tap/` and runs
`make afterglow-fd-tap`; nothing else in the checkout changes. Run
`afterglow-firedancer` as the validator's user (the tap must read the
validator's hugetlbfs files). The validator needs no RPC tile for the
sidecar.

The sidecar signs whatever the tap reports, so the tap has **one fixed
path, `/usr/local/libexec/afterglow/afterglow-fd-tap`**, which no config key
changes, and it must be **owned by root** and read-only. At startup (and in
`check`) the sidecar resolves symlinks and refuses a tap that is not owned
by root (a tap the validator's user owns could be replaced by that user),
is writable by group or others, or sits under a directory, up to `/`, with
either fault. The validator's Firedancer config (`fd_config_path`) gets the
same check, except that the validator's user may own it: it names the
workspace and `genesis.bin` the tap reads, so whoever can write it could
point the tap at a forged workspace. The tap logs to stderr only (the
sidecar's journal); it never writes the validator's `[log] path`. To keep
its own log file, pass `--log-path` when running it by hand. A tap that
fails, or cannot be started, is restarted after 3 s, doubling to 60 s, and
the wait is logged once.

```toml
# /etc/afterglow/firedancer.toml: the shared keys (below), and
fd_config_path = "/etc/firedancer/config.toml"   # the validator's own config
# rpc = "https://api.devnet.solana.com"   # optional: any RPC of the cluster, read only
#                                         # for the FalconKey alarm (pending
#                                         # re-registration, key mismatch)
```

Tested with Firedancer v26.12.2 (`afdbf90`), full client, Alpenglow, in a
mixed cluster with Agave 4.4.1: see
[Firedancer, 2026-12-30](#firedancer-2026-12-30-mixed-cluster-tap).

### Both clients

**Point `rpc` at your own node** (`agave`). The sidecar signs what that node calls
finalized; anyone else's node could have you sign another chain. It reads the
genesis hash before each signature and exits unless it equals `genesis_hash`,
so a restart on the wrong cluster fails too.

The signed message is 94 bytes:

| Offset | Bytes | Field |
|---|---|---|
| 0 | 21 | `afterglow-attestation` |
| 21 | 1 | version, 2 |
| 22 | 32 | genesis hash |
| 54 | 8 | slot, u64 LE |
| 62 | 32 | bank hash |

The sidecar signs each checkpoint once and POSTs it to
`<coordinator>/v1/attestations`. Before signing it writes the slot to `<vote>.slot` beside the key file (fsynced) and
never signs in that window of the cadence, or an older one, again: a restart, a rotated key,
or a validator that comes back on another fork, cannot make it sign two blocks
for one window. Keep that file with the key; the directory must be writable,
or the sidecar does not start. The key file and `<vote>.slot.lock` are locked
while the sidecar runs, so a second sidecar on the same key, or with another
key for the same vote in the same directory, is refused. A 2xx or 409
(already stored) counts as accepted. Transport errors, 5xx, 408, 425
(`TooNew`) and 429 are retried with backoff until the checkpoint is 416 slots behind the
finalized tip (448, `CANDIDATE_LIFETIME`, less the 32 slots by which the
finalized slot trails the confirmed one the coordinator counts). A 422
`NotNewerThanLatest` or `TooOld` means the coordinator already has it or has
moved past it: it is logged at info level and counted in `posts_stale`. Any
other 4xx is a permanent rejection: it is logged at error level and not
retried. Among them is 422 `NotACheckpoint`: the slot is not a checkpoint on
the coordinator's cadence, so the sidecar and the coordinator disagree on it
(see `GET /v1/cadence`).

#### Falcon key files

A Falcon key is one JSON file: an array of the 1281 secret-key bytes, mode
0600, which `keygen` never overwrites. `keygen --out <dir>` (or no `--out`)
writes `<dir>/<name>.json`, where `<name>` is the base58 SHA-256 of the public
key; `--out <other path>` writes exactly that path. Filenames are never
checked: the hash name is only `keygen`'s default. `afterglow-agave pubkey
<file>` prints `<name>`; `pubkey <file> --out <name>.pub.json` writes a public-key
export (a 897-byte array) that `--new-falcon` accepts in place of a key.

The old PQClean pair (`falcon.key` and `falcon.key.pub`, raw bytes) still
works everywhere; a `.pub` beside it must match, and a missing one is derived.

**Run `run`, `check`, `status` and `pubkey` as the sidecar's service user**
(`afterglow` by default; for a Firedancer install, the `User=` of its systemd
unit), e.g. `sudo -u afterglow ...`. A JSON key holds its public key inside the secret file, so
these commands read the secret file; there is no separate public file to read
as another user. A raw key with its `.pub` behaves as before.

**Reporting a problem?** Include the output of `afterglow-agave version` (or
`afterglow-firedancer version`), such as `afterglow-agave 0.1.0 (ce34794464
2027-01-02)`: the version, commit and its date, with `modified` if it was built
from uncommitted changes. `run` logs the same line first. A build without a git
checkout says `unknown commit` unless `AFTERGLOW_COMMIT` was set for it.

Both binaries have the same key commands; `afterglow-agave` is shown below,
and `afterglow-firedancer` takes the same arguments. By hand, without
`install.sh`:

```sh
cargo build --release -p afterglow-agave        # or -p afterglow-firedancer

# 1. A Falcon-512 key: one JSON file, <name>.json, where <name> is the base58 SHA-256 of the
#    public key. keygen prints the path it wrote (a directory --out, or none for the current
#    directory, gets <name>.json; any other path is used as given).
afterglow-agave keygen --out /var/lib/afterglow

# 2. Register it, authorized by the vote account's Alpenglow BLS key (derived from the
#    authorized voter keypair). The coordinator submits and pays for the transaction.
afterglow-agave register --voter voter.json --vote <VOTE> \
  --falcon /var/lib/afterglow/<name>.json --coordinator <URL>
#    Or sign offline and let anyone submit the JSON to POST /v1/registrations:
afterglow-agave register --voter voter.json --vote <VOTE> --falcon <name>.json --out reg.json

# 3. Check, then run (the default command; default config /etc/afterglow/agave.toml).
afterglow-agave check --config /etc/afterglow/agave.toml
afterglow-agave run --config /etc/afterglow/agave.toml
```

The coordinator only registers votes in the current epoch's stake set (404
`NotStaked` otherwise). Per vote per epoch it submits at most one
BLS-authorized transaction (`register`, `request_reregister`, and the
`finish_reregister` that completes one; 429 `EpochLimit`). Falcon-signed
actions have only the program's limits, such as one `rotate` per 10,000 slots
(422 `TooEarly`), and nothing the BLS key signs can use them up. Each transaction is simulated first, so one the program would reject
costs nothing. A BLS-authorized one that still fails onchain uses the allowance
up (the payer paid for it); one that was never confirmed does not.

Key commands, all signed by the current Falcon key and submitted through the
coordinator (they read the `FalconKey` counter over `--rpc` and refuse to sign if
`--falcon` is not the registered key):

```sh
afterglow-agave rotate --falcon <name>.json --new-falcon new.json --vote <VOTE> --coordinator <URL> --rpc <RPC>
afterglow-agave disable-bls-recovery --falcon <name>.json --vote <VOTE> --coordinator <URL> --rpc <RPC>
afterglow-agave cancel-reregister    --falcon <name>.json --vote <VOTE> --coordinator <URL> --rpc <RPC>
```

A lost Falcon key (only while BLS recovery is enabled) is replaced with the
voter's BLS key, in two steps two full epochs apart (a request in epoch `E`
finishes from `E + 3`):

```sh
afterglow-agave request-reregister --voter voter.json --vote <VOTE> --new-falcon new.json --coordinator <URL> --rpc <RPC>
afterglow-agave finish-reregister  --vote <VOTE> --new-falcon new.json --coordinator <URL>
```

`--new-falcon` takes a key file or just its public-key export
(`afterglow-agave pubkey <name>.json --out new.pub.json`), so the new secret
key need not be on the host that holds the voter key. For a voter key kept offline, give
`--counter <n> --out request.json` in place of `--rpc` and `--coordinator`, and
POST the file to `/v1/key-actions`. While a request is pending the program
takes no second one in the same epoch: every request bumps the counter the
Falcon key signs over, and this keeps a stolen BLS key from outrunning
`disable-bls-recovery`. When the coordinator answers `"confirmed": false` the
command says so; check the signature before acting on it.

`run` reads its own `FalconKey` once a minute
and, while a re-registration is pending, logs an error and sets
`afterglow_sidecar_pending_reregister` to 1. Alert on it: unless you
requested it, someone holds your BLS key, and `disable-bls-recovery` refuses
them for good. It also sets `afterglow_sidecar_key_mismatch` to 1 while the
registered key is not the one the sidecar loaded (a takeover that finished,
or a rotation `falcon_key` was not updated for).

**BLS recovery advice.** Registration starts with BLS recovery enabled, so a
lost Falcon key can be replaced through the vote account's BLS key (with the
two-epoch delay above). Disable it only after you have seen your Falcon key
work: the sidecar's `afterglow_sidecar_posts_ok` rising, and your rank set in
finalized quorums (`Quorum::has_signed`). Once disabled, only `rotate` (signed
by the current Falcon key) changes the key, and a lost Falcon key is
unrecoverable. Back up the key file before you disable it.

Config (TOML), `/etc/afterglow/agave.toml`; `firedancer.toml` has the same
keys with `rpc` optional, plus `fd_config_path` (above). Unknown keys are
refused.

```toml
coordinator = "https://afterglow.example.com"
vote = "<vote account>"
falcon_key = "/var/lib/afterglow/<name>.json"   # the file keygen printed
rpc = "http://127.0.0.1:8899"                  # your own node (required for agave)
genesis_hash = "<base58>"                      # startup and signing fail if the node disagrees
metrics_bind = "127.0.0.1:9464"                # /health and /metrics (this default)
```

Metrics (`afterglow_sidecar_*`): `windows_signed`, `sessions`, `posts_ok`,
`posts_failed` (each failed attempt), `posts_rejected`, `posts_stale` (422
`NotNewerThanLatest` or `TooOld`: benign, common after a coordinator
restart, not counted as rejected), `posts_expired`,
`last_root_slot`, `pending_reregister`, `key_mismatch`, `reposts`,
`rooted_check_waits`, and for `firedancer` `source_down` (1 while no tap is
attached), `fd_tap_starts`, `fd_session_resets` (gap, tap exit, bad record,
bank hash mismatch) and `fd_bank_hash_mismatches`. `/health` returns 503 if
the finalized tip has not advanced in 30 s, if checkpoints have waited on
the rooted check for 120 s without one passing (`rooted check failing for
<n>s`), if the tip has moved 640 slots with nothing signed, or while the
Firedancer tap is down.

The sidecar keeps every attestation it posted for 416 slots (finalized tip), also in
`<vote>.posts.json` beside the slot record, so they survive its own restart
(an unreadable file is ignored with a warning). At start it sends every
kept post once more, so a signature still retrying when the sidecar stopped
is not lost. When the coordinator answers
with a `boot_id` it has not seen before (it restarted and lost its in-memory
candidates), it posts them again, skipping any still being delivered; this
re-sends existing signatures and never signs anything twice. The answer to a
post comes only a window later, so while it keeps any post the sidecar also
asks `GET /v1/boot` on every poll (in the background, 2 s timeout; a failed
probe is ignored), and a restart is noticed within about 3 s.

<a id="lock-prompt"></a>**Lock prompt.** Once the coordinator answers
`lock_recommended: true` (one of this vote's signatures is in a finalized
quorum while its key still has BLS recovery on), the sidecar logs at warn
level, once per run:

```
Falcon key proven onchain; lock it against BLS takeover: afterglow-agave disable-bls-recovery --key /var/lib/afterglow/<name>.json --vote <VOTE> --coordinator <URL> --rpc <RPC URL>
```

(`afterglow-firedancer` names itself.) Locking stays a manual step: a locked key that is lost cannot be recovered
(see the [BLS recovery advice](#operator-guide) above, and back up the key
first).

`afterglow-agave status` (or `afterglow-firedancer status`) reads the vote's `FalconKey` over
`rpc` and prints:

```
vote: <VOTE>
falcon key: <name: base58 SHA-256 of the public key>
registered slot: <slot>
bls recovery: on | off
pending re-registration: none | epoch <E>
onchain key: matches the loaded key | DIFFERS from the loaded key (onchain <name>)
last signed checkpoint finalized: <slot> | none yet | unknown
```

`bls recovery: off` with no pending re-registration means the key counts
toward `locked_stake`. The last line asks the coordinator
(`GET /v1/checkpoints/{slot}`) about the newest 16 of the posts kept in
`<vote>.posts.json` and names the newest one `finalized` over the same
message. The coordinator only holds the last 448 slots since its last start,
so an older finalization shows as `none yet`; `unknown` means the
coordinator could not be reached. It never makes `status` fail.

## Coordinator guide

`afterglow-coordinator` collects the sidecars' attestations, checks each against
the signer's registered Falcon key and the epoch's stake set, keeps
candidates for 448 slots and, with a payer configured, finalizes them
onchain: `open`, then the `verify` batches of up to five signatures, eight
transactions at a time, highest stake first, for the newest candidate
holding 60% of stake. It
closes the quorums it opened (rent back to the payer): one that lost its slot
(not final, `Latest` reached the slot) at once, a final one once `Latest` is
640 slots past it (until then it stays readable), and
submits registrations and key actions for validators after checking
everything the program would check. State is in memory. Every answer to
`POST /v1/attestations` carries a `boot_id`, random per process, and a
sidecar that sees a new one re-posts the signatures it holds for the last 416
slots. Sidecars also poll `GET /v1/boot`, so they re-post within a poll of
the restart, before the next window's checkpoint competes with the one that
was being collected (see [Live runs](#runs-for-the-split-design-2026-12-30)).
Quorums the payer opened are found again onchain.

Each candidate moves `pending` → `final_offchain` (verified signatures hold
60% of the epoch's stake, before any transaction lands) → `finalized`
(`Latest` is or was its quorum). It ends `superseded` when `Latest` reaches
its slot with another bank hash or passes it (the program finalizes only
forward, one bank hash per slot), or `expired` when finalizing keeps failing
or its quorum can no longer be opened (more than 448 slots behind the tip, or
`open` failed `UnknownSlotHash`). Quorums are opened only for slots newer
than `Latest`.

```sh
cargo build --release -p afterglow-coordinator
afterglow-coordinator --config /etc/afterglow/coordinator.toml   # this default path, read if it exists
RPC_URL=https://<rpc> afterglow-coordinator                       # or from the environment alone
```

`RPC_URL`, `GENESIS_HASH`, `PAYER` (the keypair file's path), `PRIORITY_FEE`
and `LOW_BALANCE_LAMPORTS` override the file's `rpc`, `genesis_hash`, `payer`,
`priority_fee` and `low_balance_lamports`; empty values count as unset. With
`RPC_URL` set the file is optional. The cluster deploy uses only these.

On SIGTERM or Ctrl-C it stops taking connections and exits once the requests
in flight finish, or after 5 s (open `/v1/stream` responses never finish).

Config (TOML):

```toml
rpc = "https://<rpc>"                    # may carry an API key; never logged
bind = "0.0.0.0:8080"                    # this default
genesis_hash = "<base58>"                # optional; startup fails if RPC disagrees
payer = "/etc/afterglow/payer.json"      # optional; without it the coordinator only ingests
priority_fee = 0                         # total lamports per transaction
ip_rate = [50, 200]                      # attestation posts per client IP: per second, burst
vote_fetch_rate = [1, 5]                 # FalconKey fetches per vote
refetch_rate = [100, 200]                # FalconKey fetches in total
paid_ip_rate = [1, 5]                    # registrations / key actions per client IP
paid_rate = [1, 10]                      # registrations / key actions in total
trusted_proxies = []                     # e.g. ["10.0.0.0/8", "fd00::/8"]; see below
low_balance_lamports = 1000000000        # /health is 503 below this payer balance (this default)
```

**Behind a reverse proxy.** The per-IP limits (`ip_rate`, `paid_ip_rate`)
key on the TCP peer, and `X-Forwarded-For` is ignored by default because any
client can send it. Behind a load balancer or reverse proxy, list its
addresses (IPs or CIDRs) in `trusted_proxies`: only for connections from one
of them, the client IP is the right-most `X-Forwarded-For` address that is
not itself a trusted proxy (left-most entries are client-supplied and are not
believed). If the proxy does not send `X-Forwarded-For`, or you leave
`trusted_proxies` empty, every client shares the proxy's IP and its bucket:
raise `ip_rate` (and `paid_ip_rate`) to cover all sidecars together, or
attestation posts will be answered 429.

Endpoints (errors are `{"code": "<Code>", "message": "..."}`):

| Endpoint | Answers |
|---|---|
| `POST /v1/attestations` `{vote, slot, message, signature}` (hex) | 202 `{signed_stake, total_stake, boot_id, lock_recommended}` stored; 409 already stored (same body); `boot_id` is random per process, so sidecars re-post their signatures when it changes; `lock_recommended` is true once one of the vote's signatures is in a finalized candidate while its key still has BLS recovery on; 400 malformed or slot mismatch; 422 wrong cluster, more than 448 slots behind the tip, not newer than `Latest`, not a multiple of the cadence's modulo (`NotACheckpoint`), bad signature, or a third candidate for one checkpoint; 425 more than 64 slots ahead of the tip the coordinator sees (retry); 404 vote not in the epoch's stake set, or no Falcon key registered by the message's slot; 503 no stake set for the epoch yet, RPC down or key changed mid-check (retry); 429 rate limited |
| `POST /v1/registrations` (`SignedRegistration`, from `register --out`) | 202 `{signature, confirmed}`; 400 malformed; 404 not in the current stake set; 409 already registered; 422 the program would reject it (bad signature or hints, bad key, no BLS key) or did; 429 rate limited or already one with this authorization this epoch; 503 RPC down, no stake set, or no payer |
| `POST /v1/key-actions` `{vote, action}` (rotate, set/clear BLS recovery, request/cancel/finish re-registration) | as registrations; 404 also for an unregistered vote; 422 also for recovery disabled, nothing pending, wrong pending key, or too early |
| `GET /v1/cadence` | 200 `{modulo}`: the checkpoint cadence sidecars sign on, the slots that are multiples of `modulo` (env `CADENCE`); served from memory |
| `GET /v1/boot` | 200 `{boot_id}`, the same value attestation answers carry; served from memory (no RPC), for sidecars to notice a restart |
| `GET /v1/latest` | 200 `{slot, quorum, message_hash}` (the onchain `Latest`; slot 0 before the first quorum); 404 `Latest` not initialized; 503 RPC down |
| `GET /v1/checkpoints/{slot}` | 200 `{slot, message_hash, bank_hash, signed_stake, locked_stake, signers, total_stake, state}`; `state` is `pending` (below 60%), `final_offchain` (verified signatures hold 60%), `finalized` (`Latest` is or was its quorum), `superseded` (`Latest` reached the slot with another bank hash, or passed it) or `expired` (given up after repeated failed finalizations, or its quorum can no longer be opened: more than 448 slots old, or `open` failed `UnknownSlotHash`); `locked_stake` counts signers whose key has BLS recovery off and no re-registration pending; 404 no candidate |
| `GET /v1/stream` | Server-Sent Events: one `checkpoint` event at once per state change, and per stake change at most every 200 ms per candidate (the last value is always sent); `data` is `{slot, message_hash, bank_hash, state, signed_stake, locked_stake, total_stake, signers, tx?}`, `tx` being the finalizing transaction once known. Keep-alive every 15 s; a subscriber more than 1,024 events behind skips the ones it missed |
| `GET /health`, `GET /metrics` | `ok`, or 503 with the reason when RPC showed no new slot for 60 s or the payer's balance is unread or below `low_balance_lamports`; Prometheus text |

Metrics (`afterglow_coordinator_*`): `attestations_accepted_total`,
`attestations_rejected_total{code}`, `falcon_key_refetches_total`,
`equivocations_total` (a vote signed two messages for one slot),
`finalized_total`, `finalize_giveups_total`, `tx_failures_total`,
`epochs_without_stake_set_total`, `candidates`, `finalize_latency_slots`
(tip minus checkpoint slot when it finalized), `payer_balance_lamports`
(absent without a payer).

**Funding the payer.** The payer signs every transaction the coordinator sends.
Per checkpoint: `open` plus about 12 `verify` transactions on mainnet
(5,000 lamports each plus `priority_fee`), and the quorum's rent (about
0.0011 SOL) until `close` returns it about 640 slots later. Per registration: the `FalconKey` rent
(1,122 bytes, about 0.0032 SOL at mainnet rent, never returned) plus the fee. Alert on
`afterglow_coordinator_payer_balance_lamports` and on `tx_failures_total`. The
first start also sends `init_latest` if `Latest` does not exist.

### API reference

The coordinator documents itself: `GET /openapi.json` is an
OpenAPI 3.1 document and `GET /docs` a Swagger UI over it, served from
assets bundled into the binary (no network needed). Every route is there with
its real request and response types, examples, and a plain description of what
the coordinator does inside: the checks `POST /v1/attestations` runs in order,
how stake accrues to 60%, the `pending`, `final_offchain`, `finalized`,
`expired`, `superseded` states, and how `/v1/stream` coalesces events.

## API guide

`afterglow-api` (`api/`) is the read-only API of one network: checkpoint
history, validator key state (including BLS recovery), locked stake and the
live checkpoint stream, for dashboards and explorers. It holds no key and
sends no transaction. Run one per network, next to that network's
coordinator.

Where its data comes from:

- **Chain** (the source of truth). An indexer fills the gap with
  `getSignaturesForAddress` back to the last transaction it processed, then
  `getTransaction`, applying everything in order: every 30 s, whenever the
  `logsSubscribe` websocket (at `finalized`, pinged every 20 s) announces a
  program transaction, and when it errors or is silent for 60 s. A
  transaction it cannot read is retried, never skipped. It decodes the program's `FinalizedEvent` and `Signed`
  events (inner `EMIT` instructions) and the registry instructions (each
  Falcon key's history). When the RPC omits `innerInstructions`, it
  reconstructs those checkpoints from top-level `open` and `verify`
  instructions and the epoch's stake set (if recovering from an already-final
  live `Quorum` account after a missed `open` or pruned stake set, `txs`
  attributes all previously unindexed ranks on the live account—including from
  earlier or later unindexed transactions up to the read slot—to the recovery
  transaction). Failed transactions are skipped. History starts at
  `INDEX_FROM_SLOT`, the network's v2 program upgrade.
- **Snapshots** every 60 s: the epoch-stakes `current` and `previous` sets
  (each epoch stored once) and the `FalconKey` account of every known vote
  account, read at its PDA with `getMultipleAccounts` (`getProgramAccounts`
  is gone in Agave 5.0). Known: every vote account `getVoteAccounts` lists,
  every vote in a stored stake set, and every vote of the last snapshot. Keys registered before `INDEX_FROM_SLOT` get their
  history seeded from that snapshot once the indexer has caught up.
- **Coordinator** `GET /v1/stream`, passed through, for checkpoints still
  collecting or final offchain.
- **Postgres**, one database per network, so a restart resumes from the
  last processed transaction (migrations run at startup).
  Mainnet takes about 0.7 GB a year, nearly all of it checkpoints, which are
  kept for good. Transaction signatures are forgotten after two days, and a
  key keeps its newest 650 events (30 days of rotating as often as the program
  allows). `afterglow_api_db_bytes` on `/metrics` is the size.

A key is **locked** when BLS recovery is off and no re-registration is
pending. A checkpoint's `locked_stake` is the stake of its signers whose keys
were locked at the checkpoint's slot; it is **PQ-final** when that meets
60% (`locked * 10000 >= total * 6000`). A signer whose key state then is not
known yet (registered before `INDEX_FROM_SLOT`, not seeded yet) counts in
`unknown_stake`, never as unlocked: `locked_stake` is then `null`, and
`pq_final` only says `true` or `false` when the known part decides it. The
indexer stores these per checkpoint and recomputes them when their inputs
change. Reported, not enforced: unlocked keys still count toward the
program's 60%.

```sh
cargo build --release -p afterglow-api
RPC_URL=https://<rpc> COORDINATOR_URL=http://afterglow-coordinator:8080 \
DATABASE_URL=postgres://afterglow:<password>@postgres/afterglow_api_devnet \
INDEX_FROM_SLOT=<slot of the v2 upgrade> afterglow-api
```

| Variable | |
|---|---|
| `RPC_URL` | JSON-RPC (may carry an API key; never logged). Required. |
| `WS_URL` | Websocket. Default: `RPC_URL` with `http(s)` → `ws(s)`. |
| `DATABASE_URL` | Postgres. Required; `memory` keeps everything in memory instead (development only). |
| `COORDINATOR_URL` | The network's coordinator. Required. |
| `INDEX_FROM_SLOT` | First slot indexed. Required. |
| `PORT` | Default 8080. |
| `CORS_ORIGINS` | `*` (default) or comma-separated origins. |
| `BASE_PATH` | Path everything is served under, e.g. `/api` (default none). `/health` stays at the root too, and `/metrics` only there. |

The database must exist; the API creates its tables. On a running cluster
create it once, e.g. `kubectl exec` into the Postgres pod and run
`CREATE DATABASE afterglow_api_devnet;` (and a user with access to it).

| Endpoint | Returns |
|---|---|
| `GET /v1/summary` | `{registered_stake, locked_stake, total_stake, registered_stake_pct, locked_stake_pct, registered_validators, locked_validators, total_validators, epoch, latest_finalized_slot, latest_final_offchain_slot, latest_pq_final_slot}`; percentages are 0–100 with four decimals, `null` while the total is unknown |
| `GET /v1/validators` | Every registered vote account: `{vote, falcon_key_hash, registered_slot, bls_recovery, pending_reregister_epoch, counter, stake, stake_pct, last_signed_slot, locked}` |
| `GET /v1/validators/{vote}` | One of those, plus `recent: [{slot, signed}]` for the newest 50 checkpoints |
| `GET /v1/checkpoints?before=&limit=` | Finalized checkpoints newest first (limit 50, max 100): `{slot, bank_hash, quorum, epoch, state, signed_stake, locked_stake, unknown_stake, total_stake, signed_stake_pct, locked_stake_pct, pq_final, signers, txs}` |
| `GET /v1/checkpoints/{slot}` | One, with `signers: [{rank, vote, stake, locked_at_the_time}]` (`null`s when the epoch's stake set is unknown to the API) |
| `GET /v1/pending` | Checkpoints still collecting signatures offchain, newest slot first: `{slot, message_hash, bank_hash, state, signers, signed_stake, signed_stake_pct, locked_stake, locked_stake_pct, total_stake, threshold_pct}`, `state` being `pending` (below 60%) or `final_offchain` (at or above, not yet onchain) |
| `GET /v1/stream` | The coordinator's SSE stream; a new subscriber first gets the latest event of every live candidate |
| `GET /health`, `GET /metrics` | 503 when the indexer last caught up to a new finalized slot more than 5 minutes ago or the coordinator stream is down; Prometheus text |

Errors are `{"code", "message"}` JSON (400 for query or path values that do
not parse). `GET /openapi.json` and `GET /docs` (Swagger UI, bundled)
document every route, its types and where each figure comes from.

Tests: `cargo test -p afterglow-api`. The Postgres store tests also run when
`TEST_DATABASE_URL` points at a throwaway server (each test creates its own
database there).

## Client crate (`crates/afterglow-client/`, `afterglow-client`)

For the sidecar and API; there is no standalone CLI.

- `ix`: instruction builders for all ten instructions and PDA helpers.
- `registration`: derive the BLS key from the voter keypair
  (`derive_from_signer(voter, b"alpenglow")`), sign register/re-register
  messages with their hash-to-G2 hints (`sign_register`, `sign_reregister`;
  serializable, so a validator can sign offline and anyone can submit), and
  Falcon-signed payloads for rotate, cancel and recovery. The hints are 576
  bytes: `y0 ‖ inv_sswu0 ‖ y1 ‖ inv_sswu1 ‖ slope ‖ inv_iso`, each Fp2 as
  `c0 ‖ c1` and each Fp as its 48-byte big-endian Montgomery-form
  representative, so the program decodes them without a multiplication.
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

`open` accepts only a 94-byte message that starts with the Afterglow v2
header (`afterglow-attestation` and version 2), so a quorum, and `Latest`,
is always over an attestation, and only if the message's `(slot, bank_hash)`
is in this cluster's SlotHashes, so `Latest` is always this cluster's bank
hash. The program does not read the genesis hash field; consumers may still
compare `Latest::genesis_hash()` with their cluster's.

## Reading a quorum from another program

`crates/afterglow` is `no_std` and zero-copy. Pass the account's owner and
data; it checks owner, discriminator and length.

```rust
use afterglow::Latest;

let latest = Latest::parse(latest_account.owner(), &latest_data)?;
// Check latest_account.key() is the PDA ["latest"] under afterglow::ID.
// Everything about the checkpoint is in Latest itself: no second account
// to read, and none that can be closed under you.
assert_eq!(latest.genesis_hash(), &MY_CLUSTER_GENESIS);
let slot = latest.slot();
let bank_hash = latest.bank_hash();
let quorum_key = latest.quorum();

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

Every instruction has an **intent**: what a wallet that supports Solana Clear
Signing shows before signing, e.g. "Close checkpoint quorum C9cP… and return its
rent to epoc…". They are declared with each instruction in
`build.mjs`, and `check.mjs` renders each one. A sentence must hold for any values the instruction can carry.

Wallets and explorers read the IDL from the Program Metadata program
(seed `idl`), signed by the program's upgrade authority. Republish after a
change, per cluster (testnet has no Program Metadata program):

```sh
npx @solana-program/program-metadata@0.11.2 write idl Afterg1owgMvi2UpoXsuQUsFYPEXR7MXJQfv3T5B1xGQ \
  idl/afterglow.json -k <upgrade-authority.json> --rpc <url>
```

## Build and test

```
scripts/check-sbf-frames.sh        # cargo build-sbf --arch v3 in program/, fails on stack-frame overflows
cargo test --workspace
cargo build --release -p afterglow-coordinator -p afterglow-agave -p afterglow-firedancer
```

CI (`.github/workflows/ci.yml`, on pushes to master and on pull requests) runs
the SBF build and `cargo test --workspace` (Agave v4.4.1, platform-tools
v1.57), clippy with `-D warnings` (on the workspace and on each sidecar binary
alone), rustfmt on every crate except `program/`,
the IDL check, a compile check of the Firedancer tap against the headers of the
pinned Firedancer commit (no link), shellcheck on the scripts, both
`install.sh --dry-run`s and `systemd-analyze verify` on the units.

## Deploying the services

The sidecar is released to crates.io and as a GitHub tag, from the same commit.
Set the new version in the root `Cargo.toml` (the package version and the four
`afterglow*` dependencies), commit, tag it `sidecar-vX.Y.Z`, and from a clean
checkout of the tag publish the six crates together (cargo orders them):

```sh
cargo publish --locked -p afterglow-interface -p afterglow-client -p afterglow-core \
  -p afterglow-sidecar -p afterglow-agave -p afterglow-firedancer
```

A published version cannot be replaced, only yanked. `afterglow` is someone
else's crate, so `crates/afterglow` is published as `afterglow-interface`.

The coordinator and the API are released and deployed separately, per network:
see [`k8s/README.md`](k8s/README.md).

## Deployments

`Afterg1owgMvi2UpoXsuQUsFYPEXR7MXJQfv3T5B1xGQ` on every cluster. It is the
`createWithSeed` address of `b1ueHzJnyya1EKZmCD33cSw3L5KZLNp177hJEmUS4oc` (also
the upgrade authority) under the upgradeable loader. Build `90613d9`, 306,288
bytes, sha256 `1bcae5507774a4da17b99cf489cb91e04e8c2a2e4136b8888b15e1b4a897a8d0`.
Each deployment was checked by dumping the program (bytes equal the build) and
simulating an empty instruction (the program answers `BadInstruction`, 42 CU).
`Latest` is created by the coordinator's first `init_latest`.

| Cluster | Slot | Deploy transaction |
|---|---|---|
| mainnet-beta | 487,722,936 | `3K1t8vksYG2fD6RvAn3fE14ptzSxgpBKuHRS3hLbYkDN5EmsoCJykAepxKVr9Acs9gLkYd6tJSQS2qtL9vBRUhAc` |
| devnet | 538,682,665 | `3aFpJwGJDddZD2f2McLFW4VHjedt5qVRc56azXqt7KP4AM4wzZonpLo3ASGk656WpH3b5ptRMstJxrJ5CQGYyybY` |
| testnet | 482,524,899 | address claimed in `jAVpnAbcyJtjwCGammw2dBMN7HWy8GDzhaLW3GFhWCXn66uRZ2E87f9c3qiECLZBeRCeJWcKgk4g9412vR5p5YP`, then upgraded |
| edgenet | 3,037,762 | address claimed in `5FBUVUSCShWJH2vktYtek52PbchokxhrdMe64UnWnCJkZb8buWNTVPb8eDnvaZHMWmeWW3anqHr9LXgNnekRtEYR`, then upgraded |

On mainnet, create the program account and deploy in **one** transaction:
write the program to a buffer first (`solana program write-buffer`), then send
`createAccountWithSeed` and `DeployWithMaxDataLen` together. Loader v3 lets
anyone close an *uninitialized* program account, and a bot closed it one slot
after a create-then-write-then-deploy attempt.

epoch-stakes (`Stakes3chUwJJn6hX3Ts5oBP9nJCjd6HRRLyFa1mzYH`) runs on all four
clusters; on edgenet it was deployed on 2026-12-30 from the mainnet bytes.

## Live runs

Three drivers, every program call in a TXv1 transaction:
`scripts/e2e-local.sh` runs the whole system (sidecars, coordinator, crank) on a
local Alpenglow test validator, `scripts/cluster/run.py` runs it on
[four validators](#four-validators), and
`crates/afterglow-client/examples/e2e.rs` has the cluster helpers (`local`,
`local-setup`, `report`, `devnet`).

```sh
# Prerequisites: the program, the release binaries and epoch-stakes @ a14dd59.
scripts/check-sbf-frames.sh
cargo build --release -p afterglow-coordinator -p afterglow-agave
cargo build --release -p afterglow-client --example e2e
git clone https://github.com/blueshift-gg/epoch-stakes-program && cd epoch-stakes-program
git checkout a14dd59
cargo build-sbf --manifest-path program/Cargo.toml && cargo build --release -p epoch-stakes-crank

# Local: sidecars -> coordinator -> program, until Latest advances 3 times.
EPOCH_STAKES_DIR=../epoch-stakes-program scripts/e2e-local.sh /tmp/afterglow-e2e
#   ADVANCES=3  SLOTS_PER_EPOCH=128  PROFILE=release

# Devnet: a BLS vote account, then register through the coordinator or directly.
cargo run --release -p afterglow-client --example e2e -- devnet --dir <scratch> [--create-only]
```

`e2e-local.sh` starts `solana-test-validator --alpenglow` with both programs
at their real addresses; `e2e local-setup` creates 4 BLS vote accounts
(`InitializeAccountV2`, each with its own node identity and 100 SOL) with
75,000 SOL of stake each and waits for it to activate; the epoch-stakes crank
runs with `--watch 3`; the coordinator runs with a fresh payer; each validator
gets a Falcon key from `afterglow-agave keygen`, registers through the
coordinator (`afterglow-agave register --coordinator`, retried until the crank has
published the epoch) and runs `afterglow-agave run`.
The script then polls `GET /v1/latest` and finally writes the coordinator's and
sidecars' metrics and `e2e report` (every transaction the coordinator's payer
sent, with instruction, size and CU).

Two Alpenglow details the script handles, found live: a vote account that
cannot pay the validator admission ticket (SIMD-0357) is left out of the
epoch's stake set, so the new accounts are funded with 100 SOL; and vote
accounts sharing a node identity are dropped from the epoch's ranked BLS set,
which panics agave 4.4.1's votor (`total stakes should not be 0`) once every
staked account shares one, so each gets its own identity.

### Four validators

`scripts/cluster/run.py` runs four Alpenglow validators from Agave's
`LocalCluster`, each with its own ledger, RPC and an equal stake, and one
sidecar per validator. Two signers must leave a checkpoint `pending` and
`Latest` at 0; three must finalize it; then a different three must finalize
the next one, and `/v1/stream` must show it go `pending` → `final_offchain` →
`finalized`. Then the coordinator is stopped while the next checkpoint is
still collecting and started again: the new process must get all three of
its signatures back (retried posts, and re-posts on the new `boot_id`,
counted in `afterglow_sidecar_reposts`), that checkpoint must be the next to
finalize, and the next two windows' checkpoints must follow.
For each finalized checkpoint, every node's `SlotHashes` must hold the bank
hash in the quorum's message. `NONVOTING=1` turns ordinary voting off on the
fourth validator, whose endorsement must still count. The stream is saved to
`stream.log` in the work directory.

```sh
agave=$(mktemp -d)
git clone --depth 1 --branch v4.5.0-rc.1 https://github.com/anza-xyz/agave "$agave"
mkdir -p "$agave/local-cluster/src/bin"
cp scripts/cluster/afterglow-cluster.rs "$agave/local-cluster/src/bin/"
(cd "$agave" && CARGO_PROFILE_DEV_DEBUG=0 cargo build --locked -p solana-local-cluster \
  --features agave-unstable-api,dev-context-only-utils --bin afterglow-cluster)
EPOCH_STAKES_DIR=../epoch-stakes-program python3 scripts/cluster/run.py \
  "$agave/target/debug/afterglow-cluster"
```

`PROFILE` picks the coordinator, sidecar and crank builds (default `release`);
`COORDINATOR_PORT` defaults to 20080, and the four ports above it serve sidecar
metrics. Logs and throwaway keys stay in the printed work directory.

### Runs for the split design, 2026-12-30

Agave 4.5.0-rc.1 `LocalCluster` (debug build), release coordinator and
sidecars, epoch-stakes @ a14dd59. Every program call is a TXv1 transaction.

**Four validators** (`scripts/cluster/run.py`), with the sidecars' boot id
probe: four runs, three with all four voting and one with `NONVOTING=1`, all
passed. Each time a checkpoint stayed `pending` with two signers (50%) and
`Latest` at 0, and then every checkpoint after it finalized with three
signers (75%), every node's `SlotHashes` holding the quorum's bank hash. The
coordinator was stopped while the next checkpoint was `pending` with one
signature, and restarted 2 s later. The sidecars re-posted on the new
`boot_id`, and that checkpoint was the next to finalize every time: no
checkpoint was lost. `/v1/stream` showed every finalized checkpoint go
`pending` → `final_offchain` → `finalized`, and sidecars 1-3 logged the lock
prompt.

| Run | Pending | Restart during | Re-posts (sidecars 1, 2, 3) | Finalized |
|---|---|---|---|---|
| A | 63 | 255 | 3, 3, 1 | 127, 191, 255, 319, 383 |
| B | 63 | 255 | 4, 3, 1 | 127, 191, 255, 319, 383 |
| C | 127 | 319 | 3, 2, 2 | 191, 255, 319, 383, 447 |
| D (`NONVOTING=1`) | 127 | 319 | 4, 2, 1 | 191, 255, 319, 383, 447 |

Finalizing transactions of the checkpoints collected across the restart:

- A, 255: `51GzhukzLCNJF3emxQFdDe1JqRTFc5gBQ6U1qkVtDebND5aUsb89Usto2xcbz8GfgMHok3m27cYy5o11CbWmYeU1`
- B, 255: `296DjVrLdykhadA1n8j9piQhMzQpFz4h9owPcov1g5pz13enB9nQQdcHyGSJ3Nqo5DGKEXsc9HvYAjGhDmEvP3uP`
- C, 319: `3HY6SHyvKDmNuEzMQoc7vLkYAp8sNb7w6rd9gAomCReCeYyS6JepT8bxWNJZ3PmY7odbspBnp1vYc6XNPgaSQJAP`
- D, 319: `51SsULczAf8bYVUDNiFWBLPMJxD2RRDbFa1C2oe3N61LAmPgoRcbJ2JqMotQWjVGTdsEwgwRPHhrRBdiWuJcjgte`

Run C, the rest: 191 `2NovCH5k36E7yJTDnoHT4beCwJDmMVsRTUSouMecwSYczXwhhWz7BpMCGyDXYLeDNu9B4m5iKbruHGfbXTS6ddq8`,
255 `5KGoxNaVzGXTm8TYPVHEcUXTBkBa2UBBFJxBnpeMYbtDWGZzCTiy1DZZ8AdPu8qhNLJAhLjseC954iVRYFTvUsdF`,
383 `5pj8VzjV4VGmqf5aEeMA38tkYrzqmfWVDTVBMLtHxd7SfqS7d8SAZh9tcDFDtit8Xc6Lyfebix9zsyBcLEWpycW1`,
447 `4PCSN3G7QRsTUbJAVQTMRbC6rNTeXvH8RJkMJJ77bsH2zMzvttecHuNCCedrYC8RgAfkEZo4BJgBsT6XFXSM3Mix`.

Before the probe, two of three restart runs lost the checkpoint being
collected: a sidecar heard of the new `boot_id` only from the answer to its
next post, a window later, and by then the next window's checkpoint reached
60% at the same moment and was finalized instead (the old one ended
`superseded`; the program never finalizes a slot below `Latest`).

**`e2e-local.sh`** (solana-cli 4.4.1 test validator, `--alpenglow`):
`Latest` advanced to 703, 767 and 831 in 29 s with no failed transaction, and
the stream showed each go `pending` → `final_offchain` → `finalized`.

| Transaction | Size (B) | CU | Signature |
|---|---|---|---|
| init_latest | 250 | 4,467 | `5t6LGo5VUyQw4iQZdK7DDyWn9rn3wWtmRsDoLnbedcrydZerm94b7YQ9JqNtTk59Ku96SCG8EVTmzX8VZxEAz2Vt` |
| register val0 | 1,852 | 237,360 | `2Q5cQkQYHKRaa2j1BFfGLLvdVM69y6W4RcYWyPqDhsuhaGbCxc99N8iGUwSTnrEfsur8YwvK6K3QyscMhkvhVuc4` |
| open (slot 703) | 410 | 5,945 | `2DHGJA76bhoh6dwtbgDR8DGBv1GgarW9FFa747w9DVncNdpZT8sYQkwkEXsLGuwb2inrwXThHd83y8hFccRVNq13` |
| verify, 1 signature | 1,017 | 176,806 | `4SrcdYpiLFPz25D9s8FK1X8bUwMsQaV9EWcrowC3gzeotk7oKkP2HKiopzAoxPUhgVtM1zGWAhgZxXwKFg77UHp9` |
| open (slot 767) | 410 | 5,778 | `eQXXhC9tFhBLSi5ZukKnp3RZf4hf56BgM98PfrsPLsrBqTDUJEW89fHGCKKfwBTNrFtXgDj6uh9EwLedgdSazmQ` |
| verify, 1 signature | 1,017 | 176,727 | `2oGS3fBERaJcdqGw5BBfV9dZKL3jBHzbhErmHENMtz4oHF6ccPaBVb6VjudoYxkuSeUVbSjZnNcBEPBsNE3egGVn` |
| open (slot 831) | 410 | 6,938 | `647kTLCv5AKynPgQsSeppeRqcN76vw4k6SsndY9y39fbEiPigeqzw2kxGLFqbc78m6CEmABavkfFz5LuuXxiTa4u` |
| verify, 1 signature | 1,017 | 166,822 | `2Kn1CjXAg88wUzzrrrJpymuJnu5ReSqK4BczeVJA6heyfFuYXPaZWNoEZHZgckXaq7FbF5gMBDTydhXVo2E7X64u` |

(The other four registrations were 228,506 to 238,072 CU.) `open` now reads
`SlotHashes` and `verify` carries the event authority and the program for the
self-CPI event, so both are larger than in the runs below. The bootstrap
validator holds most of the stake, so one signature finalizes.

### Firedancer, 2026-12-30: mixed cluster, tap

**Passed.** A staked Firedancer validator's sidecar, with `client =
"firedancer"`, read only `afterglow-fd-tap` (no RPC at all). Its signatures
were needed for 60%, and the coordinator's `/v1/checkpoints/{slot}` showed
them `finalized`.

- **Cluster.** Agave 4.4.1 `solana-test-validator --alpenglow` was the
  bootstrap with both programs, 512-slot epochs, 127.0.0.1 only. Its RPC
  served the coordinator and the epoch-stakes crank (@ a14dd59).
- **Firedancer.** v26.12.2 `afdbf90`, full client, socket networking on lo.
  Alpenglow votor voted at the tip. It joined over gossip from the test
  validator's snapshot.
- **Stake.** Its vote account (node = authorized voter = identity, BLS key
  derived from it) had 900,000 SOL delegated, 47.3% once active. The
  bootstrap held 52.7%, so no checkpoint finalizes without Firedancer.
- **Tap.** Built with `firedancer-tap/build.sh` against the same checkout,
  installed root-owned (0755) by `cluster.sh prep`.
  Driver: [`scripts/fd/cluster.sh`](scripts/fd/cluster.sh), host shared with
  other users.

Results:

- **Tap alone, 30 s on the live node.** `hello` carried the cluster's
  genesis hash and the commit. 158 `slot_completed` and 158
  `root_advanced`, roots monotonic, 0 gaps. Every root's bank hash equals
  the test validator's `SlotHashes` entry for that slot (158 of 158). The
  replay tile spent 0 ns in backpressure, and its consumers had no overruns.
- **Gate.** Checkpoints 5310, 5375 and 5439 were `finalized`, with
  Firedancer at 40.4% (the rest 59.6%). After the restart and the tap kill
  below, 6463, 6527 and 6591 followed at 47.3%. Both signers were in each
  time, and each Firedancer signature was logged by its sidecar from the
  tap. In all, the coordinator finalized 35 checkpoints (4415 to 6655, one
  per window), accepted 71 attestations and finalized every window but one. One of its transactions failed (custom error 16); no checkpoint was lost to it.
- **Sidecar restart.** It loaded its slot record (5567) and started a new
  session at baseline 5646. It never signed 5631, the window that closed
  while it was down: that checkpoint ended `superseded`, since 52.7% was not
  enough. Its first new signature was 5695. Nothing was signed twice, and
  `posts_rejected` stayed 0.
- **Tap kill** (`SIGKILL`). The sidecar logged `tap session ended
  (TapExited): tap exited (signal: 9 (SIGKILL))`, and `/health` answered
  503 at the next poll. A new tap attached 6 s later with baseline 6140, and
  signing resumed at 6143. `fd_tap_starts 2`, `fd_session_resets 1`,
  `fd_bank_hash_mismatches 0`.

**Uninterrupted run** (`scripts/fd/cluster.sh all`, after the review fixes;
08:07 exit 0). Every step ran in one go, from an empty state directory to
`down`:

- `stake` logged the divergence below again: slot 406, Agave
  `GN5nQrhs…`, Firedancer `4jabZ5Ed…`. It then restarted Firedancer from a
  later snapshot.
- Gate: 3135, 3198 and 3261 `finalized` with Firedancer needed (others
  59.6%).
- Restart: slot record 3261, new baseline 3317, first new signature 3327,
  nothing signed twice.
- Tap kill: `TapExited`, taps started 1 → 2, new baseline 3382, first new
  signature 3391.
- After the restart and the tap kill: 3391, 3451 and 3519 `finalized` with
  Firedancer needed.
- `down`: listening ports, hugepages, mounts, sysctls and `/root`'s ACL all
  as before.

**Rerun after the final review fixes** (08:39 exit 0). The tap was
installed root-owned (0755) by `prep` and passed the sidecar's path check;
it booted with its own log path (`/dev/null`, stderr only). Same steps:
vote account creation diverged again (slot 412). Gate: 3135, 3199 and 3263
finalized with Firedancer needed (others 59.6%). Restart: slot record 3263,
baseline 3318, first new signature 3327, nothing signed twice. Tap kill:
the sidecar waited 3 s (the respawn backoff), and a new tap attached 6 s
after the kill. New baseline 3382, then 3391, 3455 and 3519 finalized with
Firedancer needed. `down`: all as before.

Two Firedancer interop findings, both fail-safe:

- **Vote account creation diverges.** Firedancer computed another bank hash
  than Agave for slot 2254. The block's only transaction is the vote
  account creation: `system createAccount` + vote `InitializeAccountV2`
  with a BLS key, tx
  `29bajVztDVRSqeeETyFho7infHGhYj2BwJ7PgLJK6KajYCKWvhHCumwGYra7p7sPdpHVPGnubx2SwwCqGqk6ZbGf`.
  Its log reads: footer declares `3m3Qin5t…` but executed `58xLSsFZ…`, then
  "HARD FORK DETECTED", and the replay tile exited. It rooted and signed
  nothing past it. It diverged again in the uninterrupted run, on that run's
  vote account creation (slot 406). Draft issue:
  [`UPSTREAM-bankhash-divergence.md`](scripts/fd/UPSTREAM-bankhash-divergence.md).
- **Rejoining.** Restarted from a snapshot after that block, it followed
  and voted. Started too early in the test validator's life, it once never
  appeared in the validator's gossip and received no shreds. Started again,
  it did. `cluster.sh up` retries.

Before the tap, the `agave` adapter against Firedancer's RPC signed nothing.
`getBlocks` answers HTTP 501, so its rooted check never passed: 46 failed
checks in 150 s, `windows_signed 0`, `/health` 503. That run's fixtures and
script are in [`scripts/fd`](scripts/fd/README.md), and the test
`firedancer_node_signs_nothing` keeps that result.

### Runs with message version 2, 2026-12-29

Agave 4.5.0-rc.1, debug builds.

- Four validators, run twice: once with all four voting, once with
  `NONVOTING=1`. Both times slot 127 stayed `pending` with two signers (50%)
  and `Latest` at 0, then slots 191 and 255 each finalized with a different
  three signers (75%).
- `e2e-local.sh`: `Latest` advanced to slots 703, 767 and 831 in 29 s, with no
  failed transaction. `open` was 377 B and 3.5k CU; `verify` with one
  signature 983 B and 171k to 182k CU.

The runs below predate message version 2: their messages were 126 bytes (so
`open` was 32 B larger) and the checkpoints came from a Geyser plugin that
no longer exists.

### Local, 2026-12-27 (Alpenglow test validator, Geyser plugin)

solana-cli 4.4.1 test validator with `--alpenglow`, 128 slots per epoch
(about 0.3 s slots). Footers, roots and
block-final certificates are the validator's own: nothing is synthesized.
The plugin delivered every finalized block to all five sidecars
(`footers_seen` 814 each, `windows_skipped` 0).

Result: `GET /v1/latest` advanced 4 times in 40 s, one quorum per 64-slot
window across an epoch boundary (epochs 5 and 6), each finalized 11 slots
after its checkpoint (`finalize_latency_slots`):

| Latest slot | Quorum |
|---|---|
| 702 | `5E9gt2xUqv2s3Nahks7HRtao8z5zTkCZvpFA6ZYJz7pX` |
| 766 | `CjQGGmYnxfXcZDYQ6MJYtx6Yfw2sPCcMAo6YFzUGPDzE` |
| 830 | `GmtWKNR4TxwovNpi721Z2rdSQj9nqcQn46tcSMdk8JUj` |
| 891 | `2Fcv9u4Ebg5ejydFp6nSJsJ7HCtNTpv1DBFJ6qSwFRFc` |

Whole run 3 min 16 s from a fresh ledger. All five sidecars' attestations
for those checkpoints were accepted (`attestations_accepted_total` 20).
The bootstrap validator holds about 77% of stake (the four new accounts do
not vote, so they must stay below 40% or the single-node cluster stops
finalizing), so its signature alone reaches 60% and the coordinator, which picks
the fewest signers, verified one signature per quorum. Rejections were
expected: windows from before the crank started got 503 `NoStakeSet` (the
plugin queues footers from validator start, so the sidecars first signed old
windows) and 422 `NotNewerThanLatest` once newer quorums landed; no
transaction failed (`tx_failures_total` 0).

Transactions sent by the coordinator's payer (from `e2e report`; sizes are wire
bytes, CU from `getTransaction`):

| Transaction | Size (B) | CU | Signature |
|---|---|---|---|
| init_latest | 250 | 4,463 | `2jEfxdr2wedqRFmR5cX9LuXdJtaa97BfVCwjeMSTvK692BfNguAVzxCUeYtGkBbJZbdm2cR2wafp1xybY3yCzgNy` |
| register val0 | 1,852 | 299,502 | `6syAbagiQ2g4EW3D1S23p2am26SctNuXZkcYu5MdniWLzMa4kcXbgjng5N3p7BmtW18xfG922xoPtgWUPitSePT` |
| register val1 | 1,852 | 299,280 | `5jC26u2Fk3tHecnmNwbprodjyUBNmJnNHCfNVhwQ9fUewvDEr9iybrkJt34AEDg3Bo8aSHrPPt9NFgXXUni5jrTN` |
| register val2 | 1,852 | 275,335 | `3hg3Mc8jJRz7uwwxqNTB6senZhjoY49zDW6KBKBoSifo3ZnwWoY31hWcWJzcPM7XUcBqpRud7Y5FDS1HX8WrZPcL` |
| register val3 | 1,852 | 286,295 | `3gHiqATPrka35z9TBDaqTyyVuibQwvSnxEMhJ7DTvfZd5jNTzpWY4gfiHqmXQXnL2Drgf6Q9cYVB7wVnvQhrsmSK` |
| register bootstrap | 1,852 | 301,579 | `62PvyYBko3Gmwi4guCP6o8FxrZp1VGgwrvDWUKihTQA72Yi9seACGYXGZbRiUrG8FiCYT1ykzjYVrRVLJ2dSecLs` |
| open (slot 702) | 409 | 3,503 | `2SdpRXZQpobv3RkSVAvggZh3oWnocqtyyGVDCob6MT7NpF1FormQVUfHcfTRssTHDNbBsEo1MgV9Rhf6GpcurY3r` |
| verify, 1 signature | 983 | 175,510 | `3541Sg2B9XNZX4UUfGGk7h6jRbgy5JpyVyPUW1ByuZ2mExYBJdSR6LKUq3sSwb2bTe9Yaib5xxLSgL66XGQfq5VV` |
| open (slot 766) | 409 | 3,503 | `3dRwJFyjw83GFhUCy7D8TgiMEkWqCnmiXkts7YdPowzM1iyrNNRnmJBBvBQFNLs2vr2fK3WxD4NRDhJboPDkhKGr` |
| verify, 1 signature | 983 | 185,352 | `52YkYJwzQuoRpTzxSJb9vjX3x54yxMnWYNovKrD3x8RSqWd3dwLu4LFVSmEWT7BBgxbru4uQvjLJ4GMLN8Kvo8ER` |
| close (quorum 702) | 250 | 1,746 | `53ATmdVUM9pBtkYr4bav4b9ZALc6XQjFhyQp9Zo29q7ASbwnPt735EUzgjmcijKxA436YZKRtg4w9rgC5QRMibHv` |
| open (slot 830) | 409 | 3,503 | `S8RXqTkr94rhuFM8VK2Fc27jsKvVkyebjGp7jEVRcawWKFDbYpAWDPmDV66NBEXYAZdZ2c1GZrVz7gyReLmzwCo` |
| verify, 1 signature | 983 | 185,372 | `3CaQc8DncxArmwiXxjUaXi5DixCwCMjoJ8gHteoVrKDZK5aKj1UA1DK6SvA9Th1sKnBF1jeEq8wvoCHzgLoaRYpr` |
| close (quorum 766) | 250 | 1,746 | `3QKACTcMnu8F7TGzGW9EkT7Y1wxHMST8UxzQ9zdHBGAg9V6DstCMiYgk1i55M8o5QYnGvevhsFwckK53E6AsZb8p` |
| open (slot 891) | 409 | 3,503 | `5rEWJMsuaFu6gmAEqrq2Tqh2RBFBab6yqCbvH6qCWdv6qecE1eP5YcG7nbSrksHtW22j4aTBjuAuN7sqktq3vTfS` |
| verify, 1 signature | 983 | 185,208 | `ZghbstCYK4gaJ2MdmfLSdDvhEkgpdvUFBiE8GNxzv7RCBrtZ2RAA8XVXdgEWcncxPafSNavPjY6cjyDpYnRuLFq` |

An earlier attempt the same day (before the two fixes above) also advanced
`Latest` twice (slots 3838 and 3902), then the validator panicked as
described.

### Devnet, 2026-12-27

| Item | Value |
|---|---|
| Upgrade | in place, 195 KB -> 292,248 B (`solana program deploy` auto-extends ProgramData); devnet ProgramData now matches `target/deploy/afterglow_program.so` byte for byte (sha256 `12382893…e42797`); last deploy slot 537370860, signature `5thoAnrgP6gyRt2x8muLCyxiSEFUv1Arb1ncMsR46AmjTMa7VpN1BeXAhYqRGGoTnQSzBZdL5WmstwZQuDoNFzbE` |
| Existing FalconKey | `oRhUD6gMz4TVom5CwybqZZhzsDZoQyMzn7LXBFsxvec` still parses (`check.mjs --url`, all fields) |
| Coordinator against devnet | `afterglow-coordinator` locally, devnet RPC, the deploy wallet as payer: created `Latest` `HoBjqKSfv72Zo2rrcYcLMq4TVyFsffDuYgoJ5rPk9ChC` (`init_latest` `42Nb9ka1nBTU5Y8CM4SNgbveHnJ7Zn1omDuSTEfM256LyjaLjNDERKjn2nywwa3aeoiTyPL44C9xL3PVZ2K8p2CP`); `GET /v1/latest` answers slot 0 |
| Registration through the coordinator | new BLS vote account `6V5Em3mJ4kd5RYd5R8JA6Bci92m1mTVifwgT5fRbKNLN` (voter `G7RX4UmNHMyggUHy3hLsLQYD7rS82N3Yh6wurzMTrAzJ`): `POST /v1/registrations` answered 404 `NotStaked`, as designed: the coordinator only pays for votes in the current epoch's stake set, and a new vote account joins devnet's set two epoch boundaries (about 4 days) after its stake activates. 1.01 SOL is delegated to it (stake account `6Jk3WkideJ5xEPRTbvegcoLi5WsuYB5TMisk2CMtgaGm`, activating from epoch 1243) so the coordinator registration can be retried from epoch 1245 |
| Direct registration | vote `2iHNF6JqEFjAexmwyKFFwdBedRXHWeHVJpGCTXDs88tu` (voter `7BRxU6fbjbpuowZZgoccaifE9g62DbHMgZ9JDGUnWU9c`): `register` 1,852 B, 286,440 CU, `4idmgsPQBGbGezSYSZpWYCgKRrpBGxDBEcuRK3vqUqJffydVr429mguvVb4BKvcG6chGxM75hj2zVQefsLEfYnCS`; FalconKey `B9EVUrEULHWNuZKdFJNeZLJJA9jFBd7yZrVa1P5RXsGe` (counter 1, bls_recovery 1, prepared key matches) |
| IDL | republished in place to the existing metadata account `78Tuk2EAFznjeenML6iRE9TdHKaSBXk6zVFxmQMw4xZy` (seed `idl`); the fetched IDL equals `idl/afterglow.json`; `check.mjs --url` passes on both FalconKeys and `Latest` |
| Cost | 1.287 SOL from the wallet: upgrade 0.252 (ProgramData extension rent 0.2506 + fees; the temporary buffer is refunded), two vote accounts 0.010 each (rent at devnet's rates), `register` 0.003, `init_latest` and IDL update about 0.0015, and 1.01 SOL delegated stake (recoverable) |

### Earlier runs, 2026-12-26 (e2e `local` / `devnet`, before the coordinator)

These predate Pinocchio 0.12, the faster BLS check and the switch to the live
epoch-stakes program: they used the earlier per-builder table prototype
(`66KR3f9vBBs1DRG18E6V7pG7zqyN8ZoKJagQasWWrQp5`), so `register` cost about
1.0M CU then. They are the live record of a multi-signature `verify` (4
signatures in one transaction). `e2e local` runs on a plain (TowerBFT) test
validator: it creates 4 BLS vote accounts with 75,000 SOL each, registers
them and the bootstrap vote account directly, cranks epoch-stakes once,
opens a quorum and verifies it in two waves.

**Local** (fresh ledger, one pass, 91 s, plain test validator). Feature checks: TXv1, SIMD-0387,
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

**Devnet** (program then 195 KB). SIMD-0464 (`InitializeAccountV2`) is not active on devnet, so the
vote account is created with `InitializeAccount` + `Authorize(VoterWithBLS)`
(SIMD-0387) in one transaction; the BLS key is stored immediately.

| Item | Value |
|---|---|
| Program (earlier test deployment `9N2Yh...xggRc`, superseded: `Afterg1owgMvi2UpoXsuQUsFYPEXR7MXJQfv3T5B1xGQ` is deployed fresh) | (ProgramData `5q5ayoDbVgVV32rDjxGY1VGfDGLQbwMCRhyDDoqThmgT`), deploy `3tzx4nj64yV4NQRMYqDmNZtX6d7gF4Mgr7CQL8er3TmTFmBMCT1p9G9ER1KM4ZH7Nw2Lr79JUgvYkwiVSdK4Dofa` |
| Vote account | `AGUHkUT8cSnRfvF63K3krbuovmhL5kE5fXLHbW9hwQFg` (voter `JCp2fmoE7zDE375Fb3st5ujw24yEy9wfBy6anK8ihE7b`) |
| create vote | 920 B, 38,850 CU, `429RD1PQtfF8hF3GFrgS4Ta2SNHKTRnNvkYYCSqkg3braPbN7zJeZHati1Zkj7aTkdR6W8JKnnxY8U3FhporHiUK` |
| register | 1,852 B, 1,005,358 CU, `3N4ewoXzif8jdWq9j1KUQ9a8G86ozFqMPDcLQi3TgR4gmiRGcLxnN2b8S3U3KeeDLJHiaFghv42bpHVjpTexxeS2` |
| FalconKey | `oRhUD6gMz4TVom5CwybqZZhzsDZoQyMzn7LXBFsxvec`: vote, counter 1, bls_recovery 1, no pending, prepared key match |
| IDL (program-metadata, seed `idl`) | `78Tuk2EAFznjeenML6iRE9TdHKaSBXk6zVFxmQMw4xZy`; `check.mjs --url` passes on the FalconKey |
| Cost | deploy 0.504 SOL (ProgramData rent 0.502), vote account + FalconKey 0.013, IDL 0.011 |

Loaded-accounts-data limit: the program's ProgramData (195 KB then, 292 KB
now) counts against it, so `tx::DEFAULT_LOADED_DATA_LIMIT` is 512 KiB; 128 KiB
failed live with `MaxLoadedAccountsDataSizeExceeded`.

## License

[MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE), at your option.
