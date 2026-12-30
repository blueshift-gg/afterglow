# Afterglow split: design

Status: draft for review, part by part.
Supersedes the sidecar and plugin parts of
[2026-12-27-afterglow-design.md](2026-12-27-afterglow-design.md). The program's registry and quorum
rules stay as they are on master, except where Part 3 says otherwise.

## 1. Intent

Afterglow gives Solana a post-quantum (PQ) finality signal that runs next to Alpenglow, without
changing any validator client. Validators sign, with Falcon-512, the bank hashes that their own
node computed by replaying blocks. Blueshift collects the signatures and proves onchain that 60% of
stake signed the same bank hash.

It is a **canary for the ledger**, not a second consensus. If BLS is ever broken and an attacker
forges finalization certificates over blocks that honest nodes cannot replay, honest nodes stop
rooting, their sidecars stop signing, and Afterglow stops finalizing. Liveness never depends on
Afterglow: Alpenglow keeps running whether or not anyone signs.

The project has grown into one repo that does everything. This design splits it into deployables
with one job each, so each can be run, monitored and released on its own:

| Piece | What it does | Runs where |
|---|---|---|
| `epoch-stakes-service` | Keeps the epoch-stakes program current on each network | Blueshift k8s, one pod per network |
| `afterglow-program` | Falcon key registry authorized by BLS; stake-weighted Falcon quorums; `Latest` | Onchain |
| `afterglow-coordinator` | Takes signatures, finalizes offchain at 60%, then onchain; live stream | Blueshift k8s, one per network |
| `afterglow-agave`, `afterglow-firedancer` | Sign their own node's finalized bank hashes; key commands (the sidecar, one binary per client) | Next to each validator (Agave or Firedancer) |
| `afterglow-api` | History and state of checkpoints, validators, keys, BLS recovery | Blueshift k8s, one per network |

## 2. The guarantee

### 2.1 What a Falcon checkpoint means

A finalized Afterglow checkpoint for `(slot, bank_hash)` means: **validators holding at least 60%
of the epoch's stake each replayed the chain up to `slot`, computed `bank_hash` themselves, saw
their own node finalize it, and signed it with a Falcon key registered for their vote account.**

The bank hash comes from the `SlotHashes` sysvar of the node's own finalized bank (read over its
own JSON-RPC). Nothing in it comes from a certificate, a leader's footer, or a third party.

This rests on one property of both clients: a node never makes a block its root (and so never
lists it in `getBlocks` at `finalized` commitment) unless it replayed and froze that block itself,
even when it holds a valid finalization certificate for it. See 2.4 for how that was checked.

### 2.2 What it stops, if BLS is broken

| A quantum attacker forges BLS certificates for... | Result |
|---|---|
| A block that cannot be replayed, or whose bank hash is wrong | Honest nodes mark it dead and never root it: Firedancer exits ("HARD FORK DETECTED"), Agave stalls and keeps repairing. Sidecars stop signing; no new Falcon checkpoint. **Stopped.** |
| Different blocks, shown to different nodes | Nodes root different banks; signatures split; neither side reaches 60% without more than 20% of stake signing both. Even then the program finalizes only the first bank hash at a slot (Part 3). **Stopped.** |
| A *valid* block that honest validators did not vote for, shown to every node before the honest certificates | Every node replays it, roots it, and signs it. **Not stopped.** The ledger is still valid (every block replayed by 60%), but the attacker chose between valid histories. |
| (No forgery needed) Cross-cluster message replay on a shared program id: a devnet checkpoint, at a much higher slot, opened on mainnet and signed by stake that reuses keys | Would move `Latest` past every real mainnet checkpoint and stall finalization. **Stopped by the SlotHashes check at open** (Part 3). |

The third row is out of scope for phase 1. Phase 2 (Part 8) adds an own-vote gate: the sidecar
refuses to sign a slot its validator did not itself vote to finalize, which closes that row for
every validator running the gate.

### 2.3 Whose signatures count: locked stake

Falcon keys are registered with a BLS signature, and by default BLS can also replace a key after a
two-epoch delay (`request_reregister`). If BLS is broken, an attacker can therefore:

- register its own Falcon key for any vote account that has not registered yet;
- start replacing an existing key, which fails only if the holder cancels within two epochs.

The program already lets a validator remove this: `set_bls_recovery(false)`, signed with its Falcon
key, stops BLS from starting a replacement and clears any pending one. Only a Falcon signature can
turn it back on.

So a checkpoint's PQ strength is the stake of its signers whose keys are **locked**: BLS recovery
off and no re-registration pending. The coordinator and API report two numbers for every
checkpoint, `signed_stake` and `locked_stake`, and a checkpoint is **PQ-final** when `locked_stake`
alone reaches 60%. This is reported, not enforced: the program finalizes at 60% of signed stake, so
Afterglow keeps working while operators lock their keys.

To move stake into the locked set, the sidecar tells its operator to lock once the key has been
proven: after the coordinator has seen one of the key's signatures land in an onchain-finalized
quorum, its attestation response carries `lock_recommended: true` and the sidecar logs the exact
command at warn level once per run. Locking stays a manual step, because a locked key that is lost
cannot be recovered.

### 2.4 Known limits (stated in every README)

- **Registration is BLS-only.** Nothing protects a vote account that has not registered before BLS
  breaks. The defence is registering early.
- **The program's upgrade authority** can rewrite every rule. Before the guarantee is relied on, it
  must be a PQ key or be removed (program made immutable). Until then the README says so.
- **Snapshot boot.** A node started from a snapshot has up to 512 `SlotHashes` entries it did not
  compute (they come from the snapshot's producer), and nothing over RPC says reliably where they
  end. So the sidecar only signs a checkpoint when both the checkpoint block and the block that
  closes its window are newer than the baseline. The baseline is the finalized bank read by the first
  successful poll of a session (on Agave the block after its newest `SlotHashes` entry, since a
  bank's `SlotHashes` ends at its parent); a session starts when the sidecar starts and again after any
  failed poll (a restarting node is unreachable for minutes, so it always ends a session). Every block it signs from was therefore replayed
  while the sidecar watched. This drops Leo's catch-up of windows that closed while the sidecar was
  down (6.2): a restart costs a few checkpoints, never a signature over a hash the node did not
  compute.
- **Root-only-after-replay** (2.1) is checked in both clients' code as of the commits named in
  Appendix A, and is re-checked whenever we move to a new major client version.
- **Agave's `finalized` commitment is not its root.** It moves forward on a finalization
  certificate alone, and RPC then serves whatever bank the node holds for that slot, which may be a
  block other than the certified one (an equivocating leader's other block, or under a BLS break a
  forged one). That bank's hashes are still the node's own, so no unreplayed hash is ever signed,
  but they may sit on a fork the node never rooted. The sidecar closes this with the rooted check in
  6.1.

## 3. afterglow-program

The program on master, plus Leo's `feat/rooted-checkpoints` branch:

- Message version 2: `"afterglow-attestation\x02" ‖ genesis_hash ‖ slot ‖ bank_hash`, 94 bytes. No
  block id, because `SlotHashes` has none.
- A key can only add its rank to a quorum whose slot is at or after the slot it registered at
  (`FK_REGISTERED_SLOT`).
- BLS verification moves to the published `solana-bls` crate (see Part 9), replacing the git
  dependency. Behaviour and compute cost must not change: the CU tests keep their current ranges
  and `check-sbf-frames` stays clean.

New in this design (decided with Dean): **one canonical finalization per slot, only moving forward.**

- A quorum can reach `final` only if its slot is newer than `Latest.slot`. The batch that crosses
  60% sets `Latest` in the same instruction, so once a slot finalizes, no other bank hash can
  finalize at that slot or any lower one. `Latest` never moves backwards and never holds two bank
  hashes for one slot.
- Conflicts are refused, not flagged: a second bank hash at a finalized slot simply never
  finalizes. Two quorums racing for the same new slot can both collect signatures, but only the
  first to cross 60% becomes canonical.
- Skipping is safe. Each bank hash commits to its parent's, so a finalized slot 128 also commits to
  64. The coordinator only opens quorums newer than `Latest`; any quorum at or below `Latest.slot`
  that isn't canonical can be closed at once, and the canonical one once `Latest` moves on (as now).
- Verifying after finalization still adds signers to the canonical quorum (for locked stake).
- **Finalization event.** The instruction that finalizes a quorum emits an event by self-CPI (an
  inner instruction, kept in the transaction record, unlike logs that RPC may truncate):
  `{slot, bank_hash, genesis_hash, quorum, epoch, signed_stake, total_stake, bitmap}`. Signers added
  after finalization emit a smaller `Signed {quorum, ranks, signed_stake}` event. The coordinator
  and API subscribe to these; locked stake is derived offchain from the bitmap and key states.

"Highest quantum-finalized block" is `Latest`. The program gets no locked-stake logic in this
design.

**Bound to this cluster's SlotHashes** (added 2026-12-30, Task 8a). `open` reads the message's
`(slot, bank_hash)` and fails `UnknownSlotHash` (custom error 25, appended after `Superseded`)
unless this cluster's `SlotHashes` sysvar (the newest 512 `(slot, hash)` pairs) holds exactly that
pair. It runs after the `Superseded` check and before the PDA derivation. The sysvar is read with
the `sol_get_sysvar` syscall (SIMD-0127, active on mainnet-beta and devnet) at a few 40-byte
entries: no extra account. Because entries are newest first with strictly decreasing slots, the
slot can only be at index `<= newest - slot` (exact when nothing in between was skipped); the
program probes there first, then bisects the remaining range. This binds every quorum to this
cluster (devnet and mainnet share the program id, and the program cannot check the genesis hash
field) and proves onchain that the bank hash is the one this cluster has at that slot. As a
consequence, a quorum can only be opened while its slot is among the newest 512; verifying an open
quorum has no age limit.

Program ids stay as they are.

## 4. afterglow-coordinator

Today's `server/`, renamed. It keeps everything it does now: ingest and verify attestations, track
candidates for 448 slots (`CANDIDATE_LIFETIME`; `open` needs the slot within SlotHashes' 512),
open and verify quorums onchain with the smallest set that reaches 60%,
submit registrations and key actions for validators, close old quorums, rate limits and metrics.

Changes:

1. **Offchain finality.** A candidate is `final_offchain` as soon as verified signatures reach 60%
   of the epoch's stake, before any transaction lands. States per candidate: `collecting` →
   `final_offchain` → `final_onchain` (or `expired`: dropped after 448 slots, and marked
   `expired` at once if `open` fails `UnknownSlotHash`).
2. **Live stream.** `GET /v1/stream` (Server-Sent Events) emits one event per state change and one
   per stake change, at most every 200 ms per candidate:
   `{slot, message_hash, bank_hash, state, signed_stake, locked_stake, total_stake, signers, tx?}`.
   This is what the API and any dashboard subscribe to.
3. **Locked stake.** The coordinator already caches each signer's `FalconKey`. It adds
   `locked_stake` (sum over signers with `bls_recovery == 0` and no pending re-registration) to the
   candidate, the stream and `GET /v1/checkpoints/{slot}`.
4. **Lock hint.** `POST /v1/attestations` responses add `lock_recommended: bool` (2.3).
5. **Forward only.** Opens quorums only for slots newer than `Latest`, follows `Latest` (which it
   already polls; the events are for the API) to move `final_offchain` candidates to `final_onchain` (or drop them when
   another bank hash won), and closes quorums at or below `Latest` that aren't canonical.
6. **Health.** `/health` returns 503 when the coordinator has not seen a new slot from its RPC for
   60 s or its fee payer is below its low-balance threshold; the body says which.

One coordinator per network, each with its own fee payer, RPC and config. State stays in memory
(my call). Sidecars never re-sign, so to survive a coordinator restart:

7. **Boot id.** Every coordinator response carries `boot_id` (random per process start). When a
   sidecar sees it change, it re-posts the signatures it already made for windows less than 448
   slots old (it keeps them next to its slot record). Re-posting an existing signature is not
   re-signing: the double-sign guard is unchanged. A restart therefore costs nothing for any
   checkpoint still open.

The program rejects a whole `verify` batch if one key registered after the quorum's slot, so the
coordinator drops such signers before batching (already on Leo's branch; keep it).

## 5. afterglow-api

A new read-only service, one per network. It serves everything a dashboard or explorer needs and
never holds a key.

### 5.1 Sources

- **Chain (source of truth).** The program's finalization and `Signed` events (Part 3), received
  by subscribing to the program's transactions; after a disconnect or restart the API fills the gap
  with `getSignaturesForAddress` back to the last transaction it processed, then `getTransaction`.
  Plus `FalconKey` accounts by `getProgramAccounts` (discriminator filter), `Latest`, and the
  epoch-stakes `current` and `previous` accounts. Key-state history comes from the registry
  instructions in the same transaction stream. No archive RPC is needed beyond the gap since the
  last processed transaction.
- **Coordinator stream.** `GET /v1/stream` from the network's coordinator, for checkpoints that are
  still collecting or final offchain only.
- **Postgres** (one database per network) stores indexed history so restarts don't re-scan the
  chain. The databases are added to `infrastructure/postgres/init-configmap.yaml` for new clusters;
  on the running cluster init scripts don't re-run, so the same SQL is applied once by hand with
  `kubectl exec` into the Postgres pod, written up as a runbook step in that repo's README.
- **Backfill depth.** History starts at the v2 program upgrade on each network, not earlier.
- **Competing candidates.** The stream also shows other bank hashes collecting signatures at a
  slot, so an offchain viewer sees a split even though the program only ever finalizes one.

### 5.2 Endpoints

| Endpoint | Returns |
|---|---|
| `GET /v1/summary` | Registered stake %, locked stake %, latest onchain-final slot, latest offchain-final slot, latest PQ-final slot |
| `GET /v1/validators` | Every registered vote account: Falcon key hash, registered slot, `bls_recovery`, pending re-registration (epoch it takes effect), counter, current stake, last slot signed |
| `GET /v1/validators/{vote}` | One of those, plus its recent checkpoints signed and missed |
| `GET /v1/checkpoints?before=&limit=` | Checkpoints newest first: slot, bank hash, state, signed / locked / total stake, onchain tx signatures |
| `GET /v1/checkpoints/{slot}` | One checkpoint with its signer list (vote, stake, locked at the time) |
| `GET /v1/stream` | The coordinator's stream, passed through, so clients only need the API |
| `/health`, `/metrics` | 503 when the indexer is more than 5 minutes behind the chain or the stream is down |

"Locked at the time" uses the key's state at the checkpoint's slot, which the indexer knows from the
`set_bls_recovery`, `request_reregister`, `cancel_reregister` and `finish_reregister` transactions.

## 6. afterglow-sidecar

One sidecar for both clients: Leo's `feat/rooted-checkpoints` sidecar, with one checkpoint source
(adapter) per client. It ships as two binaries, `afterglow-agave` and `afterglow-firedancer`, over
one library crate (`sidecar/`, `afterglow-sidecar`) that holds every shared rule; each binary adds
its own config and adapter (cargo features), so it contains only its own.

### 6.1 How it gets what to sign

Every adapter yields the same thing: rooted links `(parent: (slot, bank_hash), child_slot)` that
this node replayed and rooted in the current session, the cluster's genesis hash, and a liveness
signal. Any adapter error ends the session. Everything else stays shared in the sidecar's loop: the
session baseline (`parent.slot > baseline`, `child.slot > cursor`), window closure, the expiry
(`SIDECAR_EXPIRY_SLOTS`), the genesis check before signing, the slot record and the poster.

**`agave` adapter.** It polls its own node's JSON-RPC, `getAccountInfo(SysvarS1otHashes…, {commitment: finalized,
encoding: base64})`, every 3 s (as now; a window is 64 slots, about 25 s). `SlotHashes` lists the finalized bank's ancestors newest first,
so each pair `(child, parent)` says that `parent` is the last block of its 64-slot window whenever
`child` is in a later window. The sidecar signs `(parent.slot, parent.bank_hash)` for each such
pair. It never uses the response's context slot.

**Rooted check (new, `agave` adapter).** Before signing a checkpoint, the sidecar confirms that its
node actually rooted the checkpoint's slot and the closing child's slot, not just that RPC calls
them finalized: both slots must appear in `getBlocks` at `finalized` commitment (served from the
blockstore's rooted slots, which Agave writes only in `set_root`). If either is missing it waits
and retries; it never signs from a bank the node did not root. The `firedancer` adapter has no
RPC check; its links come only from root advances (below).

Why this is enough (checked in Agave's code, 2026-12-30): `getBlocks` at `finalized` lists only
blockstore roots (`rpc/src/rpc.rs:1480-1485`), which production code marks only in votor's
`set_root` (`votor/src/root_utils.rs:148`). BankForks holds one bank per slot and `set_root` prunes
every bank that does not descend from the new root (`runtime/src/bank_forks.rs:659-697`). So
whatever bank RPC serves at `finalized` descends from the node's root, and for any rooted slot its
`SlotHashes` entry is the rooted bank's hash.

Agave needs `--rpc-port` (bind it to localhost).

**`firedancer` adapter.** Firedancer's RPC tile cannot carry the `agave` path: it answers HTTP 501
to `getBlocks`, `getBlocksWithLimit` and `getFirstAvailableBlock`, and to most methods that write
or scan (`sendTransaction`, `getProgramAccounts`, `getSignatureStatuses`, `getVoteAccounts`,
`requestAirdrop`) (`src/discof/rpc/fd_rpc_tile.c`, v26.12.2 `afdbf90`: `getBlocks` stub 1729,
dispatch 2831). So the rooted check could never pass, and the sidecar signed nothing (found live,
2026-12-30). Instead the sidecar reads what the replay tile publishes, without RPC:

- `afterglow-fd-tap` (`firedancer-tap/`, a small C program built inside the operator's Firedancer
  checkout at the validator's exact commit) loads the validator's config, rebuilds its topology as
  `firedancer monitor` does, refuses to attach unless the running validator's bootinfo shows the
  same commit and topology layout, maps the `replay_out` workspace read-only, and polls the
  `replay_out` link (`src/app/firedancer/topology.c:591`, `permit_no_consumers`) as an unregistered
  consumer: no fseq, so the replay tile never waits on it, and the pages are `PROT_READ`. It writes
  length-prefixed, versioned records to stdout: `hello{format_version, fd_version, genesis_hash}`,
  `slot_completed{slot, parent_slot, block_id, parent_block_id, bank_hash}`,
  `root_advanced{slot, block_id, bank_hash}`, and `gap` when the sequence numbers show it was
  overrun.
- The sidecar runs the tap, keeps a bounded map `block_id → (slot, parent_slot, parent_block_id,
  bank_hash)` (4096 slots below the newest `slot_completed`, even with no roots; a walk that reaches
  a forgotten block just stops), and on `root_advanced` R walks `parent_block_id` back to the session's previous root,
  yielding the links in slot order. It stops at blocks it never saw (before the tap attached); the
  first root after attaching sets the baseline, so those links are never signed anyway. Two blocks
  of one slot are told apart by block id: only the rooted one's bank hash is used.
- A `gap`, the tap exiting, an unparseable record, an unknown format version, a root that moves
  back or does not descend from the previous one, a parent block whose slot is not the one its
  child names (so every walk strictly descends and ends; it is also capped at the map's size), or a `root_advanced` bank hash that differs from
  the `slot_completed` bank hash of the same block id ends the session (new tap, new baseline),
  with a log line and a metric (`fd_session_resets`, `fd_bank_hash_mismatches`). The links need no
  separate rooted check: every one comes from a root advance.

Why this is enough (Firedancer v26.12.2, `afdbf90`, `src/discof/replay/fd_replay_tile.c`):
`root_advanced` is published only by `publish_root_advanced` (2363-2399), from
`try_notify_consensus_root` (3519-3548) and at boot (`publish_boot_slot`, the snapshot slot, which
the baseline covers). The consensus root moves only in `try_advance_root` (1232-1291): "For
something to be rooted, it must be BOTH finalized AND replayed". It walks from the finalized block
down to the current root, requires every bank on the way to be frozen with a parent (1263-1268),
and advances only if the walk reaches the root (1271-1275); a conflicting block id is "HARD FORK
DETECTED" (1257). Banks are frozen after replay, past the footer bank-hash check (1972-1984, 2023),
or for the node's own leader block (2330). `slot_completed` is published with each frozen bank's
own block id, parent block id and bank hash (2028, 2333).

Genesis: the tap hashes the `genesis.bin` at the validator's `paths.genesis` (sha256, as
Firedancer's own `read_genesis_bin`) and reports it in `hello`; the sidecar compares it with its
configured `genesis_hash` and stops on a mismatch, as with Agave's `getGenesisHash`. That file is
the genesis the validator booted from (its genesis tile loads it and checks
`expected_genesis_hash` if set), so no RPC is needed and "wrong cluster → stop" holds. A missing
file means no genesis in `hello`, and the sidecar never signs.

`/health` is red while the tap is down, when no root advanced for 30 s, or when signing is stuck
(the rooted check failing for 120 s, or 640 slots with nothing signed).
A failed tap, or one that cannot be started, is restarted after 3 s, doubling to at most 60 s (the
wait is logged once); a tap that says hello and delivers a root resets the delay. `rpc` is optional
for `afterglow-firedancer`: it is read only for the
FalconKey alarm and `status` (which reports that part as unavailable without it).

The tap is a trust boundary: the sidecar signs what the tap reports. It runs from the fixed path
`/usr/local/libexec/afterglow/afterglow-fd-tap` (6.4), and at startup the sidecar refuses it if,
after resolving symlinks, it is not owned by root (the sidecar runs as the validator's user, so a
tap that user owns is not trusted), is writable by group or others, or sits under a directory (up
to `/`) with those faults; a root-owned sticky directory such as `/tmp` is allowed. The validator's
config (`fd_config_path`), which names the workspace and genesis the tap reads, gets the same check,
owned by root or the sidecar's user. Install the tap with `install -o root -g root -m 0755` (as
`scripts/install.sh` does), not from the build tree. The tap drops to the validator's uid/gid after joining
the workspace, and logs to stderr only (or to its own `--log-path`); it never opens the validator's
`[log] path`, which Firedancer's `fd_main` would (appending to the validator's log, or for `"-"`
writing to stdout, the record stream). Strings from the tap are stripped of control characters
before they are logged.

The tap is coupled to Firedancer's build (struct layouts, topology); an upstream read-only consumer
API, or a `getBlocks` in the RPC tile, would remove that coupling (`scripts/fd/UPSTREAM-getBlocks.md`).
The mixed Agave + Firedancer run is in the README's live runs (Part 10's gate).

### 6.2 What it keeps

From Leo's branch and the review fixes on master: one sidecar per key (file lock), never signs a
slot twice across restarts (slot record written before the post), and exits if the node's genesis hash is not the configured cluster's.

### 6.3 Changes

- Replace catch-up with the baseline rule in 2.4 (snapshot boot).
- Keep each signature made for the last 448 slots and re-post them when the coordinator's
  `boot_id` changes (Part 4, item 7).
- The rooted check in 6.1, and the `firedancer` adapter (tap) in 6.1.
- Log the lock hint (2.3).
- `status` prints the key's onchain state: registered slot, `bls_recovery`,
  pending re-registration, and the last checkpoint it signed that finalized.
- One binary per client, `afterglow-agave` and `afterglow-firedancer` (2026-12-30, at the user's
  request; this reverses the earlier "one binary, one config" line). Build the one your node runs.
  An `afterglow-sidecar` config (`client`, `server` or `fd_tap_path`) is refused with a message
  naming the right binary. The `afterglow-sidecar` binary is removed (nothing ran it in
  production).

### 6.4 Packaging

- Configs: `/etc/afterglow/agave.toml` (`coordinator`, `vote`, `falcon_key`, `genesis_hash`, `rpc`
  required, `metrics_bind`) and `/etc/afterglow/firedancer.toml` (the same with `rpc` optional, plus
  `fd_config_path`). Unknown keys are refused. Examples in `packaging/config/`, listing the four
  clusters (mainnet-beta, devnet, testnet, edgenet) the program is deployed on.
- The tap has one fixed path, `/usr/local/libexec/afterglow/afterglow-fd-tap`. No config key moves
  it (a hidden flag does, for tests and throwaway installs). It must be root-owned and read-only,
  up to `/`: the Firedancer sidecar runs as the validator's user, so a tap that user owns is not
  trusted. `fd_config_path` gets the same check but may also be owned by the validator's user. The
  tap checks its build commit against the validator's bootinfo.
- `check` verifies config, key files, slot-record directory, lock, the source (Agave: RPC and genesis;
  Firedancer: tap trusted, started, hello, genesis, stopped), the coordinator's `/v1/boot`, and the
  registration (unknown without `rpc`). Any failure exits non-zero.
- `scripts/install.sh agave|firedancer [--fd-src DIR] [--user U] [--prefix P] [--unit-name N]
  [--dry-run]`: idempotent; builds the binary (and for Firedancer the tap, installed
  `root:root 0755`), creates the service user (Agave: `afterglow`; Firedancer: the validator's user,
  never root), `/etc/afterglow` (0750) and `/var/lib/afterglow` (0700), installs the example config
  if none exists and the systemd unit, runs `check` and prints the next steps (keygen, register,
  `systemctl enable --now`). It never starts the service.
- Units `packaging/systemd/afterglow-{agave,firedancer}.service`: `Restart=always`, `RestartSec=5`,
  `NoNewPrivileges`, `ProtectSystem=strict`, `ProtectHome`, `PrivateTmp`, `ReadWritePaths=` the key
  directory, journald, `After=` the validator's unit (a placeholder to edit). The Firedancer unit runs
  as the validator's user and reads the hugetlbfs mounts read-only.

## 7. epoch-stakes-service

### 7.1 Where it lives

A new crate `service/` in `blueshift-gg/epoch-stakes-program`, next to the Rust crank, built on the
same `epoch_stakes_sdk::client::EpochStakesClient`. No new repo and no published SDK. Its k8s
manifests and deploy workflow live in that repo too, in the `is-solana-quantum-yet` layout
(`k8s/base`, image on ghcr, applied with the `KUBE_CONFIG` secret; that repo has a single
environment, so the per-network overlays are new and their layout is left to the builder).

The GitHub Actions crank in `blueshift-gg/epoch-stakes-crank` stays for manual runs by anyone in
the org: its schedule is removed and it keeps `workflow_dispatch`. Two automatic cranks would race
each other and pay for duplicate upload buffers.

### 7.2 What it does

One process per network, `replicas: 1`, `strategy: Recreate` (two pods would race the same way).
Each has its own crank keypair, RPC and sigmabuffer, so one network failing never touches another.
The keys are new (my call), not the GitHub crank's: buffer seeds come from payer + epoch, so a
manual GitHub run during a roll would otherwise share the pod's buffer. Setup deploys one
sigmabuffer per new key (about 0.006 SOL each) and funds each key (about 1 SOL; the state accounts
already exist on every network the GitHub crank serves). The GitHub crank keeps its own key.

Loop:
1. Read the clock epoch and `current`.
2. If `current` is behind, run `crank()` (the same steps as the Rust crank: grow, quote, upload,
   `update`, close buffer). Retry failures with backoff up to 30 s.
3. Sleep until the next check: 60 s normally, 5 s from 30 s before the epoch boundary until
   `current` holds the new epoch.

Alerts go to Telegram with the same messages and dedup rules as the TS crank (stake set rolled,
sigmabuffer deployed, low balance once a day, failure on first sight or change then every 6 h,
recovery). Alert state is kept in memory; a restart may repeat one alert.

### 7.3 Health

`GET /health` on port 8080:
- **200** `{"epoch":N,"current":N,"balance_sol":x}` when the last check succeeded less than 3
  minutes ago and `current` holds the clock epoch, or the epoch began less than 10 minutes ago.
- **503** with the reason otherwise: check failing, `current` behind past the grace period, or
  balance below the threshold.

That is what the uptime monitor polls, one URL per network. `/metrics` exports epoch, `current`
epoch, lag, balance and crank duration for Prometheus.

## 8. Phase 2: own-vote gate (not in this build)

An optional sidecar setting that adds the second guarantee in 2.2: sign `(slot, bank_hash)` only if
the validator itself cast a Final vote for `slot` and a notar vote for the block it rooted there.

- **Agave:** read the vote history file (`vote_history-<identity>.bin`, written before each vote is
  sent).
- **Firedancer:** blocked until we find a way to read its own votes without client changes. Its
  vote history file has no votes, and `replay_out` carries completed blocks, footers and roots but
  not votes. The `votor_sign` link is the candidate; reading it from outside needs confirming with
  the Firedancer team.

The message and coordinator do not change; a gated validator simply signs less often when its votes
disagree with what its node rooted. This gets its own design once phase 1 runs.

## 9. Repos and migration

| Repo | Contents after the split |
|---|---|
| `blueshift-gg/afterglow` | `program/`, `crates/afterglow` (layouts, ids), `crates/afterglow-core` (messages), `crates/afterglow-client`, `coordinator/` (was `server/`), `sidecar/`, `api/` (new), `loadgen/`, `k8s/` (coordinator and API, per network) |
| `blueshift-gg/epoch-stakes-program` | adds `service/` and its `k8s/` |
| `blueshift-gg/epoch-stakes-crank` | schedule removed; manual only |
| `blueshift-gg/infrastructure` | adds one Postgres database and user per network for the API |
| `blueshift-gg/solana-bls` | unchanged; consumed from crates.io |

Afterglow stays one repo because its pieces share a message format: Leo's v2 change touched the
program, coordinator and sidecar in one commit. Separate repos would mean publishing
`afterglow-core` and releasing in lockstep. Each piece still builds, deploys and releases on its own.

Migration order:
1. Master already has Leo's review fixes (PR #1). Merge `feat/rooted-checkpoints` on top.
   Afterglow targets Alpenglow clusters only (registration needs the vote account's BLS key). The
   program is deployed on devnet only, with test data; message v2 goes there first, by in-place
   upgrade or a new program id, whichever the builder finds cleaner given that `Latest` changes
   size. Mainnet deploys happen only with Dean.
2. Publish a real `solana-bls` version (crates.io has `0.0.0`, the README says `0.1.0`), then
   switch to it. Its latest commit removed the `std` feature: the client and server must use the
   hint API it now offers on host targets.
3. Rename `server/` to `coordinator/` (crate, binary, docs, scripts).
4. Coordinator changes (Part 4), sidecar changes (Part 6).
5. `afterglow-api` (Part 5) and its database.
6. k8s manifests and deploy workflows for coordinator and API; devnet first.
7. `epoch-stakes-service` (Part 7) on devnet, then testnet, then mainnet; then remove the GitHub
   crank's schedule.

## 10. Release gates

- Workspace tests, program CU ranges and `check-sbf-frames` unchanged.
- `scripts/cluster` (four local Alpenglow validators with sidecars) finalizes checkpoints onchain.
- One sidecar against a Firedancer node on devnet or testnet produces signatures the coordinator
  accepts.
- Each `/health` goes red when its condition breaks (killed RPC, stale epoch, drained payer) and
  green again after.

## 11. Non-goals and anti-goals

Non-goals: changing any validator client; making Afterglow a liveness requirement; enforcing
locked stake onchain; the own-vote gate (phase 2); Geyser (removed).

Anti-goals (a failure even if it runs):
- A sidecar signing a bank hash its node did not compute.
- Afterglow halting or slowing Alpenglow in any way.
- A failure on one network affecting another network's epoch stakes or coordinator.
- A green `/health` while the thing it watches is broken.

## 12. Keys in k8s

The coordinator's fee payer and the epoch-stakes crank key, one per network, follow the existing
pattern (my call): GitHub Actions secrets pushed into plain k8s secrets. Balances stay small (a few
SOL), and both services alert and go red on `/health` below their threshold.

## 13. Left to the builder

Crate-internal structure, SSE library, the indexer's table layout, retry and backoff constants not
named here, metrics names, and the exact k8s overlay layout within the pattern named in 7.1.

## Appendix A: root-only-after-replay check

Checked 2026-12-30. Alpenglow votes and certificates cover `(slot, block_id)`, never the bank hash
(agave `votor-messages/src/vote.rs:202-206`).

**Agave** (local checkout, May 2026):
- A finalization certificate only records the block as finalized and asks for repair
  (`votor/src/event_handler.rs:417-420`).
- Rooting goes through `check_rootable_blocks` (`event_handler.rs:795-834`): the bank must be in
  BankForks, frozen, carry the certified `block_id`, and the node must have voted in the slot.
  `set_root` panics if the bank is missing (`votor/src/root_utils.rs:124-128`).
- A footer bank-hash mismatch freezes and then marks the slot dead
  (`block_component_processor.rs:456`, `bank.rs:2682`, `replay_stage.rs:3605-3640`). The node never
  adopts the footer's or certificate's hash; a finalized dead block stalls the root
  (`block_id_repair_service.rs:741`).
- **Caveats.** RPC `finalized` moves on the certificate alone (`consensus_pool_service.rs:351`,
  `commitment_service.rs:196-201`) and looks banks up by slot, falling back to the root bank
  (`rpc.rs:361-394`): see 2.4 and the rooted check in 6.1. Untested edge case: a dead bank is frozen
  and keeps its `block_id` (`replay_stage.rs:3582`), and a skip vote counts as `voted(slot)`
  (`vote_history.rs:177-178`), so `check_rootable_blocks` might root it; even then its hash is the
  node's own. To be confirmed in the local-cluster test.

**Firedancer** (`2182226`, 2026-12-23):
- `try_advance_root` (`src/discof/replay/fd_replay_tile.c:1285-1344`) requires a block to be both
  finalized and replayed, and stops at any bank not `FD_BANK_STATE_FROZEN`; an early certificate is
  parked.
- `REPLAY_SIG_ROOT_ADVANCED` is published only for frozen banks, with their own bank hash
  (`publish_root_advanced`, 2429-2466); the RPC tile's `finalized` bank comes from it
  (`src/discof/rpc/fd_rpc_tile.c:850-854`, 1264-1270).
- A `BAD_FOOTER` dead block that is or becomes finalized ends the process with "HARD FORK DETECTED"
  (2034-2067, 1308-1311).

**Snapshot boot (both).** The snapshot slot is rooted without replay, and its `SlotHashes` come from
the snapshot's producer (Firedancer `publish_boot_slot` 2472-2486). They roll out after 512 slots;
the sidecar never signs them (2.4).
