# Firedancer

Spec Part 10's release gate asks for one sidecar against a Firedancer node
whose signatures the coordinator accepts. It passed on 2026-12-30 in a mixed
Agave + Firedancer cluster, with the sidecar's `firedancer` adapter reading
`afterglow-fd-tap` ([`firedancer-tap/`](../../firedancer-tap/), spec 6.1);
results in the README's live runs. This directory holds both runs:

- [`cluster.sh`](cluster.sh), [`fd-join.toml`](fd-join.toml),
  [`watch.py`](watch.py): the mixed cluster and the gate (below).
- [`run.sh`](run.sh), [`fd.toml`](fd.toml), [`fixtures/`](fixtures/): the
  first try, the `agave` adapter on Firedancer's RPC, which signs nothing
  because the RPC tile does not implement `getBlocks`.
- [`UPSTREAM-getBlocks.md`](UPSTREAM-getBlocks.md) and
  [`UPSTREAM-bankhash-divergence.md`](UPSTREAM-bankhash-divergence.md):
  draft issues for the Firedancer team (not posted).

## The mixed cluster

On an x86_64 Linux host, as root (Firedancer drops to `nobody`):

```sh
git clone https://github.com/firedancer-io/firedancer && cd firedancer
git checkout v26.12.2 && git submodule update --init --recursive
./deps.sh check && make -j firedancer-dev
/path/to/afterglow/firedancer-tap/build.sh .   # cluster.sh prep installs it root-owned
# In this repository (and epoch-stakes-program @ a14dd59, built):
scripts/check-sbf-frames.sh
cargo build --release -p afterglow-agave -p afterglow-firedancer -p afterglow-coordinator --bins
cargo build --release -p afterglow-client --example e2e
scripts/fd/cluster.sh all      # every step, then down; non-zero unless all checks pass
```

`cluster.sh` documents each step; `all` runs prep, up, stake, afterglow,
watch 3, restart, tapkill, watch 3, and always `down` at the end, even
after a failure. `restart` and `tapkill` check their outcome: a new baseline
above the slot record, the first new signature above it, and no slot signed
twice. The test validator (Agave 4.4.1,
`--alpenglow`) is the bootstrap and serves the coordinator and crank;
Firedancer joins it over gossip from its snapshot and gets 900,000 SOL of
stake (47% once active), so every checkpoint needs both. Firedancer's
sidecar is `afterglow-firedancer`, with no `rpc` (and the test validator's is
`afterglow-agave`). `watch` reads each
finalized checkpoint from `/v1/checkpoints/{slot}` and counts it only if
Firedancer's sidecar signed it and the other stake is under 60%.

Things found on the way, handled by the script:

- Firedancer's genesis client asks the entrypoint's IP on port 8899. On a
  shared host that is someone else's node, so the script copies the
  cluster's `genesis.bin` into place and sets `genesis_download = false`.
  Snapshots come only from the test validator's RPC.
- Firedancer 26.12.2 and Agave 4.4.1 compute different bank hashes for the
  block holding the vote program's `InitializeAccountV2`. Firedancer halts
  with "HARD FORK DETECTED", so `stake` logs the slot, the transaction and
  Firedancer's mismatch line, then restarts Firedancer from a snapshot taken
  120 slots later (snapshots come every 100). Draft issue:
  [`UPSTREAM-bankhash-divergence.md`](UPSTREAM-bankhash-divergence.md).
- Started early in the test validator's life, Firedancer once never showed
  up in the validator's gossip and got no shreds. `up` retries.

`prep` starts from nothing (the script's state directory is wiped, old logs
moved aside), records the host, and `down` diffs it (listening ports,
hugepages, the two socket buffer sysctls, `/root`'s ACL). Only `configure
init hugetlbfs sysctl` runs, never XDP or ethtool. `down` removes only the
`u:nobody` ACL entry it added (and the mask that came with it), never other
entries.

## What the RPC tile answers

Firedancer v26.12.2 (`afdbf90cb074df301550fed6f7a5c9d543d8d76c`), full client
(`firedancer-dev`, discof), on a single-node development cluster. Raw answers
are in [`fixtures/`](fixtures/): `<name>.request`, `.status`, `.headers`, `.body`.

| Call | Answer |
|---|---|
| `getAccountInfo(SysvarS1otHashes…, {finalized, base64})` | 200. Same shape as Agave's: `context.slot` is the finalized bank (282) and the newest `SlotHashes` entry is its parent (281). The sidecar parses it unchanged. |
| `getBlocks(a, b, {finalized})`, a recent range or one from slot 0 | **501 Not Implemented, empty body** |
| `getGenesisHash` | 200, base58 string |
| `getSlot({finalized})` | 200 |
| `getBlocksWithLimit`, `getFirstAvailableBlock` | 501 |

In the source, `getBlocks` is dispatched (`src/discof/rpc/fd_rpc_tile.c:2831`
at v26.12.2) to `UNIMPLEMENTED(getBlocks)` (line 1729), which returns HTTP 501.
The same holds at `main` 8b3a838 (2026-12-30) and at 2182226, the commit spec
6.1 cites: the dispatch table lists the method, but its handler is a stub. No
branch of the repository implements it. The tile also answers 501 to
`sendTransaction`, `getProgramAccounts`, `getSignatureStatuses`,
`getVoteAccounts` and `requestAirdrop`, so a coordinator or crank cannot use a
Firedancer RPC either. A cluster led by Firedancer would need an Agave RPC
node following it for those.

## The `agave` adapter against Firedancer's RPC (first try)

`sidecar/src/source/agave.rs` `firedancer_fixtures_parse` and `sidecar/src/run.rs`
`firedancer_node_signs_nothing` replay the recorded answers byte for byte
(`testutil::Recorded`). The first checks `SlotHashes`, the genesis hash and
both `getBlocks` answers. The second runs the sidecar's loop on two
`SlotHashes` reads 136 slots apart with `getBlocks` at 501: two checkpoints are
found, none is signed, the cursor stays put, and the waits turn `/health` red.
After a restart the new baseline sits above both checkpoints, so neither is
ever checked again.

Live, with the release sidecar on the node's RPC (`run.sh`, 2026-12-30): every
poll logged `checking the checkpoints are rooted: getBlocks via
http://127.0.0.1:18899: HTTP status server error (501 Not Implemented)`.
The session started at baseline 77. After 150 s the sidecar had
`windows_signed 0` and 46 rooted-check waits, and `/health` returned 503
`rooted check failing for 137s`. Restarted, it began a new session at baseline
885 and ran 30 s with 9 more failed checks, still signing nothing. No slot
record was ever written. An earlier hand-run session (baseline 505, restart at
1233) gave the same result.

## Running the first try

```sh
cargo build --release -p afterglow-agave
scripts/fd/run.sh <firedancer>/build/native/gcc/*/bin/firedancer-dev \
  target/release/afterglow-agave /root/afterglow-fd
```

[`fd.toml`](fd.toml) keeps the node off the defaults a shared host often uses:
ports 17999-19007, the socket provider on `lo` (never XDP, no ethtool), idle
tiles sleeping (`efficient`), telemetry off, and memory cut down to about 39 GiB
of 2 MiB hugepages. `run.sh` records the host first (listening ports, hugepages,
the sysctls Firedancer touches, ACLs). It runs only the `hugetlbfs`, `sysctl`,
`keys`, `genesis` and `snapshots` configure stages, then `dev --no-configure`.
It probes the RPC into `<work-dir>/fixtures` and runs the sidecar twice. On
exit it stops only its own processes and undoes every change:
`configure fini` leaves the hugepages reserved and the sysctls raised, so the
script writes the recorded values back. It then prints a before/after diff.

`firedancer-dev dev` reuses `genesis.bin` and the vote history in its ledger,
and a restarted node did not produce blocks on the old genesis. `run.sh`
therefore deletes the ledger at both ends, so each run starts a new chain.
