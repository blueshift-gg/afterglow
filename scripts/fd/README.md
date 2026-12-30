# Firedancer check

The release gate (spec Part 10) asks for one sidecar against a Firedancer node
whose signatures the coordinator accepts. This directory holds what was run
toward it on 2026-12-30, and why it stops short: **Firedancer's RPC tile does
not implement `getBlocks`**, so the sidecar's rooted check (spec 6.1) can never
pass against a Firedancer node, and the sidecar signs nothing. That is the safe
outcome. Accepting a Firedancer sidecar needs either `getBlocks` in Firedancer
or a reviewed change to the rooted check. Nothing here weakens it.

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

## The sidecar against it

`sidecar/src/source.rs` `firedancer_fixtures_parse` and `sidecar/src/run.rs`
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

## Running it

On an x86_64 Linux host, as root (Firedancer drops to `nobody`):

```sh
git clone https://github.com/firedancer-io/firedancer && cd firedancer
git checkout v26.12.2 && git submodule update --init --recursive
./deps.sh check && make -j firedancer-dev
# Then, in this repository:
cargo build --release -p afterglow-sidecar
scripts/fd/run.sh <firedancer>/build/native/gcc/*/bin/firedancer-dev \
  target/release/afterglow-sidecar /root/afterglow-fd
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
