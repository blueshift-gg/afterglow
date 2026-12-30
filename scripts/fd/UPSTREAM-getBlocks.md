# Draft issue for firedancer-io/firedancer (not posted)

## RPC: `getBlocks` returns 501; a read-only way to follow rooted blocks

**Version.** v26.12.2 (`afdbf90cb074df301550fed6f7a5c9d543d8d76c`), full client. Also checked at
`main` 8b3a838 (2026-12-30).

**What happens.** `getBlocks`, `getBlocksWithLimit` and `getFirstAvailableBlock` answer HTTP 501
with an empty body for any range. Each is in the RPC tile's dispatch table
(`src/discof/rpc/fd_rpc_tile.c:2831` at v26.12.2) but goes to an `UNIMPLEMENTED(...)` stub
(`getBlocks` at line 1729).

```sh
curl -s -o /dev/null -w '%{http_code}\n' http://127.0.0.1:8899 -H 'Content-Type: application/json' \
  -d '{"jsonrpc":"2.0","id":1,"method":"getBlocks","params":[100,160,{"commitment":"finalized"}]}'
# 501
```

**Why we need it.** We run a validator sidecar that signs one checkpoint per 64-slot window: the
`(slot, bank_hash)` of a block its own node replayed and rooted. On Agave it reads `SlotHashes` at
`finalized` and then asks `getBlocks` at `finalized` whether the node actually rooted the
checkpoint block and the block that closes the window. It signs nothing until both are listed. On
Firedancer that check can never pass, so the sidecar fails safe and signs nothing.

**What we do now.** We build a small reader, `afterglow-fd-tap`, inside the operator's checkout at
the validator's exact commit. It rebuilds the topology from the validator's config (as
`firedancer monitor` does) and requires the running validator's bootinfo to show the same commit
and layout hash. It then maps the `replay_out` workspace read-only and polls `replay_out` as an
unregistered consumer, without an fseq. It forwards `slot_completed` (slot, parent slot, block id,
parent block id, bank hash) and `root_advanced` (slot, block id, bank hash). The sidecar walks
block ids from each new root back to the previous one.

This works: live, in a mixed cluster with Agave 4.4.1, every one of 158 tapped roots had the bank
hash in Agave's `SlotHashes`, and the replay tile showed no backpressure. But it couples us to
Firedancer's struct layouts and topology, so it must be rebuilt for every release.

**Asks (either would do):**

1. Implement `getBlocks` / `getBlocksWithLimit` at `finalized` (and `confirmed`) for the slots the
   node rooted (`try_advance_root`). The replay tile already publishes `root_advanced` to the RPC
   tile.
2. Or a supported, versioned, read-only way to follow `slot_completed` and `root_advanced` from
   outside the validator. For example, a documented consumer API on `replay_out` (layout version
   in the link, no fseq needed), or a small feed like the gossip/metrics endpoints. That would
   remove the build coupling entirely.

---

## Separate finding: bank hash divergence on vote `InitializeAccountV2` (should be its own issue)

Agave 4.4.1 `solana-test-validator --alpenglow` was the bootstrap, with a Firedancer v26.12.2
(`afdbf90`) validator following it. Slot 2254 held one transaction:
`system createAccount` plus vote `InitializeAccountV2` with a BLS pubkey and proof of possession
(the new account later became Firedancer's own vote account). Agave executed it successfully.
Firedancer logged
`slot 2254: bank hash mismatch, footer declares 3m3Qin5t6YdTTaTGPufCqcMBcc9MZ1Ua9cn2jCeyVoKb but
executed 58xLSsFZN4ocrCBMM8eGRXjKzsoteVCNHecDKXWBjXmV`, then
`HARD FORK DETECTED for slot 2254`, and the replay tile exited. Restarted from a later snapshot,
it followed the cluster. Transaction:
`29bajVztDVRSqeeETyFho7infHGhYj2BwJ7PgLJK6KajYCKWvhHCumwGYra7p7sPdpHVPGnubx2SwwCqGqk6ZbGf`.
The feature set is the test validator's default (all features active).
