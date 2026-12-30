# Draft issue for firedancer-io/firedancer (not posted)

## Bank hash differs from Agave 4.4.1 for a block with vote `InitializeAccountV2`; replay halts

**Versions.**
- Firedancer: v26.12.2, `afdbf90cb074df301550fed6f7a5c9d543d8d76c`, full client (`firedancer-dev`).
  It runs as a non-leader follower with the socket provider.
- Agave: 4.4.1 (`solana-test-validator --alpenglow`, default feature set: every feature active),
  the cluster's bootstrap and only leader at the time.

**What happens.** Agave produces a block whose only transaction creates a vote account:

1. `system createAccount`, sized and funded for a vote account.
2. vote `InitializeAccountV2` (SIMD-0464) with a BLS pubkey and its proof of possession. The node
   and the authorized voter are the same keypair.

Agave executes it successfully (`err: null`). Firedancer replays the block, gets another bank hash,
marks it dead, and then exits on the finalization certificate:

```
WARNING replay:0 fd_replay_tile.c(1972): slot 2254: bank hash mismatch, footer declares
  3m3Qin5t6YdTTaTGPufCqcMBcc9MZ1Ua9cn2jCeyVoKb but executed 58xLSsFZN4ocrCBMM8eGRXjKzsoteVCNHecDKXWBjXmV.
ERR     replay:0 fd_replay_tile.c(4676): HARD FORK DETECTED for slot 2254 block ID `7MRHLf7CSdrNcwYDBxuqZ6moRS7vCme71ZgPgDqFtDmv`
ERR     pidns    run.c(730): tile replay:0 exited with signal 31 (SIGSYS-Bad system call)
```

| | Run 1 (2026-12-30 06:59) | Run 2 (2026-12-30 07:57, `cluster.sh all`) |
|---|---|---|
| Slot | 2254 | 406 |
| Agave bank hash (block footer, `SlotHashes`) | `3m3Qin5t6YdTTaTGPufCqcMBcc9MZ1Ua9cn2jCeyVoKb` | `GN5nQrhs8spS7sVGdiHCogwB5hD3ivtMpxChXtviupoA` |
| Firedancer executed bank hash | `58xLSsFZN4ocrCBMM8eGRXjKzsoteVCNHecDKXWBjXmV` | `4jabZ5EdJCHXPemikM1Kfhroqfg8RRpgwQ1AJzmt61x1` |
| Transaction | `29bajVztDVRSqeeETyFho7infHGhYj2BwJ7PgLJK6KajYCKWvhHCumwGYra7p7sPdpHVPGnubx2SwwCqGqk6ZbGf` | `2wWYy8Wp1EVPRKRSGGiGEXp69dSHLk9nE4nJ5Sjq6grWVmkAB2VAX3j6mhReXqoR9yzCLNYWUWu9DCBMqTjfCrKq` |

Every earlier slot matched, and so did every later slot after Firedancer was restarted from an Agave
snapshot taken past the block. Only this transaction's block diverges, and it has diverged every
time.

**Repro.**

1. Start `solana-test-validator --alpenglow --slots-per-epoch 512` (Agave 4.4.1) with gossip on
   127.0.0.1:28001 and RPC on 28899.
2. Join a Firedancer v26.12.2 validator to it. Use an entrypoint of `127.0.0.1:28001`, snapshots from
   the test validator's RPC, and the test validator's `genesis.bin`. Wait until it roots at the tip.
3. From any funded keypair, send one transaction with `system createAccount` (vote account size, rent
   plus some SOL) and vote `InitializeAccountV2` with a BLS key derived from the node keypair, plus
   its proof of possession. Node = authorized voter = authorized withdrawer.
4. Firedancer logs the mismatch for that slot and exits once the slot is finalized.

Our driver for steps 1-3 (Rust): `e2e local-validator` in our repository; the instruction is built
with `solana_vote_interface::instruction::create_account_with_config_v2` and a `VoteInitV2`
(`crates/afterglow-client/examples/e2e.rs`, `create_vote_ixs`).
We can share the exact transaction bytes (`getTransaction` output for the signatures above) and the
Agave ledger.

**Expected.** The same bank hash as Agave. Either Firedancer's vote program `InitializeAccountV2`
differs from Agave's (account data layout, size, BLS PoP handling, rent or epoch-credit fields), or
a feature gate's activation differs between the two clients on this genesis.

**Impact.** On a mixed cluster, any Firedancer node halts on the first BLS vote account created with
`InitializeAccountV2`. Fail-safe (it never roots the block), but it is a liveness bug for that node.
