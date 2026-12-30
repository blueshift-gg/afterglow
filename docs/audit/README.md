# Audit package

For an external auditor. References are to the commit this file is in; the
deployed program is described under [What to audit](#what-to-audit).

Start with the [spec](../superpowers/specs/2026-12-30-afterglow-split-design.md),
Part 2 (the guarantee) and Part 3 (the program), then the
[README](../../README.md).

## What to audit

| Component | Path | Why it matters |
|---|---|---|
| Onchain program | `program/src/`, `crates/afterglow/src/` | Decides which checkpoints are final, and who holds which key |
| Sidecar signing path | `sidecar/src/run.rs`, `signer.rs`, `source/agave.rs`, `source/firedancer.rs`, `source/tap.rs` | Must never sign a hash its node did not compute, or two in one window |
| Firedancer tap | `firedancer-tap/tap.c` | Reads another process's shared memory; what it reports gets signed |
| Coordinator finalizer | `coordinator/src/finalizer.rs`, `ingest.rs`, `submit.rs` | Spends SOL on requests from the public |
| `solana-bls` 0.0.0 | crates.io, used by `program/src/bls.rs` | Early release; checks every BLS-authorized registration |

Afterglow also trusts the
[epoch-stakes program](https://github.com/blueshift-gg/epoch-stakes-program)
for every validator's stake. It is a separate program with its own upgrade
authority, and it should be in scope or audited alongside.

**Commits**

| What | Commit |
|---|---|
| Program as deployed on all four clusters | `90613d9` |
| Its build (306,288 bytes) | sha256 `1bcae5507774a4da17b99cf489cb91e04e8c2a2e4136b8888b15e1b4a897a8d0` |
| epoch-stakes, as tested with | `a14dd59` |
| Firedancer the tap is tested with | v26.12.2, `afdbf90cb074df301550fed6f7a5c9d543d8d76c` |

Rebuilding `90613d9` on a second machine on 2026-12-30 gave the same hash.
`program/src` has changed once since: a comment and a lint attribute above
`verify`. That shifts line numbers in panic messages, so a build of the current
commit has a different hash with the same logic.

## Threats and what stops them

The attacker can forge any BLS signature. Falcon-512 and SHA-256 are assumed
to hold.

| Threat | Stopped by | Where |
|---|---|---|
| Certificates for a block that cannot be replayed, or has a wrong bank hash | Only blocks the node itself replayed and rooted are signed | rooted check, `sidecar/src/run.rs:334`; Firedancer roots, `sidecar/src/source/firedancer.rs:185` |
| Different blocks shown to different nodes | Neither side reaches 60%; the first to finalize a slot is the only one | `program/src/quorum.rs:364` |
| Replaying another cluster's checkpoint | `(slot, bank_hash)` must be in this cluster's `SlotHashes` | `program/src/quorum.rs:102` |
| Replacing a registered Falcon key with a forged BLS signature | Delay of two full epochs; the holder can cancel, or turn BLS recovery off for good | `program/src/registry.rs:329`, `program/src/registry.rs:256` |
| Outrunning the holder's cancel with repeated requests | One request per epoch while one is pending | `program/src/registry.rs:263` |
| Replaying a key action | A counter in every signed message, raised by every change | `program/src/registry.rs:196` |
| Invented stake | Only epoch-stakes' two accounts, by address and owner, for the right epoch, not empty | `program/src/quorum.rs:144` |
| Hash values from a snapshot's producer | Nothing up to and including the first bank the session read is signed | `sidecar/src/run.rs:322` |
| Swapping the tap, or pointing it at forged memory | Tap owned by root only; validator config owned by root or its user; neither writable by others, nor any directory above | `sidecar/src/source/firedancer.rs:302`, `sidecar/src/source/firedancer.rs:328` |
| A tap built for another Firedancer version misreading memory | Commit and topology layout must match the running validator | `firedancer-tap/tap.c:140` |
| Draining the coordinator's payer | Checks everything the program would before paying; rate limits; one paid action per vote, kind and epoch | `coordinator/src/submit.rs:178` |

**Not stopped, by design:** forged certificates for a *valid* block that honest
validators did not vote for, shown to every node first. The ledger stays valid,
but the attacker picks between valid histories.

## Invariants

**Program**

1. `Latest.slot` never goes down, and one slot never gets two final bank
   hashes. `program/src/quorum.rs:364`,
   and `Latest` is written only at `program/src/quorum.rs:415`.
2. Final means `signed × 10,000 >= total × 6,000`, computed in `u128`.
   `program/src/quorum.rs:410`
3. A validator's stake is added at most once per quorum.
   `program/src/quorum.rs:392`
4. A key cannot sign for slots from before it was installed.
   `program/src/quorum.rs:396`
5. The stake set at `verify` has the epoch and total stake recorded at `open`.
   `program/src/quorum.rs:370`
6. One key account per vote account, at the canonical bump.
   `program/src/registry.rs:107`
7. Quorum rent goes back only to whoever opened it, and never while the quorum
   is the current `Latest`. `program/src/quorum.rs:450`

**Sidecar**

8. The slot record is on disk, synced, before the signature is made.
   `sidecar/src/run.rs:350`, `sidecar/src/signer.rs:100`
9. At most one signature per 64-slot window per vote, across restarts.
   `sidecar/src/signer.rs:102`
    The record lies beside the key: this holds only while every key used for
    the vote stays in one directory.
10. One sidecar per key and per vote *in one key directory*. Nothing enforces
    this across directories or hosts. `sidecar/src/signer.rs:72`
11. The node's genesis hash is checked before signing.
    `sidecar/src/run.rs:304`

**Tap**

12. Memory is mapped read-only, and a record overwritten while being read is
    reported as a gap, never passed on.
    `firedancer-tap/tap.c:246`
13. A gap, tap exit, bad record or bank hash mismatch ends the session, so the
    next one starts from a new baseline.
    `sidecar/src/source/firedancer.rs:480`

## Known limits

- **Upgrade authority.** One Ed25519 key can replace the program
  ([proposal](../ops/upgrade-authority.md)). epoch-stakes has the same exposure.
- **Registration is BLS-only.** A vote account not registered before BLS breaks
  can be registered by the attacker.
- **Post-quantum finality is reported, not enforced.** The program finalizes on
  all signed stake; locked stake is counted offchain.
- **Phase 2 is not built.** The sidecar does not check that its own validator
  voted for the block (spec, Part 8).
- **Shared program id.** An operator who reuses keys across clusters can have
  registration and rotation messages replayed between them. Only that
  operator's own chosen keys can be installed this way.
- **Firedancer and Agave disagree on one block.** Firedancer v26.12.2 computes a
  different bank hash than Agave 4.4.1 for a block holding the vote program's
  `InitializeAccountV2`, and halts. Reproduced on 2026-12-30;
  [draft report](../../scripts/fd/UPSTREAM-bankhash-divergence.md).
- **Root only after replay** is a property of the validator clients, checked by
  reading their code (spec, Appendix A). Recheck it at each major version.

## Build and test

Needs Agave 4.4.1 with platform-tools v1.57, and Rust 1.100.1. The program has
to be built first: its tests load the `.so`.

```sh
cargo build-sbf --manifest-path program/Cargo.toml --arch v3
scripts/check-sbf-frames.sh            # stack frames within limits
cargo test --workspace                 # 367 tests on 2026-12-31
node idl/check.mjs                     # IDL against the program
# One test validator, end to end; what to build first is in the script header.
EPOCH_STAKES_DIR=../epoch-stakes-program scripts/e2e-local.sh <work-dir>
```

The four-validator and mixed Agave + Firedancer clusters are described in the
[README](../../README.md#four-validators) and
[`scripts/fd/README.md`](../../scripts/fd/README.md).

To check the deployed program, build `90613d9` and compare:

```sh
solana program dump Afterg1owgMvi2UpoXsuQUsFYPEXR7MXJQfv3T5B1xGQ dump.so -u mainnet-beta
shasum -a 256 dump.so target/deploy/afterglow_program.so
```

## Earlier internal reviews

All were done by AI agents during development; there has been no external audit.
Full logs are in [`handoff/ledgers`](../superpowers/handoff/ledgers/).

| Review | Main findings, all fixed |
|---|---|
| Program and core, per task and whole branch | A finalized checkpoint could be shown as superseded; dropped candidates sent no event; re-posts after a restart were counted as rejections; undelivered posts were lost on a sidecar restart; `/health` stayed green while the rooted check failed |
| During core work | One program id on every cluster let a devnet checkpoint stall mainnet; led to the `SlotHashes` check at `open` |
| Firedancer adapter | A cyclic parent chain could hang the walk; the block map was unbounded; missing bounds checks and memory ordering in the tap |
| Whole branch | The tap ran as root with no ownership check; it could write to the validator's log |
| Final, whole branch | On Agave the baseline was one block low, so a snapshot's own block could be signed; `/health` stayed green while nothing was signed; under congestion the coordinator could keep abandoning quorums; the API could skip pruned history |
| Per-client binaries | No signing findings; installer problems: a prefix install failed, a default Firedancer layout could never sign, reruns overwrote unit edits, a stale binary could be installed |
