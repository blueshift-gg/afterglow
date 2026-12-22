# Agave verification: footer certificates and root semantics

Date: 2026-12-22. Research only; gates the pairing design in
`docs/superpowers/specs/2026-12-22-afterglow-design.md`.

## Source read

- `agave-geyser-plugin-interface` 8.0.0 no longer lives in the agave repo. It is
  published from `anza-xyz/agave-sdk` (`.cargo_vcs_info.json` sha1
  `aa869472b6e35f3dac42e205e6ebf6376db05cee`, path `geyser-plugin-interface`).
  Interface citations below are to the crates.io source
  `~/.cargo/registry/src/index.crates.io-*/agave-geyser-plugin-interface-8.0.0`.
- Agave pins it in the workspace `Cargo.toml` as `agave-geyser-plugin-interface = "=8.0.0"`
  at tags `v5.0.0-alpha.1`, `v5.0.0-alpha.2` and at `origin/master`
  (`1336c90739`, 2026-12-22). `v4.5.1` pins `=6.0.0`.
- **Validator citations are at tag `v5.0.0-alpha.2` (commit `5426d0eec8`)**, the newest
  tag that pins 8.0.0. It is an ancestor of `origin/master`, which is 177 commits
  ahead. I spot-checked the load-bearing lines on `origin/master` (the footer send
  after `on_marker`, `try_from_footer`, `freeze_and_verify_bank_hash`,
  `should_send_parents`, `NewRootedChain`, the `voted` and `block_id` rooting
  checks); they are all still there. Master no longer has the migration-phase
  arguments, which changes some line numbers.

## Q1. Where is `notify_block_footer` called, and is `block_final_cert` BLS-verified first?

**Answer: yes. Every footer that reaches a plugin carries a certificate that has
been verified against epoch stakes, with the stake threshold checked.** There are two
producers, and both deliver through one consumer.

Consumer (both paths):
- `ledger/src/entry_notifier_service.rs:111-115`: the `solEntryNotif` thread takes
  `EntryNotification::BlockFooter` off a bounded channel (capacity 2048, `:39`;
  blocks instead of dropping when full, `:43-58`) and calls
  `entry_notifier.notify_block_footer(slot, bank_id, ..)`.
- `geyser-plugin-manager/src/entry_notifier.rs:134-168`: converts the footer to the
  interface mirror types and calls `plugin.notify_block_footer(ReplicaBlockFooterInfoVersions::V0_0_2(..), bank_id)`
  for each plugin whose `block_footer_notifications_enabled()` is true.

Producer A: replay of other leaders' blocks.
- `ledger/src/blockstore_processor.rs:1520-1562`: for a `BlockMarker`, it calls
  `processor.on_marker(..)` (`:1523`) and propagates the error with `?` (`:1544`).
  Only after that call succeeds does it send `EntryNotification::BlockFooter`
  (`:1545-1555`). A footer whose certificate fails verification returns an error
  (and the slot goes dead), so it never reaches a plugin.
- `runtime/src/block_component_processor.rs:448-455`: a footer is dispatched to
  `on_footer`, but only once the migration is complete.
- `runtime/src/block_component_processor.rs:629-634` (`on_footer`): if
  `block_final_cert` is `Some`, it calls
  `ValidatedBlockFinalizationCert::try_from_footer(final_cert, bank, shred_version)`.
  Any error becomes `InvalidFinalizationCertificate` and is returned by `?`.
- `runtime/src/validated_block_finalization.rs:88-170` (`try_from_footer`):
  - Slow path (`notar_aggregate` present) verifies **both** the `Notarize(slot, block_id)`
    certificate and the `Finalize(slot)` certificate (`:120-121`).
  - Fast path verifies a `FinalizeFast(slot, block_id)` certificate (`:163`).
  - In both paths the certificate's `block_id` is bound by the notarize or
    fast-finalize message.
- `runtime/src/validated_block_finalization.rs:367-381`: delegates to `Bank::verify_certificate`.
- `runtime/src/bank.rs:5905-5928` (`verify_certificate`): looks up
  `epoch_stakes_from_slot(cert slot)` (missing stakes is an error) and calls
  `bls_cert_verify::verify_certificate` with the rank map and the total stake.
- `bls-cert-verify/src/cert_verify.rs:74-118`: checks the aggregate BLS signature,
  and at `:113` calls `verify_stake`. `verify_stake` (`:121-137`) rejects a
  certificate unless the signed stake fraction is at least `cert_type.threshold()`.

Producer B: this node's own leader blocks.
- `core/src/tpu_entry_notifier.rs:129-144`: forwards the footer marker it gets from
  the PoH recorder as `EntryNotification::BlockFooter`. Nothing on this path
  re-verifies the certificate.
- `core/src/block_creation_loop.rs:557-598` (`produce_block_footer`): the certificate
  comes from `highest_finalized` via `ValidatedBlockFinalizationCert::to_block_final_cert`.
  It is a `ValidatedBlockFinalizationCert`, which is built in
  `votor/src/consensus_pool.rs:156-237` with `from_validated_slow` or
  `from_validated_fast`. Those take certificates the pool has already accepted.
- The pool accepts certificates only from these sources:
  - BLS-sigverified batches (`votor/src/consensus_pool_service.rs:640-667`,
    `SigVerifiedBatch`);
  - footer certificates that already passed `try_from_footer`
    (`consensus_pool_service.rs:595-638`, fed by `block_component_processor.rs:661-679`);
  - certificates it built itself from verified votes (`consensus_pool.rs:305-347`).

  The safety contract is stated at `validated_block_finalization.rs:170-226`.
  This path is verified, but by construction rather than by a re-check.

Related fact that matters for pairing:
- The footer's `bank_hash` belongs to the footer's **own** bank, not its parent.
  - Leader side: `poh/src/poh_recorder.rs:605-606` sets
    `footer.bank_hash = working_bank.bank.hash()` after the bank freezes.
  - Replay side: the hash is stored with `set_expected_bank_hash`
    (`block_component_processor.rs:825-827`) and checked at freeze
    (`runtime/src/bank.rs:3293-3303`, `core/src/replay_stage.rs:1566-1603`). A
    mismatch marks the slot dead.
  - If a finalized block has a mismatched hash, the validator panics
    (`votor/src/event_handler.rs:1001-1019`).
- On the replay path the footer is notified **before** the bank is frozen and its
  hash checked. A footer can therefore reach the plugin for a bank that later dies
  (bank-hash mismatch), or for a bank that an UpdateParent marker clears. Keying
  footers by `bank_id` and pairing only with the `Rooted` `bank_id` handles this
  correctly. Pairing on slot alone would not.
- Minor: footers are only processed and notified when the bank has a parent bank
  (`blockstore_processor.rs:1520`).

## Q2. What triggers `Rooted` under Alpenglow, and is it sent for every newly rooted slot?

**Answer: `Rooted` is finalization-driven. Notifications go out for every newly
rooted slot, including implicitly rooted ancestors. However, a slot that is
finalized is not always rooted *at itself*: ancestors get rooted when a
descendant does.** In every case a rooted slot is either a finalized block or an
ancestor of one.

Trigger chain:
1. `votor/src/event_handler.rs:505-524`: on `VotorEvent::Finalized { block, .. }`,
   which the consensus pool emits when it holds a Finalize+Notarize or FinalizeFast
   certificate (`consensus_pool.rs:156-237`), the block is added to
   `finalized_blocks` and `check_rootable_blocks_and_bank_hash_mismatches` runs.
   The same check also runs after a block is replayed and frozen (`:351-360`).
2. `votor/src/event_handler.rs:983-1047`: chooses the highest finalized block that
   meets all of these conditions:
   - `block.slot > old_root`;
   - **this node has voted on that slot** (`vote_history.voted`, `:1023`);
   - its bank is frozen;
   - `bank.block_id() == finalized block_id` (`:1025`).

   It then calls `root_utils::set_root`. The only way a block becomes a root
   candidate is through `finalized_blocks`.
3. `votor/src/root_utils.rs:37-58`: `enqueue_set_root(Block{slot, block_id})`.
   `runtime/src/bank_forks_controller.rs:165-186` coalesces pending set-root
   commands to the highest one. That is safe for the plugin because of step 5.
4. `core/src/replay_stage.rs:1900-1902, 1915-1951`: the replay thread takes the
   command and rejects it if it is stale or the `block_id` doesn't match
   (`bank_forks_controller.rs:43-49`). Otherwise it calls
   `root_utils::check_and_handle_new_root(new_root, ..)`.
5. `votor/src/root_utils.rs:123-137`: `rooted_banks = root_bank.parents()` plus
   `root_bank`, mapped to `(slot, bank_id)`.
   - `Bank::parents()` follows parent links (`runtime/src/bank.rs:4937-4949`).
   - `squash()` clears the old root's parent link (`bank.rs:3352`), so this list is
     exactly the not-yet-rooted ancestors between the old root and the new one.
   - The list is built only if `should_send_parents`, which is
     `geyser_plugin_service.is_some()` (`core/src/validator.rs:1334`).
   - Lines `:175-189` send `BankNotification::NewRootedChain(new_chain, oldest_parent)`.
   - The send uses `nonblocking_send`, which drops a message when the channel is
     full (`votor/src/common.rs:33-47`). The bank-notification channel is
     `unbounded()`, though (`core/src/validator.rs:1215`). It is never full, so
     nothing is dropped and "every rooted slot is notified" holds.
6. `rpc/src/optimistically_confirmed_bank_tracker.rs:458-464, 266-287`
   (`notify_new_root_slots`): sorts the chain by slot and emits
   `SlotNotification::Root((slot, parent, bank_id))` for **each** slot newer than
   the last one notified. Each slot's `parent` is the previous root in the chain.
7. `geyser-plugin-manager/src/slot_status_observer.rs:72-77` then
   `slot_status_notifier.rs:21-23, 72+`:
   `plugin.update_bank_status(slot, Some(parent), &SlotStatus::Rooted, bank_id)`.
   The observer exists whenever a plugin enables block-footer notifications
   (`geyser-plugin-manager/src/geyser_plugin_service.rs:108-111, 154-171`).

So the `bank_id` in a `Rooted` notification is the bank on the finalized chain at
that slot.

**Operational caveat (important):**
- The whole `BankNotification` → `SlotNotification` path, including `Root`, exists
  only when the validator runs with RPC enabled (`config.rpc_addrs`, i.e. `--rpc-port`).
  - The `bank_notification_sender` and `OptimisticallyConfirmedBankTracker` are
    created inside `if let Some((rpc_addr, ..)) = config.rpc_addrs`
    (`core/src/validator.rs:1208-1344`). The else branch returns all `None` (`:1347`).
  - The geyser `confirmed_bank_sender` is pushed into `bank_notification_senders`
    (`:788-802`), but that list is only used inside the RPC block (`:1216-1217`).
- **Without `--rpc-port`, a geyser plugin receives no `Rooted`, `Confirmed` or
  `Processed` (frozen) bank statuses at all.** Footers still arrive, because the
  entry notifier path does not depend on RPC.
- The plugin's README must require `--rpc-port`. A private or localhost port is
  enough.

## Q3. Can a plugin learn a bank's own `block_id`?

**Answer: no.** No callback in interface 8.0.0 associates a `block_id` with the
bank that the callback is about.

`block_id`-typed fields in the interface:
- `BlockFinalizationCert.block_id` (`src/block_footer.rs`) is the *certified* block,
  which belongs to an earlier slot than the footer's bank.
- `NotarRewardCertificate.block_id` (`src/block_footer.rs`) is a reward cert for
  another slot.
- `ReplicaEntryUpdateParentInfo.parent_block_id` and
  `ReplicaDeshredUpdateParentInfo.parent_block_id` (`src/geyser_plugin_interface.rs:398-439`)
  are the *parent* chosen by an UpdateParent marker. They appear only under fast
  leader handover.
- `ReplicaBlockInfoV5.blockhash` (`:465-479`) is the last entry hash (blockhash),
  not the block_id (Merkle root).
- `update_bank_status`, `notify_bank_creation` and `notify_block_footer` carry only
  slot, parent slot and `bank_id`.

Not needed for safety: Agave only roots a bank whose `block_id` equals the finalized
block's `block_id`:
- `votor/src/event_handler.rs:1025`;
- `runtime/src/bank_forks_controller.rs:43-49`, rechecked on the replay thread.

Implicitly rooted ancestors lie on the finalized block's chain. So Rooted `bank_id`
at S, paired with a verified certificate for S, already identifies the certified
block, given Alpenglow safety (at most one finalized block per slot). **Task 4 does
not need the block_id equality check.**

## Q4. Ordering: does Rooted(S) usually precede the footer carrying S's certificate?

**Answer: usually, but there is no ordering guarantee, and the plugin must handle
both orders.**

- The two callbacks come from different threads fed by different channels:
  - footers: replay or TPU thread → `solEntryNotif` (`entry_notifier_service.rs:66-90`);
  - roots: votor event handler → replay thread set-root
    (`replay_stage.rs:1900-1951`) → OCBT thread (`optimistically_confirmed_bank_tracker.rs:458`)
    → `solBankNotif` thread (`slot_status_observer.rs:50-88`).
- Why Rooted(S) is usually first:
  - The certificate in footer F(S') is the leader's `highest_finalized` when it
    built S' (`block_creation_loop.rs:557-598`). So S' > S, and S was finalized
    before the leader finished S'.
  - This node sees the same votes and certificates through all-to-all
    dissemination. It usually roots S, or a descendant of S, at roughly the moment
    of finalization, while F(S') is notified only once S' is replayed.
- Why the footer can come first:
  - this node has not frozen bank S yet;
  - this node has not voted on S. Rooting waits for a voted, frozen descendant
    (`event_handler.rs:1023`), and S is then rooted implicitly later;
  - the replay thread is busy, so set-root is deferred (`replay_stage.rs:1900`);
  - this node learns finalization *from* footer F(S') itself, through
    `finalization_cert_sender` (`block_component_processor.rs:661-679`). That
    happens before the footer notification is sent, but the root still has to
    travel through more threads.
- The footer of S itself (which supplies `bank_hash`) is sent into the entry
  channel during replay, before bank S is frozen. Freezing is a precondition for
  rooting S, so S's own footer is almost always delivered before Rooted(S). It is
  not formally guaranteed across the two threads.

### Design implication: how to pair

Three inputs must meet:
- the certificate for S (from some later footer F(S'));
- Rooted(S, bank_id);
- the footer of that `bank_id`, which supplies `bank_hash`.

They can arrive in any order, so the pairing state must be symmetric:

- **Key footers by `bank_id`.** Keep a bounded map of recent footers (`bank_id` →
  slot, bank_hash). Store every footer, rooted or not, because its root may come
  later.
- **Keep recent Rooted entries.** Keep a bounded map (`slot` → rooted `bank_id`),
  because Rooted can arrive before both the certificate and the footer.
- **Keep pending certificates.** Keep a bounded set keyed by
  `(slot, block_id)`.
- **Try to resolve on every arrival.** Whenever any of the three inputs arrives,
  check whether a pending certificate for S now has both pieces:
  - a Rooted entry for S, and
  - a footer for that rooted `bank_id`.

  If so, sign it. If a pending certificate still lacks either piece after
  `pair_timeout_ms`, drop it and log it as skipped.

Covered orderings:
- Rooted first, then footer: the usual case for S's own footer.
- Footer first, then Rooted: the usual case.
- Certificate before or after either of them.

**Bank-hash source (explicit rule):**
- The `bank_hash` signed for slot S is the `bank_hash` of the footer whose
  `bank_id` was reported `Rooted` at S. Nothing else is used.
- The plugin never falls back to an unrooted footer, not even when S has exactly
  one footer.
- A slot can have several footers or banks:
  - duplicate blocks;
  - a bank cleared by UpdateParent and replaced;
  - banks whose footer was notified but which later died on a bank-hash mismatch
    (see Q1).

  In every such case only the footer of the rooted `bank_id` counts. The others
  are ignored and age out of the bounded map.

## Gate (brief Step 3)

- (1) **Verified.** Both producer paths deliver only threshold-verified certificates.
- (2) **Rooted is finalization.** Every newly rooted slot is notified, including
  implicit ancestors, with the bank_id of the finalized-chain bank.
- (3) **No.** Task 4 needs no block_id check.

Gate passes. One new operational requirement: run the validator with `--rpc-port`,
or the plugin never receives `Rooted`.
