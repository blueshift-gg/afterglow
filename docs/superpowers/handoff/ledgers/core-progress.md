# SDD ledger — plan: /Users/elon/dev/blueshift/pq-quorum-split/docs/superpowers/plans/2026-12-30-afterglow-core.md
Spec: docs/superpowers/specs/2026-12-30-afterglow-split-design.md
Worktree: /Users/elon/dev/blueshift/pq-quorum-split (branch feat/split from docs/split-spec @ 2df8276)

## Pre-flight
| Pair / task | Produces vs consumes | Finding |
|---|---|---|
| T1 self | branch from master | Worktree already on feat/split cut from docs/split-spec (= master 3fa9756 + docs). |
| T1→all | solana-bls 0.0.0, verify_with_hints | consistent |
| T2→T3..T9 | coordinator/ paths, afterglow_coordinator | consistent (later tasks name coordinator/) |
| T3↔T4 | ix.rs open accounts (T3) / verify accounts (T4); quorum.rs; IDL; finalizer+fake | compatible, sequential |
| T5→T6,T8 | CheckpointState (no Finalizing), CheckpointStatus fields | consistent |
| T6 self | CheckpointEvent in afterglow-core | ok |
| T7↔T8 | run.rs/source.rs (T7) vs poster.rs (T8) | disjoint |
| T8 self | lock_recommended source of bitmap left to implementer | acceptable |
| T3 self | Superseded=24 after AlreadyInitialized=23 | verified in program/src/lib.rs |
| T9 self | needs cluster run with validators | may be environment-limited |

Ruling: execute on feat/split cut from docs/split-spec instead of master — carries spec+plans into the branch; costs only docs commits in the PR.
Task 1: dispatched (BASE 2df8276, implementer ac02e0bb5aaec298e, sonnet)
Task 1: implementer DONE_WITH_CONCERNS (ebc5bca, 63e1fcf). register 286162→228735, rereg 252375→184320 (default build); verify ~170k CU/sig.
Ruling: CU ranges are upper bounds (register ≤302k, rereg ≤252k); solana-bls 0.0.0 is cheaper — lower is an improvement — cost if wrong: none functionally.
Ruling: CU comparisons in later tasks are made before/after on the same build flavour within the task (check-sbf-frames rebuilds --arch v3 into the same .so) — cost if wrong: noisy CU numbers.
Task 1: review spec ✅, quality approved (2 minors: duplicate solana-bls dev-dep pre-existing; long line). ⚠️ items resolved: CU/frames in implementer report; crates.io 0.0.0 src == solana-bls 8228b9a (cmp of all src/*.rs).
Task 1: complete (commits 2df8276..63e1fcf, review clean)
Task 2: dispatched (BASE 63e1fcf, implementer a28234d11a374116d, sonnet). Ruling: sidecar config key server→coordinator with 'server' alias + deprecation warning — keeps operator configs working — cost if wrong: an extra alias to remove later.
Task 2: implementer DONE (8614e15). Ruling: metrics prefix afterglow_coordinator_* — nothing deployed yet, no dashboards — cost if wrong: rename a prefix.
Task 2: review spec ✅, quality approved. Deferred minor: prose "server" in sidecar/src/poster.rs:1,44,62 and loadgen/src/lib.rs:127,139,244 → fix in Task 9 docs pass. ⚠️ scripts runtime → covered by Task 9 cluster run; tests: implementer evidence.
Task 2: complete (commits 63e1fcf..8614e15, review clean)
Task 3: dispatched (BASE 8614e15, implementer a590afed63a6faa2f, opus)
Task 3: implementer DONE (2f1e435). Carry to Task 5: coordinator test for open failing Superseded once Latest reached the slot (candidate → Superseded, not Failed).
Task 3: review spec ✅, quality approved. Minors deferred: fake.rs:280 check order vs program; lib.rs import reorder; e2e example opens at epoch start (fails Superseded earlier). Coordinator superseded-open test carried to Task 5. ⚠️ CU/frames/IDL from implementer evidence.
Task 3: complete (commits 8614e15..2f1e435, review clean)
Task 4: dispatched (BASE 2f1e435, implementer a035a41e622b5d01e, opus)
Task 4: implementer DONE (4100be6). Note for API plan: fake chain doesn't emit events (API has its own fake).
Task 4: review spec ✅, quality approved. Minors deferred: event tests only cover bitmap_len multiple of 8 (code uses div_ceil, correct); fake chain emits no events (API plan has own fake). Design note: self-CPI adds one CPI depth level.
Task 4: complete (commits 2f1e435..4100be6, review clean)
Task 5: dispatched (BASE 4100be6, implementer a3bda33a097fa5890, opus) incl. carried open-superseded test
Task 5: implementer DONE (a5fb75b). Notes: locked_stake lags up to key TTL 600s; Expired→Superseded once Latest passes.
Task 5: review spec ✅, quality approved w/ minors. Regraded Important: finalizer Outcome::Superseded can overwrite Finalized (user sees finalized checkpoint as superseded) → fix round 1 sent to implementer.
Task 5: minor (deferred): pending_reregister_is_not_locked uses a state the chain can't produce (rule test only).
Task 5: fix round 1/5 (2 addressed, 0 open — Finalized overwrite guard on Superseded+Expired paths, checkpoint() comment; commits a5fb75b..4a028ef)
Task 5: minor (deferred): race test sets Finalized via fake hook, not through follow_latest.
Task 5: complete (commits 4100be6..4a028ef, review clean)
Task 6: dispatched (BASE 4a028ef, implementer afb43e6aa03a4ae05, sonnet)
Task 6: implementer DONE (3e8c1fa).
Task 6: review spec ✅, quality approved. Minors deferred: Lagged resumes from oldest buffered (≤1024 stale) not "from now"; tx is a finalizing-round verify tx, not necessarily the one that crossed 60% (doc comment); event built under lock O(signers) per ingest. Notes for API plan: upsert stream events by (slot,message_hash); age out non-terminal rows by slot (no terminal event on purge).
Task 6: complete (commits 4a028ef..3e8c1fa, review clean)
Task 7: dispatched (BASE 3e8c1fa, implementer a793ebea53af4010b, opus). Ruling: failed rooted check doesn't end the session (only failed polls do) — rooted-check failure is transient, the node is still the same — cost if wrong: none for safety (nothing signed).
Task 7: implementer DONE (fb49259, 88d1e34). Ruling: getGenesisHash failure ends the session (was: retry keeping cursor) — fail-safe, costs at most some checkpoints — cost if wrong: fewer signatures on flaky RPC.
Ruling: finalized() returns Checkpoint{attestation, child} (deviation from brief's Vec<Attestation>) — rooted check needs child slot — cost if wrong: none (internal).
Task 7: review spec ✅, quality approved. ⚠️ Agave getBlocks rooted-only: verified from Agave code in spec 6.1. Minors deferred: genesis-error log wording; one unrooted checkpoint blocks rooted later ones in the batch until expiry.
Ruling: regrade "sidecar /health green while rooted check keeps failing" to Important (spec anti-goal: green /health while broken) — carried into Task 8: sidecar /health 503 when no checkpoint passed the rooted check for 120 s while new finalized slots arrive, plus metric rooted_check_waits — cost if wrong: an extra red condition.
Task 7: complete (commits 3e8c1fa..88d1e34, review clean)
Task 8: dispatched (BASE 88d1e34, implementer ac0fcbcb0bf4ebabc, opus) incl. carried sidecar rooted-stuck health. OPEN QUESTION to user: cross-network quorum on shared program id (forward-only Latest DoS) — proposed new program task: open checks (slot, bank_hash) against SlotHashes sysvar; awaiting answer.
Task 8: implementer DONE (b7feef2).
Ruling: "proven" = in the stored signer set of a Finalized candidate (offchain-verified against the registered key), even if not in the minimal onchain set — the signature already proves the key works — cost if wrong: an operator locks slightly earlier.
Task 8: minor (deferred): `status` lacks "last checkpoint signed that finalized" (spec 6.3; brief omitted) → final review triage.
Task 8: review spec ✅ except gap (kept posts not persisted, spec 4.7), quality: 1 Important (re-post storm on alternating boot ids). Both → fix round 1 to implementer.
Task 8: minor (deferred): coordinator /health calls getBalance uncached per request (cache a few seconds).
Task 8: minor (deferred): rooted-wait timer cleared only on pass; may linger if waiting checkpoints vanish otherwise.
USER DECISION (2026-12-30): approved SlotHashes check at open + shortened candidate lifetime → new Task 8a (brief task-8a-brief.md), runs after Task 8, before Task 9.
Ruling: offchain CANDIDATE_LIFETIME = 448 (not 512) — finalized tip trails processed ~32 slots and open must land inside SlotHashes' 512 — cost if wrong: candidates expire ~64 slots earlier than necessary.
Ruling: purger close delay for final quorums stays 640 under a distinct name — unrelated to open window — cost if wrong: none.
Ruling: open failing UnknownSlotHash → candidate Expired, no retry — the check is deterministic — cost if wrong: none.
Task 8: fix round 1/5 (2 addressed, 0 open — bounded re-posts (in-flight set + seen boot ids), kept posts persisted as {vote}.posts.json; commits b7feef2..2c3be17)
Task 8: minor (deferred): poster save() blocking write under mutex in async; answered saves before prune.
Task 8: complete (commits 88d1e34..2c3be17, review clean)
Task 8a: dispatched (BASE 2c3be17, opus)
Task 8a: implementer DONE (0ddde08, c7d23a7). Option (a) sol_get_sysvar; feature active mainnet+devnet. open CU 5120→5302.
Ruling: coordinator measures CANDIDATE_LIFETIME against processed slot (brief said finalized tip) — stricter, more margin for open to land — cost if wrong: candidates expire ~32 slots earlier.
Task 8a: review spec ✅, quality approved. ⚠️ SIMD-0127 activation verified by controller (solana feature status: mainnet epoch 745, devnet epoch 806).
Task 8a: minor (deferred): afterglow-core lifetime comment says finalized tip (coordinator uses processed); fake.rs SlotHashes bound one slot stricter; stale "no MAX_AGE wait" comment tests.rs:2094; README open CU figure not re-measured.
Task 8a: complete (commits 2c3be17..c7d23a7, review clean)
Task 9: dispatched (BASE c7d23a7, implementer ac7117aa7a54c771a, opus) incl. deferred 'server' prose + 8a doc minors.
Task 9: implementer DONE_WITH_CONCERNS (c972be8, c0987bc). Cluster: 5 consecutive finalized; coordinator restart lost the in-collection checkpoint 2/3 runs (superseded by next).
Ruling: brief Expected "restart loses no checkpoint" not met → task not done; fix via sidecar boot-id probe each poll while holding kept posts (not oldest-first: forward-only makes that impossible) — cost if wrong: one extra cheap GET per 3 s per validator.
Ruling: implementer's out-of-brief coordinator SIGTERM fix (graceful 5 s with stream clients) accepted; test required.
Task 9: minor (deferred): README 5-sig verify size derived not measured; CU range mixes Mollusk + old live numbers. Firedancer run remains a release gate.
Task 9: implementer DONE after finish round (d6f7ce1): GET /v1/boot (memory-only), sidecar probe each 3 s while kept posts, shutdown test; 4 restart runs, 0 lost; 265 tests.
Ruling: accept ~230 req/s of /v1/boot at mainnet scale, unrate-limited — memory-only handler, trivially cheap — cost if wrong: add it to the IP limiter later.
Task 9: review spec ✅ except sidecar Cargo.toml "server" in --help (Important). Regraded to Important by effect: README snapshot rule looser than code; README/spec 2.1 "report at finalized" contradiction; status lacks last finalized signed checkpoint (spec 6.3, previously deferred) → fix round 1 to implementer (+ probing drop guard).
Task 9: minor (deferred): probe/post race window when old process answers 202 just before restart (pre-existing, microseconds); shutdown cuts handlers after 5 s; README split-view omits >20% double-sign bound; derived cost figures unlabelled.
Task 9: fix round 1/5 (5 addressed, 0 open — Cargo description, README snapshot rule, finalized→root wording (README+spec 2.1), status last finalized signed checkpoint, probing drop guard; commits d6f7ce1..e252f14)
Task 9: minor (deferred): status could stop after first timeout (worst case 48 s on hung coordinator).
Task 9: complete (commits c7d23a7..e252f14, review clean)
Final review: dispatched (ebc5bca..e252f14, opus, reviewer ad30e2fcd2e636aca)
Final review: With fixes. Important: purge drops Pending/FinalOffchain silently (no expired event). Minors regraded Important by effect: (2) re-posts after coordinator restart → 422 NotNewerThanLatest logged ERROR + posts_rejected on every validator every deploy; (4) undelivered kept posts not re-sent after sidecar restart (lost signature). (3) lifetime comment + sidecar expiry later than coordinator → folded in. One fix wave dispatched. Deferred minors: reviewer says none must fix before merge.
Final review: fix wave re-review clean (e252f14..9752f9e, 4 addressed)
