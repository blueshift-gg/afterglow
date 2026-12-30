# afterglow-api progress (feat/api, from 82ad19f)

- Task 1 decode: done. 5 tests pass.
Ruling: own minimal `RpcTransaction` serde type instead of `EncodedConfirmedTransactionWithStatusMeta` (upstream crate gates its types behind `agave-unstable-api`); no solana-rpc-client in the lockfile, so RPC is raw JSON over reqwest like the coordinator.
Ruling: `decode(tx, &EpochSchedule) -> Option<Decoded{signature, slot, records}>`; tx signature lives on `Decoded`, not on each record (a tx with no records must still be marked processed).
Ruling: `Record::Key` carries `key` (the FalconKey PDA) and `vote: Option<Pubkey>`: rotate/cancel/finish/set_bls_recovery name only the PDA, so the vote is not in the instruction. Key history is keyed by PDA; lookups derive the PDA from the vote.
Ruling: EMIT also requires account 0 = event authority; KeyChange gains `Baseline(KeyState)` (snapshot-seeded, see Task 3).
- Task 2 store: done. MemStore + PgStore, 5 store tests + 2 keys tests; PgStore run against a local throwaway Postgres 15 (TEST_DATABASE_URL, initdb in scratchpad, port 55432): 5/5 pass. Without TEST_DATABASE_URL the Pg half is skipped.
Ruling: Store trait reshaped: `apply(&Decoded) -> bool` (idempotent per signature), separate `set_cursor` (only the gap fill moves it; live applies out of order), `key_history()` + `add_baseline`, `last_signed()` (maintained in a table on apply/put_stake_set), `stake_set_epochs()`. Validator rows are composed in HTTP from the getProgramAccounts snapshot + store, not returned by the store.
Ruling: Signed events are stored per quorum (`quorum_updates`, `quorum_signers`) and joined to the checkpoint by quorum, so order of indexing doesn't matter.
Ruling: `pending_reregister_epoch` = request epoch + 3 (first epoch `reregister_ready` allows finish), not +2 as the plan text says: the program's rule is `now > requested + 2`.
- Task 3 indexer: done. 5 tests (incl. gap_fill_after_silent_disconnect, live-without-cursor, key baseline seeding).
Ruling: `Indexer::new(..)` + `run(indexer)` instead of `run(chain, store, from_slot, health)`; it also owns the FalconKey getProgramAccounts snapshot (shared `KeySnapshot`), which seeds `Baseline` key events for keys registered before INDEX_FROM_SLOT once the gap fill has caught up past the snapshot slot.
Ruling: gap fill pages until an empty page (not a short one), fetches up to 8 txs concurrently, applies strictly in order; failed txs move the cursor without a fetch. websocket via tokio-tungstenite (new dep, rustls webpki roots).
- Task 4 HTTP: done. summary/validators/validator/checkpoints/checkpoint/health/metrics + /openapi.json + /docs (vendored Swagger UI, ROUTES single source); 9 http tests + config test.
Ruling: responses add `quorum` and `pq_final` to checkpoints; `recent[].signed` is `bool|null` (null when that epoch's stake set is unknown); detail's `signers` replaces the count with the list. Error bodies `{code,message}` like the coordinator (400 BadVote, 404 NotRegistered/UnknownCheckpoint).
Ruling: `latest_pq_final_slot` computed lazily with a cached scan (rescans the newest 2*448 slots each call for late Signed events); cold start scans history once.
Ruling: DATABASE_URL optional (absent = in-memory, dev only, warned); WS_URL defaults from RPC_URL; INDEX_FROM_SLOT and COORDINATOR_URL required. HTTP serves immediately; the indexer starts in the background when RPC answers.
- Task 5 stream: done. relay with backoff 1s->30s + 45s read timeout, Hub upsert by (slot, message_hash), age-out after 448 slots, /v1/stream passthrough; 5 tests (relay, reconnect, summary offchain, hub upsert/age-out, SSE parser). Full suite (build-sbf + cargo test --workspace) green; api with TEST_DATABASE_URL green.
Ruling: the API's /v1/stream replays the latest event of every live candidate to a new subscriber before live events (the reason to keep the upserted rows); the coordinator's has no replay.
Ruling: latest_final_offchain_slot is a monotone high-water mark of final_offchain|finalized events since process start (null until the first).
- Fix pass (review): 2a4c4de. 8 fixes, each with a reproducing test; full suite green (343 tests, with TEST_DATABASE_URL); api 40 tests.
Ruling: the live websocket path no longer applies anything; a notification wakes the gap fill (single in-order writer). This makes derived values exact and same-slot order deterministic.
Ruling: 0001_init.sql edited in place (unreleased branch) rather than adding 0002.
