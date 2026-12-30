# afterglow-api report

Branch `feat/api` (worktree /Users/elon/dev/blueshift/pq-quorum-api), from 82ad19f.
Commits: ccb189a..2e5d3c0 (6 commits: one per plan task, plus a README section). Nothing pushed.

## What was built

New workspace crate `api/` (binary `afterglow-api`). Outside `api/`, only the workspace `Cargo.toml` members, `Cargo.lock` and a README "API guide" section changed. `sidecar/` was not touched.

- `decode.rs`: decodes `getTransaction` JSON into a `Decoded {signature, slot, records}`. Records are FinalizedEvent and SignedEvent (taken from inner `EMIT` instructions of the program, with account 0 = the event authority) and key changes (taken from top-level and CPI registry instructions). Failed transactions give no records.
- `keys.rs`: replays key state, following `program/src/registry.rs`. `locked()` means BLS recovery is off and nothing is pending. Caches the FalconKey PDA for each vote.
- `store.rs` / `pg.rs` / `migrations/0001_init.sql`: the `Store` trait, `MemStore` and `PgStore` (sqlx, `migrate!` on connect). `apply` is idempotent per signature. Signed events are stored per quorum, so they join their checkpoint whichever is indexed first. `last_signed` is maintained on apply and backfilled when an epoch's stake set arrives.
- `chain.rs` / `indexer.rs`: `RpcChain` (raw JSON-RPC over reqwest like the coordinator; `logsSubscribe` via tokio-tungstenite) and a fake chain for tests.
  - Gap fill runs every 30 s, after a websocket error, and after 60 s of silence. It pages until an empty page, fetches 8 transactions at a time and applies them in order. Only the gap fill moves the cursor.
  - Snapshots every 60 s: stake sets (each epoch stored once) and the FalconKey accounts. The key snapshot seeds `Baseline` events for keys registered before INDEX_FROM_SLOT, but only once the gap fill has passed the snapshot's slot.
- `http.rs` / `openapi.rs`: summary, validators, validator detail, checkpoints, checkpoint detail, /health (503 when the indexer lags more than 5 min or the stream is down), /metrics, /openapi.json, and /docs (vendored Swagger UI, ROUTES as the single source). Each operation describes where its data comes from. Locked stake and pq-final are reported only; unlocked keys still count toward finality.
- `stream.rs`: the relay of the coordinator's `/v1/stream` (backoff 1 s to 30 s, 45 s read timeout, `stream_up`). The Hub upserts rows by `(slot, message_hash)`, keeps the `tx` once known, and ages rows out after 448 slots. The API's `/v1/stream` replays live rows and then streams live events.
- `config.rs` / `main.rs`: configuration from env vars (RPC_URL, WS_URL, DATABASE_URL, COORDINATOR_URL, INDEX_FROM_SLOT, PORT, CORS_ORIGINS). HTTP serves at once; the indexer starts in the background. Graceful shutdown with a 5 s grace.

## Tests

- `cargo build-sbf --manifest-path program/Cargo.toml --arch v3 && cargo test --workspace`: all green. afterglow-api has 31 tests.
- Every Review Focus test is present and passes: `gap_fill_after_silent_disconnect`, `failed_transactions_are_ignored`, `checkpoint_without_stake_set_lists_ranks`, `duplicate_transaction_is_idempotent`, `stream_reconnects_to_coordinator`. So do `openapi_documents_every_route` (it also checks that schema property names match the wire JSON) and `docs_page_is_served_offline`.
- Postgres: I ran a throwaway local Postgres 15 (brew binaries, initdb in the session scratchpad, port 55432, stopped afterwards by `pg_ctl stop`). With `TEST_DATABASE_URL` set, all 5 store tests pass on PgStore as well as MemStore. Without the variable the Pg half is skipped. Each test creates its own database and leaves it behind, so point the variable at a throwaway server.

## Rulings (14, also in .superpowers/api-progress.md)

1. I use my own minimal `RpcTransaction` serde type. The upstream `EncodedConfirmedTransactionWithStatusMeta` is gated behind `agave-unstable-api`, and solana-rpc-client is not in the lockfile, so RPC is raw JSON over reqwest.
2. `decode(tx, &EpochSchedule)` returns `Decoded`, and the tx signature lives on it rather than on each record.
3. `Record::Key` carries the FalconKey PDA and `vote: Option`. rotate, cancel, finish and set_bls_recovery name only the PDA, so key history is keyed by PDA.
4. `EMIT` additionally requires the event authority, and there is a new `KeyChange::Baseline`.
5. The Store trait is reshaped: `apply(&Decoded) -> bool`, a separate `set_cursor`, `key_history`, `add_baseline`, `last_signed` and `stake_set_epochs`. Validator rows are composed in HTTP.
6. Signed events are stored per quorum.
7. `pending_reregister_epoch` is the request epoch + 3, the first epoch the program's `reregister_ready` allows a finish. The plan text says +2.
8. The indexer is built as `Indexer::new` plus `run`, and it owns the key snapshot and baseline seeding.
9. Gap fill details: page until an empty page, 8 concurrent fetches, failed transactions move the cursor without a fetch. tokio-tungstenite is a new dependency.
10. Extra response fields: `quorum` and `pq_final`. `recent[].signed` can be null. Error bodies are `{code, message}`.
11. `latest_pq_final_slot` comes from a lazy cached scan that rescans the newest 896 slots on each call.
12. DATABASE_URL is optional (memory only, for dev). WS_URL defaults from RPC_URL.
13. A new subscriber to the API's /v1/stream first gets the live rows.
14. `latest_final_offchain_slot` is a high-water mark since the process started.

## Concerns

- I have not run against a live node. Two things need confirming on devnet: that `getTransaction` with `"encoding": "json"` and `maxSupportedTransactionVersion: 1` returns `accountKeys` and `instructions` for the coordinator's TXv1 transactions, and that `logsSubscribe` works on the provider's WS_URL.
- Each checkpoint request loads the whole key history (small today: a few events per validator). The first `/v1/summary` after a start scans all checkpoints once to find the latest pq-final.
- A key registered before INDEX_FROM_SLOT shows `locked_at_the_time: null` for checkpoints before its last pre-snapshot event; it is never guessed.
- There is no Dockerfile or k8s manifest in this repo. The per-network database must be created by hand; the README has the runbook line. The infrastructure repo's init-configmap still needs the database added.

## Fix pass (whole-branch review)

Commit 2a4c4de on `feat/api` (one commit covering all 8 fixes; nothing pushed). Each fix has a test that fails without it.

1. **Baseline seeding is deterministic.** `snapshot_keys` keeps the snapshot. `Indexer::seed` runs after every gap fill and seeds once a gap fill's tip reaches the snapshot slot. Test `key_snapshot_seeds_keys_older_than_the_history` uses the real order: a gap fill to tip 180, a snapshot at 190, nothing seeded, then the next sync past 190 seeds without taking a new snapshot.
2. **Unknown key state is no longer counted as unlocked.** New module `locked.rs`. `unknown_stake` is new. `locked_stake` is null while `unknown_stake > 0`. `pq_final` is true or false only when the known stake decides it, otherwise null. Documented in OpenAPI and the README. The old PQ scan cache is gone (see 4). Tests: `locked::unknown_state_is_not_unlocked` and `http::unknown_signer_state_is_not_counted_as_unlocked`; the latter also shows a baseline triggering re-derivation.
3. **Websockets no longer leak.** The reader `select!`s on `tx.closed()`, pings every 20 s, and reports every frame: notifications as `Note::Transaction`, anything else as `Note::Alive`. The silence timer resets on both. Test `chain::websocket_pings_reports_any_frame_and_closes_when_dropped` uses a real local websocket server and shows the old socket closing once the receiver drops.
4. **Bounded work per request.**
   - Each checkpoint stores `signer_count`, `locked_stake`, `unknown_stake` and `pq_final`, with a dirty flag. The flag is set by the finalization, a later `Signed` event, the epoch's stake set arriving, or any key event or baseline at or before the checkpoint's slot. The indexer re-derives dirty checkpoints after every gap fill.
   - `latest_pq_final` is now a single indexed query; there is no scan and no mutex.
   - Lists no longer load signers. Checkpoint detail loads only its signers' key history, and validator detail uses one query (`recent_for_vote`).
   - MAX_LIMIT is now 100.
   - Test: `store::dirty_marks_follow_everything_that_changes_derived_values` (memory and Postgres).
5. **Missing `meta` is retried.** `decode` returns `Result` and errors on missing meta, a missing signature or a bad key. The gap fill then stops before the cursor passes that transaction. Tests: `decode::missing_meta_is_an_error` and `indexer::unreadable_transaction_is_retried_not_skipped`.
6. **Same-slot key events replay in the right order.** Only the gap fill writes now; a websocket notification just wakes it (`notifications_wake_the_gap_fill`). Key events carry `(transaction index in block, instruction index)` and are ordered by `(slot, tx_index, ix_index, id)` in both stores. Baselines sort after every event at their slot. Tests: `decode::key_events_carry_their_block_position` and `store::same_slot_key_events_replay_in_program_order`, checked against Postgres by reverting the ORDER BY.
7. **`DATABASE_URL` is required.** `DATABASE_URL=memory` is the explicit opt-in to the in-memory store. Updated the README and config docs. Test: `config::defaults_and_required`.
8. **Bad query and path values return JSON 400s.** `BadQuery`, `BadPath` and `BadVote` come back as `{code,message}` and are documented as 400 in the OpenAPI. Tests: `http::bad_query_and_path_values_are_json_400`, plus a check in `openapi_documents_every_route`.

**Tests.** `cargo build-sbf ... && cargo test --workspace` passes: 343 tests with `TEST_DATABASE_URL` set against a throwaway local Postgres 15, which I started and then stopped with `pg_ctl`. All tests also pass without it. afterglow-api now has 40 tests.

**Rulings in this pass**
- The websocket no longer applies anything itself; a notification only wakes the gap fill. This makes the index a strict in-order prefix of chain history, which fixes 4 and 6 together.
- I edited `0001_init.sql` in place rather than adding a `0002` migration, because the branch has never been deployed.

**Deferred** (not fixed, as instructed):
- Pg `ON CONFLICT DO NOTHING` keeps the lower `signed_stake`.
- The order of `txs` within one slot differs between the memory and Postgres stores.
- Lagged stream subscribers get no signal that they missed events.

**Concerns**
- `transactionIndex` is assumed to come from `getTransaction`. If an RPC node omits it, same-slot events fall back to arrival order; with one in-order writer that is getSignaturesForAddress order, which is not guaranteed to be block order.
- A notification storm runs a sync per notification after coalescing. Each sync is one `getSignatures` call plus an empty page when caught up.
- Still not run against a live node.
