# Coordinator RPC batching

Status: approved 2027-01-01 (items 1–5 of the RPC review).

## Why

The coordinator pays for every JSON-RPC call it makes, and most of its
calls come from a few hot loops that read one account, or ask about one
signature, at a time. The aim is fewer calls for the same behaviour: no change
to what the coordinator accepts, finalizes, closes or reports.

## Goals

1. **Send and confirm** (`tx.rs`). Transactions in flight share their status
   polls: one `getSignatureStatuses` for every pending signature (up to 256
   per call), and one `getBlockHeight`, per poll tick however many sends wait.
   Concurrent sends share one `getLatestBlockhash` (reused for up to
   `BLOCKHASH_TTL` = 2 s).
2. **Tip**. `State::tip` makes one call: `getAccountInfo(Latest)` at
   `confirmed`, taking the tip slot from the response's `context.slot`
   (today: `getSlot` at `processed` plus `getAccountInfo`).
3. **Finalize**. An attempt starts with one `getMultipleAccounts` for
   `[Latest, quorum]` and one for the two epoch-stakes accounts' headers
   (`dataSlice` of the header only). The stake set's contents come from
   `State`'s cache; the header says which account holds the epoch now.
4. **Purger**. A tick with a payer makes one `getMultipleAccounts` for
   `[Latest, payer, …opened quorums not backing off]`: `Latest`, the payer's
   lamports (its balance) and the quorums, with the slot from `context.slot`;
   one failed read skips the tick (the next is 10 s later). Without a
   payer it uses the cached tip.
5. **FalconKeys**. Cached keys are refreshed in the background with
   `getMultipleAccounts` (100 per call) before their TTL runs out, so posts
   rarely refetch one key alone. At startup the cache is warmed from the
   current epoch's stake set. `drop_offenders` reads a failed batch's keys in
   one call.

## Non-goals

- The API indexer and the sidecar (reviewed; already batched, or local RPC).
- JSON-RPC array batching: providers bill each call inside an array.
- Any change to the HTTP API, metrics names or onchain program.

## Approaches considered

- **A generic `accounts()` primitive on `Chain`** with every read built on
  it: cleanest, but `FakeChain` would have to serialize `Latest` and
  `FalconKey` accounts and re-home every test hook. Rejected as churn.
- **Batched, purpose-named methods on `Chain`** (chosen): `latest` returns
  the context slot too, `falcon_keys` and `confirm` take many, and
  `snapshot`/`stake_headers` serve the finalizer and purger. `FakeChain`
  keeps its model; each method is one RPC call, so the fake's counters count
  calls.
- **Background confirmer task** owning the pending set: needs an owned
  `Chain` and a channel per send. Rejected for coalescing inside `send`: a
  waiter reuses any status poll that started after it asked.

## Decisions

- **`Chain` changes:**
  - `slot()` is removed.
  - `latest()` returns `(slot, Option<LatestInfo>)`, with the slot read at
    confirmed.
  - `falcon_key_info(vote)` becomes `falcon_keys(&[vote])`.
  - `confirm(sig)` becomes `confirm(&[sig])`.
  - `quorum_account` and `balance` are replaced by
    `snapshot(payer: Option<&Pubkey>, quorums: &[Pubkey]) -> Snapshot { slot, latest, balance, quorums }`.
  - `stake_headers() -> [Option<StakeHeader>; 2]` is added, where
    `StakeHeader { epoch, total_stake, count }`.
- **The tip slot is now confirmed, not processed.** It is 1–2 slots behind.
  Everything that uses it (expiry, `TooOld` / `TooNew` with a 64-slot lead,
  health) has far more slack than that.
- **Stake-set table after a rotation.** A published stake set is never
  changed, only moved from `current` to `previous`. So when the header shows
  the cached epoch at the other account, with the same total, the cached
  contents are reused under that table. If the total differs, the set is
  fetched in full.
- **Identical transactions.** A reused blockhash could make a retry
  byte-identical to an earlier transaction, whose old status the cluster
  would return. `send` therefore remembers recent signatures, and when it
  builds one again it fetches a fresh blockhash and rebuilds.
- **Balance:** the purger records the balance it reads. `balance_ttl`
  defaults to 15 s, which is longer than `PURGE_EVERY` (10 s). So with a
  payer, `/health` reads the recorded value rather than calling RPC.
- **Key refresh:** it runs every 60 s and refreshes every cached key that is
  due within 120 s, through `State::apply_fetched` as today, without touching
  the ingest rate limiters. The warm-up is done once, after the first tip.
