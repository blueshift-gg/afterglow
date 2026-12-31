# Checkpoint cadence set by the coordinator

> **Amended after implementation (2026-12-31):** the scheduled change (`next`, `NEXT_CADENCE`, the 1,500-slot notice) and `from_slot` were dropped at Dean's call: the cadence is set once and changes rarely, so a change simply takes effect when the coordinator restarts with it. `GET /v1/cadence` is `{window}`, windows count from genesis, env `CADENCE=<window>`. Sidecars refetch at each session, on a coordinator restart (new boot id) and every minute. Sections below that describe the scheduled change are superseded.
>
> **Amended again (2026-12-31):** the checkpoint is now the slot that is a multiple of the modulo, exactly, with no fallback when it is skipped (that window has no checkpoint). `GET /v1/cadence` is `{modulo}`, env `CADENCE=<modulo>`. The coordinator's check is arithmetic: the `SlotHashes` read, its cache and `425 NotYetClosed` are gone. Sections below that describe "the last block of each window" are superseded.

Status: approved (short design).

## Intent

Every sidecar must sign the same slot in each window, or no checkpoint
reaches 60% of stake. And the verifier must not be flooded: one signature
per validator per window, not a stream. Today both hold because the window
(64 slots) is a constant compiled into the sidecar and the coordinator. The
coordinator should instead announce the cadence and the sidecars pointed at
it follow it, so whoever runs a coordinator can pick a more aggressive or a
more conservative cadence. The program is untouched: it accepts any slot in
`SlotHashes`, and keeps doing so.

## Goals

- The coordinator announces its cadence; its sidecars sign on it.
- A cadence change is scheduled for a future slot, so every sidecar switches
  at the same slot and no window is split between old and new rules.
- The coordinator only verifies signatures on its own cadence (the debounce).
- With no change scheduled, behaviour is exactly today's (window 64 from
  genesis).

## Non-goals and anti-goals

- No program change, no onchain cadence.
- Not a negotiation: a sidecar follows the one coordinator it is configured
  with.
- A coordinator must not be able to make validators sign every slot
  (anti-goal): sidecars bound the cadence themselves.

## Approaches considered

1. **Exact multiples of 64 (`slot % 64 == 0`).** Rejected: a skipped slot
   has no bank hash, so its window gets no checkpoint, and one leader can
   suppress chosen checkpoints by skipping that slot.
2. **Enforce the current rule onchain.** Rejected by Dean: the program
   should not care about cadence.
3. **Coordinator-announced cadence, scheduled changes (chosen).** Keeps the
   skip-tolerant rule ("sign the last block of each window") with a window
   the coordinator sets.

## Design

**The schedule.** `afterglow-core` gets a `Cadence`:
`{ window, from_slot, next: Option<{ window, from_slot }> }`. Windows are
counted from `from_slot`: the window of slot `s` (for `s >= from_slot`)
starts at `from_slot + (s - from_slot) / window * window`. Slots before
`from_slot` belong to the previous schedule, which the sidecar no longer
needs: everything there is older than anything it will sign. `next` takes
over at its `from_slot`. Today's behaviour is `{ window: 64, from_slot: 0,
next: None }`. `closes_window(parent, child)` becomes a method:
`window_start(parent) < window_start(child)`. Slots before `from_slot` are
placed on the current window's grid extended backwards (the old schedule is
not kept); they are older than the switch and expire within 448 slots, and
`window_start` stays monotone in the slot.

- **Rule (my call):** `next.from_slot` must start a window of the current
  schedule, so windows always partition the slots and `window_start` is
  monotone in the slot across a change.
- **Bounds (my call):** `window` in 32..=4096. Below 32 the verifier load
  grows quickly; above 4096 a checkpoint is over 27 minutes apart at 400 ms
  slots. Both sidecar and coordinator enforce them.
- **Notice (my call):** the coordinator refuses to start with a `next` whose
  `from_slot` is ahead of its tip by less than 1,500 slots (about 10 minutes
  at 400 ms, two sidecar polls with room). A `from_slot` already passed is
  allowed (a restart after the switch), with a warning: set that way on
  purpose, sidecars would switch within one poll, not together.

**Coordinator.**
- `CADENCE` (`<window>@<from_slot>`, default `64@0`) and `NEXT_CADENCE`
  (`<window>@<from_slot>` or `none`, the default) come from the network's env
  file (k8s/networks), so a change is a commit and a redeploy, not a release.
  Both are always set there (the deploy requires every variable the manifest
  names). Validated at start.
- `GET /v1/cadence` answers `{"window", "from_slot", "next"}` from memory, no
  RPC (like `/v1/boot`): always the configured schedule, `next` included
  after it took over, so sidecars and coordinator place every slot alike.
  The next change rewrites `CADENCE` to the schedule then in force.
- Admission: the per-vote, per-window candidate cap (2) counts windows by
  `window_start`. A post whose slot is not the last block of its window
  (judged from a shared, cached `SlotHashes` read, at most one RPC call every
  2 s) is refused `422 NotACheckpoint`, before the signature is verified. If
  the cached `SlotHashes` does not yet hold the closing block, `425
  NotYetClosed` (the sidecar already retries 425). A failed `SlotHashes` read
  is `503`, as any RPC failure. The check can be turned off in `StateConfig`
  (`check_checkpoints`), for tests and loadgen whose fake chains post
  arbitrary slots; production always runs it.
- The "too new" bound (64 slots ahead of the tip for RPC lag) stays a
  separate constant; it is not a cadence.
- The finalizer is unchanged.

**Sidecar.**
- Fetches `GET /v1/cadence` at the start of each session, when the
  coordinator restarts (a new boot id) and every minute (amended after the
  final review: 5 minutes was one refresh per 1,500-slot notice at 200 ms
  slots). A `404` (a coordinator older than this) means the default
  cadence, 64 from genesis. Until it has one that passes the bounds and rules, it signs
  nothing (and says so in its log and in `check`). A failed fetch keeps the
  last accepted cadence; an answer outside the bounds is logged at error
  level and ignored.
- Both block sources (`agave`, `firedancer`) pick checkpoints with
  `cadence.closes_window`.
- The double-signing guard (`<vote>.slot`) refuses a slot whose
  `window_start` is not after the last signed slot's. Because changes start
  on a window boundary, this holds across a change, and after a restart with
  only the current schedule (a last slot before `from_slot` is in an earlier
  window by construction).
- `422 NotACheckpoint` is permanent (logged at error level: the sidecar and
  the coordinator disagree on the cadence).

**Loadgen** takes the window from `/v1/cadence` (its in-process coordinator
runs with `check_checkpoints` off).

## Testing

- Core: `window_start` / `closes_window` across a scheduled change; skipped
  boundary slots; the boundary rule and bounds.
- Coordinator: `/v1/cadence` before and after `next` takes over; refusal to
  start on a bad or too-soon `next`; `NotACheckpoint` and `TooEarly`; the
  per-window cap under a non-64 window.
- Sidecar: both sources pick the same checkpoints for the same chain under a
  non-64 window and across a change; no signing before a cadence is known;
  out-of-bounds cadence ignored; the guard across a change and a restart.
- Across a switch from 64 to 128 at a scheduled slot, on both sides (the
  crates do not depend on each other): the coordinator, on its fake chain,
  accepts the last block of each window on either side of the switch,
  refuses an old-grid slot after it, and finalizes; the sidecar's sources
  pick exactly those slots for the same chain.

## Left to the builder

Names of types and metrics, the exact log lines, and how the cadence reaches
the sources (a `watch` channel is the obvious fit).
