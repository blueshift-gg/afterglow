# What the coordinator costs on mainnet

With no priority fee: about **0.44 SOL a day** if every validator signs, and
about **0.6 SOL a day** if 80% of them do, which is what we plan for. Measured
2026-12-30.

## Inputs

| Input | Value | Source |
|---|---|---|
| Slot time | 216.4 ms | `getBlockTime` across 1,500,000 slots (90 h) |
| Windows a day | 86,400 / (0.2164 × 64) = **6,238** | one checkpoint per 64 slots |
| Staked validators | 693, holding 417.2M SOL | `getVoteAccounts`, finalized |
| Signatures per `verify` | 5 | `MAX_VERIFY` |
| Compute per full `verify` | 840k to 918k CU | README, live runs |
| Base fee | 5,000 lamports per transaction (one signature) | |
| Quorum rent | 0.00108923 SOL (295 bytes at 693 validators) | `getMinimumBalanceForRentExemption` |
| `FalconKey` rent | 0.00321875 SOL (1,122 bytes) | same |

Slot time matters most. At 400 ms there would be 3,375 windows a day and every
daily figure here would be 46% lower.

## Transactions per checkpoint

One `open`, one `close`, and one `verify` per five signers. The coordinator
submits only the **fewest, highest-stake signers that reach 60%**
(`coordinator/src/finalizer.rs:477`). So extra signers cost nothing on
chain, and missing *large* validators are what costs.

| Who signs | Signers needed | Transactions |
|---|---|---|
| Everyone | 57 | 12 + 2 = 14 |
| Each validator signs with 80% probability (median) | 82 | 17 + 2 = 19 |
| Same, 95th percentile | 129 | 26 + 2 = 28 |
| All but the 5 largest | 102 | 21 + 2 = 23 |
| All but the 10 largest | 171 | 35 + 2 = 37 |
| All but the 20 largest | 387 | 78 + 2 = 80 |
| All but the 25 largest | cannot reach 60% | |

## SOL per day

`6,238 × transactions × (5,000 + priority_fee) / 10⁹`

| Case | Tx | No priority fee | +5,000 lamports | +20,000 lamports |
|---|---|---|---|---|
| Low: everyone signs | 14 | 0.44 | 0.87 | 2.18 |
| Expected: 80% sign | 19 | 0.59 | 1.19 | 2.96 |
| High: 10 largest missing | 37 | 1.15 | 2.31 | 5.77 |

`priority_fee` is the total lamports added to each transaction. Recent mainnet
minimum priority fees were 0 when measured, so start at 0 and raise it only if
`transaction not confirmed` shows up in the log. Failed transactions also pay
the fee; unconfirmed ones that never land do not.

## Rent

- **Quorums:** returned on `close`, 640 slots after a newer checkpoint
  finalizes. About 11 are open at once: 0.012 SOL tied up.
- **Registrations:** never returned. All 693 validators: 693 × 0.00321875 =
  **2.23 SOL**, once, plus fees.

## Balance to keep

| | |
|---|---|
| Keep | **10 SOL**: about 17 days at the expected case with no priority fee, or 8 days at +5,000 lamports |
| Launch | 2.5 SOL on top, for registrations |
| Warn | **3 SOL**: about 5 days at the expected case, 2.6 days in the high case |
| `/health` red | `low_balance_lamports = 1000000000` (1 SOL, the default): under 2 days expected, under a day in the high case |

## Check it against reality

After a day on mainnet, compare the fall in
`afterglow_coordinator_payer_balance_lamports` with this table. Validator
stakes and slot time both move; rerun the numbers if the bill is off by more
than a third.
