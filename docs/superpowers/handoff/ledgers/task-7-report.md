# Task 7 report: program id -> Afterg1owgMvi2UpoXsuQUsFYPEXR7MXJQfv3T5B1xGQ

Changed: `afterglow::ID` bytes and doc (decoded from base58 with a script, pinned by new test `program_id_is_afterglow_vanity`, which failed first); idl/build.mjs, idl/afterglow.json (regenerated); scripts/e2e-local.sh, scripts/fd/cluster.sh (edited only), scripts/cluster/afterglow-cluster.rs; README (live id, cross-cluster note; the old devnet table row is relabelled as a superseded test deployment with the old id abbreviated); deploy plan Task 3 step 2 is now a fresh deploy by the user on each cluster plus re-registration; one-line supersession notes added to the 2026-12-27 spec and plan.

Derived values: EVENT_AUTHORITY changed to HmMBhyVaqibEb64CVtcUfRHbiJERxwQBTnfVjgMrKw2r (bump 254), bytes taken from the failing `event_authority_is_pda` test output (find_program_address), not typed by hand. Other PDAs and fixtures are computed at test time from the id; no hardcoded ones existed. Local runs use `--bpf-program <addr> <so>`; no keypair is needed.

Evidence: `cargo build-sbf` + `cargo test --workspace` all pass. `node idl/check.mjs --fixtures ../target/idl-fixtures` all checks passed (plain `check.mjs` needs args). e2e-local.sh on RPC_PORT 28899: passed, 3 finalized, 0 tx failures, 15 checkpoint events. The first two e2e attempts failed only because the release binaries were stale (still old id); rebuilt `cargo build --release -p afterglow-coordinator -p afterglow-sidecar` and `-p afterglow-client --example e2e`, then passed.
Grep: `grep -r 9N2YhE1G` leaves only the 2026-12-27 spec and plan and the followups plan (the task text itself).

Concerns: the e2e script does not build binaries, so stale ones silently use the old id. A pkill I tried was blocked; one earlier e2e run (RPC_PORT 18899, not mine, pid 50205) was a pre-existing validator that I did not touch. My own e2e runs exited by themselves.
