# Final-review fix pass

Branch `feat/fd-swagger` in pq-quorum-split. Commits:

- 518322c fix(sidecar): status works without rpc on Firedancer
- ecedc9a fix(sidecar): trust-check the tap path, back off respawns, sanitize tap strings
- 2db54c9 fix(fd-tap): never write the validator's log
- 8521ccf docs, scripts: root-owned tap install; spec 6.1 matches the tap design

Nothing was pushed. The commits carry no attribution lines. The program, `HighWater` and solana-falcon512
are untouched (`cargo fmt -p afterglow-sidecar` only).

## 1. The tap is a trust boundary

`source::firedancer::trusted_tap` (firedancer.rs ~292-340) is called in main.rs:297 before the tap
ever runs. It resolves symlinks (`canonicalize`) and checks the file and every parent directory up
to `/`. Each must be owned by root or the sidecar's euid, and none may be writable by group or
others. The file must be a regular file. One exception: a root-owned sticky directory such as
`/tmp`, where nobody can replace an entry they do not own. The error names the offending path and
the reason, and suggests `install -o root -g root -m 0755 afterglow-fd-tap /usr/local/bin/`. The
sidecar then runs the resolved path.

Tests (RED: `trusted_tap_as` did not exist, E0425; GREEN after):

- `fd_tap_accepts_owned_readonly`: covers a 0755 temp file, the same file through a symlink (the
  real path is returned), and `/bin/sh`.
- `fd_tap_rejects_world_writable`: covers modes 757, 775 and 777, a 0777 parent directory (the error
  names it), a missing file, and a directory.
- `fd_tap_rejects_foreign_owner`: without root the test cannot chown, so the check is asked to trust
  another uid (`trusted_tap_as(path, euid+4242)`). The file and the temp directories, owned by the
  test's user, are then foreign. That is the same code path as a truly foreign owner, simulated
  rather than chowned.

The README, scripts/fd/README.md and cluster.sh were updated. The README now installs with
`sudo install -o root -g root -m 0755 "$bin" /usr/local/bin/afterglow-fd-tap`, the config example
uses `/usr/local/bin/afterglow-fd-tap`, and a paragraph documents the check. cluster.sh `prep`
installs a root-owned 0755 copy at `$WORK/bin/afterglow-fd-tap` and points the config there, not
at the build tree. That location is used because bella is shared and work stays under
`/root/afterglow-fd`. On bella the chain `/` (root 755), `/root` (root 700, plus u:nobody:x ACL
during the run, mask --x) and `/root/afterglow-fd` (root 755) passes.

## 2. Spec 6.1

The rooted-check paragraph is now titled "(new, `agave` adapter)". It drops "and Firedancer only
after replay" and states that the `firedancer` adapter has no RPC check. "Firedancer's `finalized`
bank is its root already." was removed. The section gained the trust boundary, the respawn
backoff, the tap's own log, string sanitizing, and `status` without rpc. grep confirms neither old
clause remains.

## 3. The tap's own logging

Evidence (Firedancer `afdbf90`, read-only on bella, /root/afterglow-fd/firedancer):

- `src/app/shared/boot/fd_boot.c:331`: `fd_main` calls `fd_main_init(..., NULL /* log_path */, ...)`.
- fd_boot.c:196-197: only a non-NULL log_path argument overrides the config. At 210-211
  `log_path = config->log.path`, which is the validator's `[log] path`; an empty path becomes NULL.
- fd_boot.c:216-217 sets the euid and egid to the config's uid and gid (the validator's user) "for
  log file creation". At 222-242, `fd_log_private_boot_custom(..., log_path)`.
- `src/util/log/fd_log.c:1268`: boot_custom calls `fd_log_private_open_path(0, log_path)`.
  open_path is at fd_log.c:1005-1048 and handles each case:
  - NULL path: creates `/tmp/fd-<version>_<pid>_<user>_<host>_<time>` (1009-1016), a new file on
    every start.
  - `"-"`: the permanent log goes to **stdout** (1028-1031), which for the tap is the record stream.
  - Otherwise: `open(path, O_WRONLY|O_CREAT|O_APPEND, 0666)` (1033), which appends to the
    validator's log file.
- `src/app/firedancer/config/default.toml:355-367` documents `[log] path` ("" for /tmp, "-" for
  stdout).

So the old tap (via `fd_main`) wrote into the validator's log as the validator's user. Worse, a
validator configured with `path = "-"` would have had its log interleaved with the tap's binary
records.

Fix (tap.c `main`, ~301-330): the tap no longer calls `fd_main`. It strips `--config` and
`--log-path` itself and calls `fd_main_init` with its own log path. The default `/dev/null` means
stderr only; stderr is inherited, so the log ends up in the sidecar's log. After that it runs
`fd_topo_initialize` and the tap action, which is what `fd_main` does for that action. It refuses
`--log-path -` and `--log-path ""` and keeps `version`.

Checked on bella with a validator config copy whose `[log] path` pointed into a fresh 0777 temp dir.
The tap printed `Log at "/dev/null"`, stopped at require_same_build (no validator), wrote 0 bytes
to stdout, and never created the canary file. `--log-path <file>` used that file. `-` and `""` were
refused (exit 1). In the live rerun the tap made no /tmp/fd-* file at its start time (08:30:21).
The six /tmp/fd-* files from that run come from cluster.sh's own `firedancer-dev` calls, and
`down` moves them into the run's logs.

## 4. `status` without RPC

`status` (commands.rs ~116-160) prints the vote, the falcon key hash and "last signed checkpoint
finalized" (from the coordinator) in every case. Without `rpc`, the four onchain lines say
`unavailable (no rpc configured)`.

Test `status_works_without_rpc_on_firedancer` uses a Firedancer config with no rpc. RED: it failed
with "`status` needs `rpc` in the config". It is GREEN now, and the two existing status tests still
pass.

## 5. Tap respawn backoff

`BACKOFF_MIN` is 3 s and `BACKOFF_MAX` 60 s (firedancer.rs:48). `fail()` sets
`next_spawn = now + delay` and doubles the delay, capped at the max. `drain()` refuses to spawn
before `next_spawn` and returns "restarting the tap in N s" as an error, so the session stays down
and health stays red (`source_down` 1). The delay resets only after a tap has said hello and a
root is known (firedancer.rs ~503).

Test `fd_tap_respawn_backs_off` runs on paused tokio time and covers:

- delays of 3, 6, 12, 24, 48, 60 and 60 s, each with no spawn at delay−0.1 s and one at the delay;
- `source_down` 1 throughout;
- a reset to 3 s after hello plus root;
- hello alone does not reset (6 s after it).

RED: `with_backoff`/`BACKOFF_*` were missing. GREEN after. The fake-tap tests and the real-process
reaping test use zero backoff (`with_backoff`, cfg(test)). tokio `test-util` was added as a
dev-dependency.

Live: after the tap kill the sidecar logged `restarting the tap after a delay delay_s=3.0`, and the
new tap attached 6 s after the kill (3 s backoff plus the 3 s poll).

## 6. Log sanitizing

`sanitize()` (firedancer.rs:84) drops every `char::is_control` character (C0, DEL, C1, which
covers ESC, CR, LF, NUL and U+009B) and caps the string at 128 chars. `fd_version` is the only
string the tap supplies. It is sanitized once on hello and stored, and only the sanitized value is
logged. The genesis hash is logged as base58.

Test `fd_tap_strings_are_sanitized_before_logging` checks escape sequences, CR/LF, BEL, CSI and
NUL, the length cap, and what the chain keeps after a hello with a newline in it. RED: `sanitize`
did not exist. GREEN after.

## Suite

`cargo build-sbf --manifest-path program/Cargo.toml --arch v3 && cargo test --workspace`
exited 0 with 303 passed, 0 failed (297 before plus the 6 new tests). Clippy with `--all-targets`
on the sidecar is clean.

## bella

A rerun was needed because the tap's main and cluster.sh changed. I synced to
/root/afterglow-fd/afterglow and built the tap (build.sh) and the release binaries with
`cargo +1.100.0`. `cluster.sh all` ran 08:26-08:39 and exited 0 (ALL PASSED):

- Vote account creation diverged again (slot 412).
- Gate: 3135, 3199 and 3263 finalized with Firedancer needed (others 59.6%).
- Restart: record 3263, baseline 3318, first new signature 3327, no duplicates.
- Tap kill: TapExited, starts 1→2, baseline 3382. Then 3391, 3455 and 3519 finalized, needed.
- `down`: tcp, udp, hugepages, mounts, sysctls and acl are all the same as before.

Afterwards no processes of mine remain. pid 386930 (the other user's test validator) is
untouched, `/root`'s ACL has only its base entries, and no /tmp/fd-* files are left. The
log-check temp dir and config were removed. My one `pgrep -f` matched only my own ssh shell
(pid 3179739, already gone); nothing was killed by pattern.

## Concerns

- The sticky-root-directory exception allows a tap in `/tmp` when the file itself is root- or
  self-owned and not writable by others. That is safe against replacement, but operators should
  still use /usr/local/bin as documented.
- The trust check runs once at startup. A tap swapped later by root (or by the owning user) is
  still trusted, which is by design: those principals already control the sidecar.
- Firedancer's own CLI calls in cluster.sh still create /tmp/fd-* logs (that is Firedancer
  behaviour). `down` collects them.
