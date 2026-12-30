# Task 5: CI report

Commits on `feat/fd-swagger` (not pushed):
- 6af45dd `program: allow two new clippy lints on verify only`
- 59a6e39 `CI: build, test, lint, IDL, tap compile, shellcheck` (ci.yml, README note, shellcheck directives in scripts/fd/cluster.sh)

## Pins
- Actions by full SHA: checkout v4 `11d5960a…`, rust-cache v2.9.3 `d1527c8f…`, setup-node v4 `49933ea5…`, cache v4 `0057852b…`.
- Host Rust 1.100.1 (what the repo builds with locally; the repo has no rust-toolchain file). Installed with rustup, no extra action.
- Agave v4.4.1 (local solana-cli 4.4.1), platform-tools v1.57 (that release's default; the repo pins nothing). The test job asserts `cargo build-sbf --version` reports `Default platform-tools: v1.57`, so a changed default fails loudly. Agave and the tools are cached via actions/cache.
- Node 24.14.0 (exists on nodejs.org; local run used Node 26.13). Firedancer commit `afdbf90cb074df301550fed6f7a5c9d543d8d76c` (README's tested v26.12.2).
- No secrets, no deploys, no cluster access. Only network: Agave installer, npm, GitHub (Firedancer fetch).

## Jobs and local evidence
- **test**: `scripts/check-sbf-frames.sh` (it is the `cargo build-sbf --arch v3` build, so no separate build step) then `cargo test --workspace`. Local: "check-sbf-frames: ok"; all test result lines 0 failed.
- **lint**: `cargo clippy --workspace --all-targets -- -D warnings`, and `cargo fmt --check` on afterglow, -core, -client, -coordinator, -sidecar, -loadgen (program excluded). Local: clippy clean, fmt exit 0. Clippy at 1.100.1 had two program warnings (`manual_is_multiple_of`, `chunks_exact_to_as_chunks`, both in `quorum::verify`). Allowed on that one function with a comment, not crate-wide; code not rewritten, to keep the SBF build and stack frames unchanged. No cargo fmt changes made in program/.
- **idl**: setup-node, `npm ci`, install Agave, build program, `cargo test -p afterglow-program --test idl_fixtures` (writes target/idl-fixtures), `npm run build` + `git diff --exit-code idl/afterglow.json` (checked-in IDL matches the builder), `node check.mjs --fixtures ../target/idl-fixtures`. Local: all steps pass, "all checks passed", no diff.
- **tap**: see below. Run on bella in a throwaway /tmp dir (removed afterwards): exit 0 with `-Wall -Wextra -Werror`; a planted error in tap.c was caught.
- **scripts**: `find scripts firedancer-tap -name '*.sh' | xargs shellcheck --severity=warning`. Info-level notes (SC2012, SC2086, SC2016) are not enforced. Three warnings in scripts/fd/cluster.sh got single-line `# shellcheck disable` with reasons (SC2174, SC2034, SC2154; all false positives or intended). Local: exit 0, `bash -n` ok.
- `actionlint` (/opt/homebrew/bin, already installed; also runs shellcheck on run blocks): clean.
- `act` not used (optional); the test job's commands were run directly instead.

## Tap choice
Compile check only, not a full build. Full build needs `./deps.sh` (third-party libraries) and a long make; too heavy for every PR. CI sparse-clones Firedancer `src/` and `config/` at the pinned commit (~30 MB .git, ~100 MB tree) and runs `gcc -fsyntax-only -std=c17 -march=haswell` with the FD_HAS_* defines on tap.c placed at `src/app/afterglow-fd-tap/`. tap.c includes the app's main.c and the replay tile headers, so struct/macro/API drift against that commit is caught. Linking, the Local.mk rules and the macOS side are not checked. Not runnable on macOS (needs linux/filter.h), hence bella.

## Concerns
- The workflow has never run on GitHub: the Agave installer URL, cache hit paths and Swatinem cache on the SBF target are unverified there. The first run may need a tweak.
- The test job's host Rust (1.100.1) is a local-matching pin; bump deliberately, since new clippy lints appear with new Rust.
- scripts/e2e-local.sh is not in CI (needs a local Alpenglow validator).

## Review fixes
1. The platform-tools check now captures `out=$(cargo build-sbf --version 2>&1)`, echoes it, and greps a here-string, so no pipe can SIGPIPE under pipefail. Checked the other steps: the only other pipe is `tee "$log"` in scripts/check-sbf-frames.sh, which reads to EOF (no early-exit reader), so it is safe.
2. New composite action `.github/actions/agave/action.yml` (cache + install, reads AGAVE_VERSION and PLATFORM_TOOLS_VERSION from the workflow env). The test and idl jobs both use it.
3. The cache key starts with `runner.os`.
4. `cancel-in-progress: ${{ github.ref != 'refs/heads/master' }}`.
Local: actionlint clean; the version-check step commands run under `bash -eo pipefail` and passed.
