### Task 4: Per-client binaries and production packaging

The user asked (2026-12-30): "having afterglow-agave and afterglow-firedancer so you can just build the correct binary for whatever you want and run that, and then handle making this simple to add the system deal or whatever else you would need to run this in production". This reverses spec Part 6's "one binary, one config" line. Design calls by the controller:

**Files:**
- Restructure `sidecar/` into a library crate (`afterglow-sidecar`, lib only) holding all shared logic: run loop, sessions/baseline, HighWater, poster, health/metrics, and every shared subcommand (keygen, register, rotate, disable/enable-bls-recovery, request/finish/cancel-reregister, status).
- Create `agave/` (bin `afterglow-agave`) and `firedancer/` (bin `afterglow-firedancer`). Each is a thin `main.rs` plus its adapter and a client-specific config.
- Move the adapters out of the library, or put them behind features, so each binary contains only its own.
- Create `packaging/systemd/afterglow-agave.service`, `packaging/systemd/afterglow-firedancer.service`, `packaging/config/agave.toml.example`, `packaging/config/firedancer.toml.example`, and `scripts/install.sh`.
- Modify `README.md` (per-client operator guide), the spec (Part 6 naming line, plus a "Packaging" subsection), `scripts/cluster/run.py`, `scripts/fd/*` and `scripts/e2e-local.sh` to use the new binaries.

**Interfaces:**
- **`afterglow-agave`.** Config `/etc/afterglow/agave.toml` with `coordinator`, `vote`, `falcon_key`, `genesis_hash`, `rpc` (required), and `metrics_bind`. No `client` key. Subcommands: `run` (default), `check`, `status`, and the key commands.
- **`afterglow-firedancer`.** Config `/etc/afterglow/firedancer.toml` with the same fields, except `rpc` is optional, plus `fd_config_path`.
  - The tap is found at a fixed path, `/usr/local/libexec/afterglow/afterglow-fd-tap`. Tests may override it through a hidden flag or env var, never through the config file.
  - The binary checks the tap's ownership and permissions (the final-review fix), and the tap's built-for commit against the running validator's bootinfo (existing).
- **Old configs.** An old `sidecar.toml` with `client` or `server` is rejected with a clear error naming the right binary. The `afterglow-sidecar` binary name is removed, since nothing is in production.
- **`check`.** Verifies config parse, key files, read/write access to the slot-record directory, the lock not being held, RPC reachability and genesis match (Agave), tap start plus hello plus genesis match (Firedancer, then the tap is stopped), the coordinator's `/v1/boot`, and registration status (`FalconKey` exists and matches the local public key; reported as unknown if there's no RPC). Each failure exits non-zero with a specific message.
- **`scripts/install.sh agave|firedancer [--fd-src DIR] [--user U] [--prefix P] [--dry-run]`.** Idempotent. It:
  - builds a release binary;
  - for Firedancer, builds the tap against `--fd-src` and installs it with `install -o root -g root -m 0755` into libexec;
  - creates the service user (Agave: a dedicated `afterglow` system user; Firedancer: the validator's user from its config, never root);
  - creates `/etc/afterglow` (0750) and `/var/lib/afterglow`;
  - installs the example config if none exists, never overwriting;
  - installs the systemd unit;
  - runs `check`;
  - prints the next steps (keygen, register, `systemctl enable --now`). It does not start the service itself.
- **systemd units:** `Restart=always`, `RestartSec=5`, `NoNewPrivileges=yes`, `ProtectSystem=strict`, `ProtectHome=yes`, `PrivateTmp=yes`, `ReadWritePaths=` the key/state directory, journald logging, and `After=` the validator's unit (documented as a placeholder to edit).
  - The Firedancer unit runs as the validator's user, and must be able to read the hugetlbfs mounts under `ProtectSystem`. Verify on bella.

- [ ] **Step 1: Failing tests.**
  - `agave_config_rejects_client_key`
  - `firedancer_config_requires_fd_config_path`
  - `old_sidecar_config_names_the_right_binary`
  - `check_reports_each_failure` (one case per check, with mock RPC, mock coordinator and fake tap)
  - `firedancer_tap_path_not_configurable`
  - Keep every existing sidecar test passing, moved into the library or the bins.
- [ ] **Step 2: Implement the split.** The shared safety logic must be byte-for-byte the same behaviour: run the whole existing suite.
- [ ] **Step 3: Packaging.** Add `install.sh` with `--dry-run` printing every action, the units and the example configs, plus `shellcheck` and `systemd-analyze verify` on the units where available.
- [ ] **Step 4: Live install on bella.** Same rules, using throwaway prefix/user/paths, and remove everything after.
  - For both clients: `install.sh` (to a temp prefix, with the unit installed under a temp name), `check` passing, and the service started via `systemd-run` or the unit, posting to a local coordinator.
  - Then rerun `scripts/fd/cluster.sh all` and `scripts/cluster/run.py` with the new binaries. At least 3 consecutive finalized checkpoints, with the Firedancer signature required, as before.
  - Clean bella and record before/after.
- [ ] **Step 5: Full test command, then commit.** `git commit -am "afterglow-agave and afterglow-firedancer binaries, install script, systemd units"`

