# Runbooks

For validators running a sidecar, then [for us](#running-the-coordinator),
running the coordinator. Commands say `afterglow-agave`; on Firedancer use
`afterglow-firedancer`, the config `/etc/afterglow/firedancer.toml`, and the
validator's user in place of `afterglow`. Paths are the installer's defaults.

A checkpoint window is 64 slots: about 14 s at mainnet's current 216 ms slots.

## Validators

### First install

Follow [Install and run](../../README.md#install-and-run-systemd):
`scripts/install.sh`, edit the config, `keygen`, `register`, `check`,
`systemctl enable --now`. `check` signs nothing; every line should say `ok`
(`registration: unknown` is normal on Firedancer without `rpc`).

It works when `afterglow_sidecar_posts_ok` rises about once per window.

### Back up the key and its slot record

Run `check`, `status` and `pubkey` as the service user (`sudo -u afterglow ...`): a JSON key
keeps its public key inside the secret file, which only that user can read.

Three files in `/var/lib/afterglow` (four for the raw pair). `<name>.json` below means **the file
`falcon_key` names in your config**: after a [rotation](#rotate-the-key) it has
another name. (An older install may hold the raw pair `falcon.key` and
`falcon.key.pub` instead; both files are then the key, and both need backing up.)

| File | What it is | If you lose it |
|---|---|---|
| `<name>.json` | the Falcon key (one file, mode 0600) | [lost key](#lost-key-bls-recovery-on) |
| `<vote>.slot` | newest slot signed: the double-sign guard | see below before starting again |
| `<vote>.posts.json` | recent signatures, for re-posting | at most a few checkpoints |

Back up `<name>.json` offline: once at install, and again
for each new key you rotate to. A backup of
`<vote>.slot` goes stale within seconds, so **never restore an old one**. Copy
it from the stopped sidecar when you move, or rebuild it as below.

### Move to a new host

The sidecar's locks only work within one machine. Two hosts with the same key
can sign two different messages for one slot, so the old one must be stopped
for good first.

1. Old host: `sudo systemctl disable --now afterglow-agave`, then check that
   `pgrep -af afterglow-` prints nothing.
2. New host: run `scripts/install.sh` and edit the config. Do not start it.
3. Copy all three files (four for the raw pair; the key files are the ones `falcon_key` names) into
   `/var/lib/afterglow`, owned by the service user, the secret key mode 0600.
4. New host: run `check`. `slot record directory` must say
   `newest slot signed <N>`, with the same N as the old host's file.
5. `sudo systemctl enable --now afterglow-agave`.
6. Delete the secret key, and any older ones, from the old host.

**If the old host is dead and `<vote>.slot` is gone:** make sure the old host
cannot come back, then find a slot at or above the last one it signed. The
cluster's current slot always is one:

```sh
solana slot -u <RPC> | sudo -u afterglow tee /var/lib/afterglow/<vote>.slot
```

The sidecar then signs only windows after that slot.

### Rotate the key

```sh
sudo -u afterglow afterglow-agave keygen --out /var/lib/afterglow     # prints <new>.json
# Now back up <new>.json, offline.
sudo -u afterglow afterglow-agave rotate --falcon /var/lib/afterglow/<name>.json \
  --new-falcon /var/lib/afterglow/<new>.json --vote <VOTE> --coordinator <URL> --rpc <RPC>
sudoedit /etc/afterglow/agave.toml      # falcon_key = ".../<new>.json"
sudo systemctl restart afterglow-agave
```

**Back up the new key before you run `rotate`.** From then on it is the only
key that counts; if yours is locked and you lose it, there is no way back. If
`rotate` prints `NOT confirmed`, leave the config alone until
`afterglow-agave status` shows the new key.

Keep the new key in the same directory, so `<vote>.slot` still applies. Until
the restart, `afterglow_sidecar_key_mismatch` is 1 and posts are rejected. The
new key counts only for slots after the rotation. The coordinator pays for one
Falcon-signed key action per vote per epoch, so a rotation and a lock need two
epochs (429 `EpochLimit` otherwise).

### Lock the key

Until you lock it, whoever holds your BLS key can start replacing your Falcon
key. Lock once the sidecar logs `Falcon key proven onchain`, and only with a
tested backup of the key in use (the file `falcon_key` names; put its path in
the command):

```sh
sudo -u afterglow afterglow-agave disable-bls-recovery --falcon /var/lib/afterglow/<name>.json \
  --vote <VOTE> --coordinator <URL> --rpc <RPC>
sudo -u afterglow afterglow-agave status      # bls recovery: off
```

Locking changes one reported number: your stake now counts toward
`locked_stake`, which decides whether a checkpoint is called post-quantum
final. Finalization already counts your signatures either way. The cost: a
locked key that is lost [cannot be replaced](#lost-key-after-locking).

### Lost key, BLS recovery on

```sh
sudo -u afterglow afterglow-agave keygen --out /var/lib/afterglow     # prints <new>.json
sudo afterglow-agave request-reregister --voter <authorized-voter.json> --vote <VOTE> \
  --new-falcon /var/lib/afterglow/<new>.json --coordinator <URL> --rpc <RPC>
# requested in epoch E: from epoch E + 3
sudo afterglow-agave finish-reregister --vote <VOTE> \
  --new-falcon /var/lib/afterglow/<new>.json --coordinator <URL>
```

Then point `falcon_key` at the new file and restart. You sign nothing in
between: two full epochs have to pass (an epoch is about 26 hours at 216 ms
slots).

**If `afterglow_sidecar_pending_reregister` is 1 and you did not ask for it,**
someone else is using your BLS key. Run `disable-bls-recovery` now: it clears
the request and blocks new ones. If you want to keep recovery on,
`cancel-reregister` clears only this request.

### Lost key after locking

There is no recovery: only the lost key could have authorized a new one. That
vote account cannot sign for Afterglow again. The validator itself is not
affected. To take part again you need a new vote account.

### `/health` is red

`curl -s http://127.0.0.1:9464/health` gives the reason.

| Body | Meaning | Do |
|---|---|---|
| `no roots yet` | No successful read since the start | Normal for a few seconds. If it stays: is the node up, is `rpc` right? Run `check` with the service stopped |
| `stale: last root slot N, Ns ago` | The node's finalized tip has not moved for 30 s | Look at the validator, not the sidecar. If every validator shows it, the cluster has stopped |
| `rooted check failing for Ns` | Agave: new slots arrive, but for 120 s `getBlocks` has not confirmed the checkpoint blocks as rooted | Check that the node's RPC answers `getBlocks` at `finalized`. If it does and this persists, the node disagrees with the certified chain: **do not work around it**, tell us |
| `nothing signed for N slots` | Roots arrive, but no window was signed for 640 slots. Either polls keep failing in between (`afterglow_sidecar_sessions` keeps rising), or `<vote>.slot` is ahead of the chain (the journal says `window already signed`) | Polls: look at the node's RPC. Slot record: it came from another cluster or a wrong RPC. Only if you are sure of that, stop the sidecar and rebuild it as in [Move to a new host](#move-to-a-new-host) |
| `checkpoint source down (Firedancer tap not attached)` | The tap exited or cannot start; it retries after 3 s, doubling to 60 s | The journal has the reason. After an upgrade, see [below](#upgrade-firedancer) |

`/health` does not cover delivery. Watch `posts_ok`, and alert on
`posts_rejected`, `key_mismatch` and `pending_reregister`.

### Upgrade Firedancer

The tap must be built from the exact commit the validator runs. After
upgrading and restarting the validator:

```sh
sudo scripts/install.sh firedancer --fd-src <checkout at the new commit, built>
sudo systemctl restart afterglow-firedancer
```

If you forget, the journal shows
`the validator runs commit X, this tap was built at Y: rebuild the tap at the validator's commit`
and nothing is signed. `the validator's topology layout differs from this
config's` means `fd_config_path` is not the config the validator started with.

### The coordinator is unreachable

Nothing to do. `posts_failed` rises while the sidecar retries each signature
until it is 416 slots old (about 90 s), then drops it (`posts_expired`). Those
checkpoints miss your signature; new ones go through when it is back. Your
validator is not affected.

## Running the coordinator

### Top up the payer

`/health` turns 503 below `low_balance_lamports` (default 1 SOL). It keeps
finalizing until the money runs out. Send SOL to the payer's address; the
balance is read again on its own, with no restart. How much:
[cost model](cost-model.md).

### Restart or deploy

Safe at any time. State is in memory; sidecars notice the new `boot_id` within
about 3 s and re-post what they hold, and quorums opened earlier are found
again on chain. Run **one** coordinator per network. Expect
`attestations_rejected_total{code="NotNewerThanLatest"}` to jump once: those
are re-posts of checkpoints already final.

Afterwards: `/health` is 200, and `finalized_total` rises within a minute.

### epoch-stakes has stalled

Signs: posts answered 503 `NoStakeSet`, and
`epochs_without_stake_set_total` rising. A checkpoint needs the stake set of
its own epoch, so nothing finalizes until that set is written.

A short gap at each epoch boundary is expected. If it outlasts the crank's
interval, look at epoch-stakes-service: `epoch_stakes_lag_epochs`, its payer
balance, and its `/health`. The crank is permissionless; to run it by hand from
an `epoch-stakes-program` checkout:

```sh
cargo run --release -p epoch-stakes-crank -- --url <RPC> --keypair <payer.json>
```

Checkpoints older than 448 slots by then are lost. The next one that finalizes
covers them, because each bank hash commits to its parent's.

### A checkpoint is stuck in `final_offchain`

It has 60% of stake, but the transactions are not landing. In order:

1. `/health`: is the payer funded, and does the RPC see new slots?
2. `tx_failures_total`, and `transaction failed` in the log with its error code.
3. `transaction not confirmed` in the log: congestion. Raise `priority_fee`
   (lamports per transaction) and restart.
4. `giving up on candidate` (`finalize_giveups_total`): attempts kept failing
   with no signer to blame. Save the log and look for a code or program change.

One stuck checkpoint does no harm: it is retried up to three times, then a
newer one takes over. Act when several in a row are stuck.

### Emergency stop: a client bug is suspected

The program has no pause.

1. **Stop the coordinator** (scale it to 0). No new quorums are opened by us
   and none of ours get more signatures. The program itself stays
   permissionless: anyone holding enough signatures can still submit them.
2. **Tell operators to stop signing**:
   `sudo systemctl disable --now afterglow-agave` (or `afterglow-firedancer`).
   This is what actually stops new signatures, and validators are not affected.
3. Save evidence before restarting anything: coordinator logs, the API's
   checkpoint rows, and a few operators' `<vote>.posts.json` and journals.
4. If the program is at fault, the only fix is an upgrade
   ([authority](upgrade-authority.md)).
5. To resume: operators start fixed sidecars first (their slot records stop
   them signing old windows again), then start the coordinator.
