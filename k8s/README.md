# Deploying the coordinator and the API

One namespace per service and network, each with its own release, deployer,
secrets and resource cap. Deploying one never restarts or changes another.

| | Coordinator | API |
|---|---|---|
| Release tag | `coordinator-vX.Y.Z` | `api-vX.Y.Z` |
| Workflow | `coordinator.yml` | `api.yml` |
| Namespace | `afterglow-coordinator-<network>` | `afterglow-api-<network>` |
| GitHub environment | `coordinator-<network>` | `api-<network>` |
| Its secrets | `DEPLOY_KUBECONFIG`, `RPC_URL`, `PAYER_KEYPAIR` | `DEPLOY_KUBECONFIG`, `RPC_URL`, `DATABASE_URL`, optional `WS_URL` |
| Devnet | `https://devnet.afterglow.blueshift.gg` | `https://devnet.afterglow.blueshift.gg/api` |
| Edgenet | `https://edgenet.afterglow.blueshift.gg` | `https://edgenet.afterglow.blueshift.gg/api` |
| Testnet | `https://testnet.afterglow.blueshift.gg` | `https://testnet.afterglow.blueshift.gg/api` |
| Mainnet | `https://mainnet.afterglow.blueshift.gg` | `https://mainnet.afterglow.blueshift.gg/api` |

Merging to `master` deploys nothing. A deploy uses master's manifests and
public settings (`k8s/networks/<network>.env`); the version picks only the
image. Adding a network needs no release: add its env file, then set up its
namespaces and environments below.

A network has one host. `/api` goes to its API and the coordinator's own paths
(`/v1`, `/docs`, `/openapi.json`, `/health`) to its coordinator; they are still
two deployments, each with its own ingress.

What stays shared is the node, the ingress, the Postgres server and the
images' source. The API follows the coordinator's stream, so its `/health` is
red while the coordinator is down; it keeps serving what it has indexed.

## Once per cluster (admin)

```sh
kubectl apply -f k8s/setup/cluster-issuer.yaml
kubectl get clusteroriginissuer afterglow-origin-ca    # READY must be True
```

It only adds an issuer, using the Cloudflare token already in
`origin-ca-issuer`; the issuers other services use stay as they are.

## Once per network (devnet shown)

1. **Namespaces and deployers.** As a cluster admin, with the public URL of the
   API server:

   ```sh
   k8s/setup/namespace.sh coordinator devnet https://<api server>:16443 coordinator-devnet.kubeconfig
   k8s/setup/namespace.sh api         devnet https://<api server>:16443 api-devnet.kubeconfig
   ```

   If it warns that RBAC is off, the deployers are not confined: any token can
   change the whole cluster (MicroK8s ships with RBAC off). Turning it on
   affects every workload, so do that as its own change.

2. **Database.** Run this SQL as the Postgres superuser. Don't add it to the
   infrastructure repo's init script: that script only runs on an empty data
   directory, and pushing there upgrades the shared Postgres.

   ```sh
   PW=$(openssl rand -hex 24)
   kubectl -n database exec -i <postgres pod> -- sh -c '
     export PGPASSWORD="${POSTGRES_PASSWORD:-$(cat "$POSTGRES_PASSWORD_FILE")}"
     exec psql -U postgres -v ON_ERROR_STOP=1 -v pw="$1"' sh "$PW" <<'SQL'
   CREATE ROLE afterglow_devnet LOGIN PASSWORD :'pw' CONNECTION LIMIT 15;
   CREATE DATABASE afterglow_devnet OWNER afterglow_devnet;
   REVOKE CONNECT, TEMPORARY ON DATABASE afterglow_devnet FROM PUBLIC;
   SQL
   ```

   `DATABASE_URL` is `postgres://afterglow_devnet:$PW@<postgres host>:5432/afterglow_devnet`.
   The API creates its own tables.

3. **Payer.** A new key for this network only:

   ```sh
   solana-keygen new --no-bip39-passphrase -o coordinator-devnet-keypair.json
   solana airdrop 1 -u devnet -k coordinator-devnet-keypair.json
   ```

   Devnet SOL is free. It pays once to create `Latest`, about 0.0032 SOL per
   registered validator, and fees for checkpoints that reach 60% of stake.

4. **GitHub environments.** Create `coordinator-devnet` and `api-devnet`
   (Settings → Environments), each limited to the branch `master`, then:

   ```sh
   gh secret set DEPLOY_KUBECONFIG --env coordinator-devnet <coordinator-devnet.kubeconfig
   gh secret set PAYER_KEYPAIR     --env coordinator-devnet <coordinator-devnet-keypair.json
   gh secret set RPC_URL           --env coordinator-devnet
   gh secret set DEPLOY_KUBECONFIG --env api-devnet <api-devnet.kubeconfig
   gh secret set RPC_URL           --env api-devnet
   gh secret set DATABASE_URL      --env api-devnet
   ```

   On devnet `https://api.devnet.solana.com` is enough for both and free:
   while nothing finalizes the coordinator makes about 0.7 calls a second (1.7M
   a month). It limits by IP, which every pod on the node shares. With a paid
   RPC, give each service its own key, so one cannot use up the other's limit.
   Then delete the local kubeconfigs, and keep the payer key somewhere
   safe.

5. **DNS.** Nothing to add: the proxied wildcard record
   `*.afterglow.blueshift.gg` points at the cluster, and Cloudflare's
   certificate covers it. Keep hosts exactly one level under
   `afterglow.blueshift.gg`. Until a service is deployed, its host answers 526.

## Release and deploy

The coordinator first: the API's `/health` needs its stream.

```sh
git tag coordinator-v0.1.0 && git push origin coordinator-v0.1.0      # builds the image
gh workflow run coordinator.yml -f network=devnet -f version=0.1.0    # deploys it

git tag api-v0.1.0 && git push origin api-v0.1.0
gh workflow run api.yml -f network=devnet -f version=0.1.0
```

After each image's first build, make its package public (organization →
Packages → the package → Package settings). The cluster pulls without a
credential, and the source is public already.

A deploy finishes only when the pod's own `/health` is green, and otherwise
prints why. To roll back, run the workflow with the older version: it uses
that release's image with master's manifests, so versions before 0.1.1 (which
read a config file, not the environment) can't be deployed. A released version
is never rebuilt.

Then check from outside:

```sh
curl https://devnet.afterglow.blueshift.gg/health
curl https://devnet.afterglow.blueshift.gg/v1/boot
curl https://devnet.afterglow.blueshift.gg/api/health
curl https://devnet.afterglow.blueshift.gg/api/v1/summary
```

## Changing the cadence

Sidecars sign one checkpoint per window of the coordinator's cadence, which
`k8s/networks/<network>.env` sets: `CADENCE=<window>@<from_slot>` (64 slots
from 0 unless changed) and `NEXT_CADENCE=none`. Windows are 32 to 4,096
slots. Sidecars refetch `GET /v1/cadence` every minute and as soon as they
see the coordinator restart (a new boot id), so a change is scheduled ahead,
never made on the spot:

1. Pick the switch slot: on a window boundary of the current cadence
   (`from_slot + k * window`) and at least 1,500 slots past the tip (5
   minutes at 200 ms slots), which leaves every sidecar several refetches
   to learn it besides the one the restart triggers. With `CADENCE=64@0`
   and the tip from `solana slot -u <rpc>`:
   `echo $(( (TIP + 1500 + 63) / 64 * 64 ))`.
2. Set `NEXT_CADENCE=<new window>@<that slot>` in the network's env file,
   merge to master and run the coordinator workflow with the running version.
   The coordinator refuses to start on a change less than 1,500 slots ahead
   (one already past is fine), and logs the cadence it serves. Check it:
   `curl https://<host>/v1/cadence`.
3. Once the tip is at least 1,000 slots past the switch, make it the
   cadence: `CADENCE=<new window>@<that slot>`, `NEXT_CADENCE=none`, and
   deploy again. The schedule ahead stays the same, but slots before the
   switch are then judged on the new window's grid: sooner, sidecars
   re-posting old-schedule checkpoints to the restarted coordinator (up to
   448 slots back) would be refused as `NotACheckpoint`.

A sidecar too old to read `/v1/cadence` signs every 64 slots from 0; on any
other cadence most of its posts are refused as `NotACheckpoint`.

## Then: a sidecar on a devnet validator

Install it as in the main README ("Install and run"), with
`coordinator = "https://devnet.afterglow.blueshift.gg"`. The vote
account must have a BLS key and be in the epoch's stake set.

```sh
curl https://devnet.afterglow.blueshift.gg/api/v1/validators   # the registered key
curl -N https://devnet.afterglow.blueshift.gg/api/v1/stream    # live
curl -s http://127.0.0.1:9464/metrics                          # on the validator: this one sidecar
```

The stream has an event for each checkpoint the validator signs (one per 64
slots) with `signers`, `signed_stake` and `total_stake`. It does not name the
signers; while one validator signs, `signers: 1` is that one.

**Below 60% of stake nothing finalizes.** No finalization transactions are
sent, `/v1/checkpoints` stays empty and `last_signed_slot` stays `null`: both
come from finalized checkpoints. The alert `AfterglowNotFinalizing` would fire
all the time, so leave it out for such a network.

## Adding a network

Add `k8s/networks/<network>.env`, add the name to `options` in `coordinator.yml`
and `api.yml`, and repeat "Once per network". For mainnet, add required
reviewers to both environments.

Before mainnet, also: per-IP rate limits see the ingress, not the sidecar (they
share one bucket behind Cloudflare and Traefik), and CI does not yet test a new
coordinator against the last released sidecar and API.
