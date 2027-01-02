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

The packages stay private. `namespace.sh` copies the cluster's
`default/ghcr-secret` into each namespace and gives it to the namespace's
`default` service account, which the pods run as, so every release, rollbacks
included, pulls with it. If that token expires or is replaced, copy the new
one again (rerun `namespace.sh` for each namespace with a fresh kubeconfig
path). An `ImagePullBackOff` means this secret is missing or stale.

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

Sidecars sign the checkpoints of the coordinator's cadence: the slots that
are multiples of `CADENCE` in `k8s/networks/<network>.env` (32 to 4,096; 64
on every network now). A skipped multiple has no checkpoint. It is meant to be set once
and changed rarely. To change it, edit `CADENCE`, merge to master and run
the coordinator workflow with the running version. The coordinator logs the
cadence it serves; check it with `curl https://<host>/v1/cadence`.

Sidecars notice the restart (a new boot id) on their next post or probe and
refetch at once, and refetch every minute anyway. In between, posts on the
old modulo, and old checkpoints re-sent to the restarted coordinator, are
refused as `NotACheckpoint` unless they are multiples of the new one: a
change costs about one checkpoint. Going from 64 to a multiple of 64 keeps
every new checkpoint on an old one.

A sidecar too old to read `/v1/cadence` signs every 64 slots, and one from
coordinator 0.2.0 (which served `{window}`, the last block of each window)
cannot read the new answer and keeps its last cadence: their posts are
refused as `NotACheckpoint`. Upgrade sidecars with the coordinator.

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
