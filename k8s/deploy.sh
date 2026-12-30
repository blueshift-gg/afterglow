#!/usr/bin/env bash
# Deploys one service to one network and waits for its /health. Touches only
# the namespace afterglow-<service>-<network>.
#
#   k8s/deploy.sh <coordinator|api> <network> <image>
#   k8s/deploy.sh --render <coordinator|api> <network> <image>   # print, apply nothing
#
# Secrets come from the environment:
#   coordinator: RPC_URL, PAYER_KEYPAIR (the keypair file's JSON byte array)
#   api:         RPC_URL, DATABASE_URL, WS_URL (optional)
set -euo pipefail
umask 077

render_only=
if [ "${1:-}" = --render ]; then render_only=1; shift; fi
[ $# = 3 ] || { sed -n '2,10p' "$0" >&2; exit 2; }
service=$1 network=$2
export IMAGE=$3
case $service in coordinator | api) ;; *) echo "unknown service: $service" >&2; exit 2 ;; esac
dir=$(cd "$(dirname "$0")" && pwd)
[ -f "$dir/networks/$network.env" ] || { echo "no k8s/networks/$network.env" >&2; exit 2; }

need() {
  local v
  for v in "$@"; do
    [ -n "${!v:-}" ] || { echo "$v is not set for $service on $network" >&2; exit 1; }
  done
}

set -a
# shellcheck disable=SC1090
. "$dir/networks/$network.env"
set +a
need GENESIS_HASH COORDINATOR_HOST API_HOST PRIORITY_FEE LOW_BALANCE_LAMPORTS INDEX_FROM_SLOT

case $service in
  coordinator) export HOST=$COORDINATOR_HOST ;;
  api) export HOST=$API_HOST ;;
esac
export BASE_PATH="/$network"
export COORDINATOR_URL="http://afterglow-coordinator.afterglow-coordinator-$network.svc.cluster.local"

render() {
  # Only these: anything else that looks like $X stays as written.
  # shellcheck disable=SC2016
  envsubst '${IMAGE} ${HOST} ${SECRETS_SHA} ${COORDINATOR_URL} ${BASE_PATH} ${INDEX_FROM_SLOT}' <"$dir/base/$service.yaml"
}

if [ -n "$render_only" ]; then
  export SECRETS_SHA=render
  render
  exit
fi

tmp=$(mktemp -d)
pf=
cleanup() {
  if [ -n "$pf" ]; then
    kill "$pf" 2>/dev/null || true
    wait "$pf" 2>/dev/null || true
  fi
  rm -rf "$tmp"
}
trap cleanup EXIT
mkdir "$tmp/secret"

# Files, not arguments: secrets stay out of the process list.
case $service in
  coordinator)
    need RPC_URL PAYER_KEYPAIR
    case $RPC_URL in *\'* | *$'\n'*) echo "RPC_URL has a quote or a newline" >&2; exit 1 ;; esac
    cat >"$tmp/secret/coordinator.toml" <<EOF
rpc = '$RPC_URL'
genesis_hash = "$GENESIS_HASH"
payer = "/etc/afterglow/payer.json"
priority_fee = $PRIORITY_FEE
low_balance_lamports = $LOW_BALANCE_LAMPORTS
EOF
    printf '%s' "$PAYER_KEYPAIR" >"$tmp/secret/payer.json"
    ;;
  api)
    need RPC_URL DATABASE_URL
    # An index in memory is for development: never here.
    [ "$DATABASE_URL" != memory ] || { echo "DATABASE_URL=memory" >&2; exit 1; }
    printf '%s' "$RPC_URL" >"$tmp/secret/rpc-url"
    printf '%s' "${WS_URL:-}" >"$tmp/secret/ws-url"
    printf '%s' "$DATABASE_URL" >"$tmp/secret/database-url"
    ;;
esac

namespace="afterglow-$service-$network"
app="afterglow-$service"
k() { kubectl -n "$namespace" "$@"; }

k create secret generic "$app" --from-file="$tmp/secret" --dry-run=client -o yaml >"$tmp/secret.yaml"
SECRETS_SHA=$(openssl dgst -sha256 -r "$tmp/secret.yaml" | cut -c1-16)
export SECRETS_SHA
k apply -f "$tmp/secret.yaml"
render | k apply -f -
if ! k rollout status "deployment/$app" --timeout=6m; then
  k get pods >&2 || true
  k logs "deployment/$app" --tail=50 >&2 || true
  exit 1
fi

# A running pod is not a working service: wait for the pod's own /health.
code='' body='' port=''
for _ in $(seq 60); do
  if [ -z "$pf" ] || ! kill -0 "$pf" 2>/dev/null; then
    # kubectl itself, not k: $! must be the process to stop. It picks a free
    # port, so this can never read another service's /health.
    : >"$tmp/pf.log"
    kubectl -n "$namespace" port-forward "deployment/$app" :8080 >"$tmp/pf.log" 2>&1 &
    pf=$!
    sleep 3
    port=$(sed -n 's/^Forwarding from 127\.0\.0\.1:\([0-9]*\) .*/\1/p' "$tmp/pf.log")
  fi
  if [ -z "$port" ]; then
    kill "$pf" 2>/dev/null || true
    pf=
    sleep 2
    continue
  fi
  code=$(curl -s -m 10 -o "$tmp/health" -w '%{http_code}' "http://127.0.0.1:$port/health" || true)
  body=$(cat "$tmp/health" 2>/dev/null || true)
  if [ "$code" = 200 ]; then
    echo "$app on $network is healthy: $body"
    exit 0
  fi
  sleep 5
done
echo "$app on $network runs, but /health is not green after 5 minutes: $code $body" >&2
cat "$tmp/pf.log" >&2
k logs "deployment/$app" --tail=50 >&2 || true
exit 1
