#!/usr/bin/env bash
# Live end-to-end run on a local Alpenglow test validator: one sidecar per
# vote account reading finalized SlotHashes over RPC, the server finalizing
# quorums onchain and publishing each epoch's stake set.
#
# Usage: scripts/e2e-local.sh <work-dir>
#
# Environment:
#   EPOCH_STAKES_DIR  checkout of blueshift-gg/epoch-stakes-program, built with
#                     `cargo build-sbf --manifest-path program/Cargo.toml` (required)
#   PROFILE           cargo build profile (default release)
#   SLOTS_PER_EPOCH   default 128
#   ADVANCES          how many times `GET /v1/latest` must advance (default 3)
#   TIMEOUT           seconds to wait for registration and for the advances
#                     (each, default 900)
#   RPC_PORT          default 18899 (the server listens on RPC_PORT+1181)
#
# Everything (ledger, keypairs, logs, results) stays in <work-dir>. Only the
# processes this script starts are stopped on exit.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
WORK="$(mkdir -p "${1:?usage: e2e-local.sh <work-dir>}" && cd "$1" && pwd)"
: "${EPOCH_STAKES_DIR:?set EPOCH_STAKES_DIR to a built epoch-stakes-program checkout}"
SPE=${SLOTS_PER_EPOCH:-128}
ADVANCES=${ADVANCES:-3}
TIMEOUT=${TIMEOUT:-900}
RPC_PORT=${RPC_PORT:-18899}
RPC=http://127.0.0.1:$RPC_PORT
SERVER_PORT=$((RPC_PORT + 1181))
SERVER=http://127.0.0.1:$SERVER_PORT
LEDGER=$WORK/ledger
KEYS=$WORK/keys
LOGS=$WORK/logs
BIN=$ROOT/target/${PROFILE:-release}
E2E=$BIN/examples/e2e
STAKES_SO=$EPOCH_STAKES_DIR/target/deploy/epoch_stakes_program.so
NAMES="val0 val1 val2 val3 bootstrap"
mkdir -p "$KEYS" "$LOGS"

for f in "$STAKES_SO" "$BIN/afterglow-server" "$BIN/afterglow-sidecar" "$E2E" \
         "$ROOT/target/deploy/afterglow_program.so"; do
  [ -e "$f" ] || { echo "missing $f (build first, see README)" >&2; exit 1; }
done
if curl -s -o /dev/null "$RPC"; then
  echo "port $RPC_PORT is already in use; set RPC_PORT" >&2
  exit 1
fi

PIDS=()
cleanup() {
  local status=$?
  for p in "${PIDS[@]}"; do kill "$p" 2>/dev/null || true; done
  for p in "${PIDS[@]}"; do wait "$p" 2>/dev/null || true; done
  exit "$status"
}
trap cleanup EXIT INT TERM
log() { echo "[$(date +%T)] $*"; }

log "starting solana-test-validator (--alpenglow, $SPE slots per epoch)"
solana-test-validator --alpenglow --reset --quiet --ledger "$LEDGER" --slots-per-epoch "$SPE" \
  --rpc-port "$RPC_PORT" --faucet-port $((RPC_PORT + 2)) --gossip-port $((RPC_PORT + 3)) \
  --dynamic-port-range $((RPC_PORT + 10))-$((RPC_PORT + 60)) \
  --bpf-program 9N2YhE1G6m2ZVUj7VTeG1NTEsnQZdgq1zp2pa72xggRc "$ROOT/target/deploy/afterglow_program.so" \
  --bpf-program Stakes3chUwJJn6hX3Ts5oBP9nJCjd6HRRLyFa1mzYH "$STAKES_SO" >"$LOGS/validator.out" 2>&1 &
PIDS+=($!)
until solana -u "$RPC" slot >/dev/null 2>&1; do
  kill -0 "${PIDS[0]}" 2>/dev/null || { echo "validator exited:" >&2; tail -20 "$LOGS/validator.out" >&2; exit 1; }
  sleep 1
done
GENESIS=$(solana -u "$RPC" genesis-hash)
log "validator up, genesis $GENESIS"

log "creating and staking vote accounts (waits for the stake to activate)"
"$E2E" local-setup --rpc "$RPC" --ledger "$LEDGER" --dir "$KEYS" | tee "$LOGS/setup.log"

solana-keygen new --no-bip39-passphrase -s --force -o "$KEYS/server-payer.json" >/dev/null
solana -u "$RPC" airdrop 1000 "$KEYS/server-payer.json" >/dev/null
SERVER_PAYER=$(solana-keygen pubkey "$KEYS/server-payer.json")
cat >"$WORK/server.toml" <<EOF
payer = "$KEYS/server-payer.json"

[networks.local]
rpc = "$RPC"
bind = "127.0.0.1:$SERVER_PORT"
genesis_hash = "$GENESIS"
EOF
log "starting afterglow-server (payer $SERVER_PAYER)"
RUST_LOG=info,afterglow_server=debug "$BIN/afterglow-server" --config "$WORK/server.toml" >"$LOGS/server.log" 2>&1 &
PIDS+=($!)
deadline=$((SECONDS + TIMEOUT))
until curl -sf "$SERVER/ready" >/dev/null; do
  [ "$SECONDS" -lt "$deadline" ] || { log "the server was not ready after $TIMEOUT s"; tail -5 "$LOGS/server.log" >&2; exit 1; }
  sleep 1
done

# Register through the server. 503/404 until it has published the
# epoch that includes the new stake.
# Commands inside the loop read from /dev/null so they cannot swallow the
# rest of local-votes.txt.
i=0; reg_deadline=$((SECONDS + TIMEOUT))
while read -r name vote voter; do
  "$BIN/afterglow-sidecar" keygen --out "$KEYS/$name.falcon" </dev/null >/dev/null
  until "$BIN/afterglow-sidecar" register --voter "$voter" --vote "$vote" \
          --falcon "$KEYS/$name.falcon" --server "$SERVER" </dev/null >>"$LOGS/register-$name.log" 2>&1; do
    kill -0 "${PIDS[0]}" 2>/dev/null || { echo "validator exited:" >&2; tail -20 "$LOGS/validator.out" >&2; exit 1; }
    [ "$SECONDS" -lt "$reg_deadline" ] || { log "registering $name timed out after $TIMEOUT s"; tail -5 "$LOGS/register-$name.log" >&2; exit 1; }
    sleep 3
  done
  log "registered $name ($vote): $(tail -1 "$LOGS/register-$name.log")"
  cat >"$WORK/sidecar-$name.toml" <<EOF
server = "$SERVER"
vote = "$vote"
falcon_key = "$KEYS/$name.falcon"
rpc = "$RPC"
genesis_hash = "$GENESIS"
metrics_bind = "127.0.0.1:$((SERVER_PORT + 1 + i))"
EOF
  "$BIN/afterglow-sidecar" run --config "$WORK/sidecar-$name.toml" </dev/null >"$LOGS/sidecar-$name.log" 2>&1 &
  PIDS+=($!)
  i=$((i + 1))
done <"$KEYS/local-votes.txt"

log "waiting for GET /v1/latest to advance $ADVANCES times"
last=""; seen=0; deadline=$((SECONDS + TIMEOUT))
: >"$WORK/latest.log"
while [ "$seen" -lt "$ADVANCES" ]; do
  [ "$SECONDS" -lt "$deadline" ] || { log "timed out after $TIMEOUT s"; exit 1; }
  cur=$(curl -s "$SERVER/v1/latest" || true)
  slot=$(printf '%s' "$cur" | python3 -c 'import json,sys
try: print(json.load(sys.stdin).get("slot",""))
except Exception: print("")')
  if [ -n "$slot" ] && [ "$slot" != "$last" ]; then
    [ -n "$last" ] && seen=$((seen + 1))
    log "latest: $cur"
    echo "$(date +%T) $cur" >>"$WORK/latest.log"
    last=$slot
  fi
  sleep 2
done
log "Latest advanced $seen times"
# The windows on both sides of an epoch boundary must both finalize.
python3 - "$WORK/latest.log" "$SPE" <<'PY'
import json, sys
slots = [json.loads(line.split(" ", 1)[1])["slot"] for line in open(sys.argv[1])]
spe = int(sys.argv[2])
crossed = [(a, b) for a, b in zip(slots, slots[1:]) if a and a // spe != b // spe]
print("finalized across epoch boundaries:", crossed)
# With few ADVANCES the run can end before it reaches a boundary.
assert any(b // 64 == a // 64 + 1 for a, b in crossed) or slots[-1] - slots[1] < spe, slots
PY

curl -s "$SERVER/metrics" >"$WORK/server-metrics.txt"
i=0
for n in $NAMES; do
  curl -s "http://127.0.0.1:$((SERVER_PORT + 1 + i))/metrics" >"$WORK/sidecar-$n-metrics.txt" || true
  i=$((i + 1))
done
"$E2E" report --rpc "$RPC" --payer-pubkey "$SERVER_PAYER" --dir "$KEYS" >"$WORK/transactions.md"
log "transactions: $WORK/transactions.md"
grep -E "finalized_total|tx_failures|accepted_total" "$WORK/server-metrics.txt"
