#!/usr/bin/env bash
# Firedancer RPC check for the Afterglow sidecar, on a shared x86 Linux host
# (run as root). Starts a single-node Firedancer development cluster
# (`firedancer-dev dev`, full client, socket networking on loopback), records
# the answers to the RPC calls the sidecar makes, runs `afterglow-agave run`
# against it, restarts the sidecar once, then puts the host back as it was.
#
# Usage: scripts/fd/run.sh <firedancer-dev> <afterglow-agave> [work-dir]
#
#   work-dir         default /root/afterglow-fd; everything stays under it
#   SIDECAR_SECONDS  first sidecar run, default 150 (its /health goes red
#                    after 120 s of failed rooted checks)
#   RESTART_SECONDS  second sidecar run, default 30
#
# Host changes, all undone on exit (before/after in <work-dir>/before and
# <work-dir>/after):
#   - hugepages: `configure init hugetlbfs` reserves what the topology needs
#     (about 20,000 2 MiB pages for fd.toml) and mounts hugetlbfs under the
#     work dir; on exit `configure fini hugetlbfs` unmounts it, and the page
#     counts are set back to the recorded ones (fini leaves them reserved).
#   - sysctls: `configure init sysctl` raises net.core.rmem_max/wmem_max;
#     fini does not lower them, so the recorded values are written back.
#   - `configure init hugetlbfs` compacts memory and drops the page cache
#     once if the reservation fails at first (no lasting change).
#   - Firedancer refuses to run as root and drops to `nobody`, which needs
#     to traverse the work dir's parents: any parent without o+x gets an
#     ACL entry `u:nobody:x`, and its ACL is restored from the record.
# The other configure stages (ethtool, irq, cpuset, kworkers, hyperthreads,
# ...) are never run, nor is XDP: fd.toml selects the socket provider on lo.
set -euo pipefail
FD=$(realpath "${1:?usage: run.sh <firedancer-dev> <afterglow-agave> [work-dir]}")
SIDECAR=$(realpath "${2:?usage: run.sh <firedancer-dev> <afterglow-agave> [work-dir]}")
WORK=${3:-/root/afterglow-fd}
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SIDECAR_SECONDS=${SIDECAR_SECONDS:-150}
RESTART_SECONDS=${RESTART_SECONDS:-30}
RPC=http://127.0.0.1:18899
METRICS=127.0.0.1:18991
COORDINATOR=http://127.0.0.1:18990 # nothing listens: nothing gets signed
[ "$(id -u)" = 0 ] || { echo "run as root" >&2; exit 1; }
mkdir -p "$WORK"/{fd,logs/fd,fixtures,sc,before,after}
WORK=$(realpath "$WORK")
CFG=$WORK/fd/fd.toml
sed "s|/root/afterglow-fd|$WORK|g" "$HERE/fd.toml" >"$CFG"
chown nobody:nogroup "$WORK/logs/fd"
log() { echo "[$(date +%T)] $*"; }
rpc() { curl -s -m 10 "$RPC" -H 'Content-Type: application/json' \
  -d "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"$1\",\"params\":${2:-[]}}"; }
result() { python3 -c 'import json,sys; print(json.load(sys.stdin)["result"])'; }

for port in 18001 18003 18004 18005 18010 18701 18702 17999 18899 18902 18990 18991 19001 19007; do
  if ss -Htuln "sport = :$port" | grep . >/dev/null; then echo "port $port is in use" >&2; exit 1; fi
done

PARENTS=()
d=$(dirname "$WORK")
while [ "$d" != / ]; do
  [ "$(( 0$(stat -c %a "$d") & 1 ))" = 1 ] || PARENTS+=("$d")
  d=$(dirname "$d")
done

snapshot() { # <dir>
  ss -ltnp >"$1/ss-ltnp.txt"; ss -lunp >"$1/ss-lunp.txt"
  grep -i huge /proc/meminfo >"$1/meminfo-huge.txt"
  for f in /sys/kernel/mm/hugepages/*/nr_hugepages /sys/devices/system/node/node*/hugepages/*/nr_hugepages; do
    echo "$f $(cat "$f")"
  done >"$1/hugepages.txt"
  mount | grep -i huge >"$1/mounts-huge.txt" || true
  for p in vm/max_map_count fs/file-max fs/nr_open net/core/rmem_max net/core/wmem_max \
           net/core/rmem_default net/core/wmem_default kernel/numa_balancing \
           net/ipv4/conf/lo/rp_filter net/ipv4/conf/lo/accept_local \
           net/ipv4/conf/lo/route_localnet net/core/bpf_jit_enable; do
    echo "$p $(cat /proc/sys/$p)"
  done >"$1/sysctls.txt"
  : >"$1/acl.txt"
  for p in "${PARENTS[@]}"; do getfacl -p "$p" >>"$1/acl.txt"; done
}
snapshot "$WORK/before"

FD_PID=""; SC_PID=""
stop() { # <pid>: TERM, then KILL after 30 s; only this process group
  [ -n "$1" ] && kill -0 "$1" 2>/dev/null || return 0
  kill -TERM "$1"
  for _ in $(seq 30); do kill -0 "$1" 2>/dev/null || return 0; sleep 1; done
  kill -KILL -- "-$1" 2>/dev/null || true
}
cleanup() {
  local status=$?
  set +e
  stop "$SC_PID"; stop "$FD_PID"
  "$FD" --config "$CFG" configure fini hugetlbfs sysctl >"$WORK/logs/configure-fini.log" 2>&1
  while read -r f n; do echo "$n" >"$f"; done <"$WORK/before/hugepages.txt"
  while read -r p v; do
    [ "$(cat /proc/sys/$p)" = "$v" ] || echo "$v" >/proc/sys/$p
  done <"$WORK/before/sysctls.txt"
  for p in "${PARENTS[@]}"; do setfacl -b "$p"; done
  [ -s "$WORK/before/acl.txt" ] && setfacl --restore="$WORK/before/acl.txt"
  rm -rf "${WORK:?}/run"
  mv /tmp/fd-*_nobody_* "$WORK/logs/fd/" 2>/dev/null
  snapshot "$WORK/after"
  log "host before/after:"
  for f in ss-ltnp ss-lunp meminfo-huge hugepages mounts-huge sysctls acl; do
    if diff -q "$WORK/before/$f.txt" "$WORK/after/$f.txt" >/dev/null; then echo "  $f: same"
    else echo "  $f: DIFFERS"; diff "$WORK/before/$f.txt" "$WORK/after/$f.txt"; status=1; fi
  done
  exit "$status"
}
trap cleanup EXIT INT TERM

for p in "${PARENTS[@]}"; do setfacl -m u:nobody:x "$p"; done
rm -rf "${WORK:?}/run"
log "configure init hugetlbfs sysctl keys genesis snapshots"
"$FD" --config "$CFG" configure init hugetlbfs sysctl keys >"$WORK/logs/configure-init.log" 2>&1
"$FD" --config "$CFG" keys new "$WORK/run/vote-account.json" >>"$WORK/logs/configure-init.log" 2>&1
"$FD" --config "$CFG" configure init genesis snapshots >>"$WORK/logs/configure-init.log" 2>&1
VOTE=$("$FD" --config "$CFG" keys pubkey "$WORK/run/vote-account.json" 2>/dev/null | tail -1)

log "starting firedancer-dev dev ($("$FD" --version 2>/dev/null | tail -1))"
setsid "$FD" --config "$CFG" --log-path "$WORK/logs/fd/fd.log" dev --no-configure \
  >"$WORK/logs/fd-dev.out" 2>&1 </dev/null &
FD_PID=$!
deadline=$((SECONDS + 300))
until [ "$(rpc getSlot '[{"commitment":"finalized"}]' | result 2>/dev/null || echo 0)" -gt 70 ]; do
  kill -0 "$FD_PID" 2>/dev/null || { echo "firedancer exited" >&2; exit 1; }
  [ "$SECONDS" -lt "$deadline" ] || { echo "no finalized slot past 70 after 300 s" >&2; exit 1; }
  sleep 2
done
GENESIS=$(rpc getGenesisHash | result)
log "finalized past slot 70, genesis $GENESIS, vote $VOTE"

log "RPC probe -> $WORK/fixtures"
probe() { # <name> <method> <params>
  local body="{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"$2\",\"params\":$3}"
  echo "$body" >"$WORK/fixtures/$1.request"
  curl -s -m 10 -o "$WORK/fixtures/$1.body" -D "$WORK/fixtures/$1.headers" -w '%{http_code}' \
    "$RPC" -H 'Content-Type: application/json' -d "$body" >"$WORK/fixtures/$1.status"
  echo "  $1: HTTP $(cat "$WORK/fixtures/$1.status"), $(wc -c <"$WORK/fixtures/$1.body") bytes"
}
F=$(rpc getSlot '[{"commitment":"finalized"}]' | result)
SH='["SysvarS1otHashes111111111111111111111111111",{"commitment":"finalized","encoding":"base64"}]'
probe getAccountInfo-slothashes getAccountInfo "$SH"
probe getBlocks-recent getBlocks "[$((F - 70)),$((F - 1)),{\"commitment\":\"finalized\"}]"
probe getBlocks-from-zero getBlocks "[0,$F,{\"commitment\":\"finalized\"}]"
probe getGenesisHash getGenesisHash '[]'
probe getSlot-finalized getSlot '[{"commitment":"finalized"}]'
probe getFirstAvailableBlock getFirstAvailableBlock '[]'
probe getBlocksWithLimit getBlocksWithLimit "[$((F - 70)),10,{\"commitment\":\"finalized\"}]"
probe getVersion getVersion '[]'

rm -f "$WORK/sc/"*
"$SIDECAR" keygen --out "$WORK/sc/fd.falcon" >/dev/null
cat >"$WORK/sc/fd.toml" <<EOF
coordinator = "$COORDINATOR"
vote = "$VOTE"
falcon_key = "$WORK/sc/fd.falcon"
rpc = "$RPC"
genesis_hash = "$GENESIS"
metrics_bind = "$METRICS"
EOF
sidecar() { # <n> <seconds>
  RUST_LOG=info setsid "$SIDECAR" run --config "$WORK/sc/fd.toml" \
    >"$WORK/logs/sidecar-$1.log" 2>&1 </dev/null &
  SC_PID=$!
  sleep "$2"
  echo "  /health: $(curl -s -w ' [HTTP %{http_code}]' "http://$METRICS/health" | tr '\n' ' ')"
  curl -s "http://$METRICS/metrics" | grep -E '^afterglow_sidecar_(windows_signed|posts_ok|rooted_check_waits|last_root_slot) ' | sed 's/^/  /'
  grep -o 'new session.*baseline.*' "$WORK/logs/sidecar-$1.log" | sed 's/\x1b\[[0-9;]*m//g; s/^/  /'  || true
  echo "  rooted check failures: $(grep -c 'checking the checkpoints are rooted' "$WORK/logs/sidecar-$1.log")," \
       "signed: $(grep -c 'signed checkpoint' "$WORK/logs/sidecar-$1.log" || true)"
  stop "$SC_PID"; SC_PID=""
}
log "sidecar run 1 (${SIDECAR_SECONDS}s)"
sidecar 1 "$SIDECAR_SECONDS"
log "sidecar run 2, after a restart (${RESTART_SECONDS}s)"
sidecar 2 "$RESTART_SECONDS"
ls "$WORK/sc/"*.slot >/dev/null 2>&1 && echo "  slot record: $(cat "$WORK/sc/"*.slot)" || echo "  no slot record: nothing was ever signed"

if [ "$(cat "$WORK/fixtures/getBlocks-recent.status")" != 200 ]; then
  log "RESULT: getBlocks answers HTTP $(cat "$WORK/fixtures/getBlocks-recent.status"); the sidecar's rooted check cannot pass, so it signs nothing"
else
  log "RESULT: getBlocks answers 200; see $WORK/fixtures and the sidecar logs"
fi
