#!/usr/bin/env bash
# Mixed Agave + Firedancer cluster for the Afterglow sidecar's `firedancer`
# adapter, on a shared x86 Linux host (run as root). Spec Part 10's gate.
#
#   scripts/fd/cluster.sh <step>     steps, in order:
#
#   prep       record the host (<work>/before), raise hugepages and the two
#              socket buffer sysctls with `configure init hugetlbfs sysctl`,
#              let `nobody` (Firedancer's user) traverse /root
#   up         Agave 4.4.1 `solana-test-validator --alpenglow` (the
#              bootstrap, with both programs), then a Firedancer validator
#              that joins it over gossip from its snapshot; retried until the
#              test validator lists it in gossip and it roots
#   stake      Firedancer's BLS vote account (node = authorized voter = its
#              identity) and 900,000 SOL of stake: about 47% once active, so
#              60% needs both validators. Firedancer 26.12.2 computes another
#              bank hash than Agave 4.4.1 for the block holding the vote
#              program's `InitializeAccountV2` and halts ("HARD FORK
#              DETECTED"), so this step then restarts it from a snapshot
#              taken after that block (`fdrestart` does only the restart)
#   afterglow  epoch-stakes crank and coordinator on the test validator's
#              RPC, Falcon keys registered for both votes, and a sidecar
#              each: `client = "agave"` on the test validator's RPC, and
#              `client = "firedancer"` on afterglow-fd-tap alone (no RPC)
#   watch N    until N consecutive checkpoints are `finalized` on
#              /v1/checkpoints/{slot} with Firedancer's vote among the
#              signers and needed for 60%
#   restart    restart Firedancer's sidecar: no double sign, new baseline
#   tapkill    kill its tap: the session ends, a new tap, nothing wrongly
#              signed
#   down       stop everything this script started (by pid), undo prep,
#              record <work>/after and diff it against <work>/before
#
# Environment: WORK (default /root/afterglow-fd), AGAVE_BIN (solana 4.4.1
# bin dir), FD_DIR (Firedancer checkout at afdbf90, built: firedancer-dev
# and afterglow-fd-tap), AFTERGLOW (this repo, release builds of the
# sidecar, coordinator and the e2e example), STAKES (epoch-stakes-program
# @ a14dd59, built). Ports: 28xxx for the test validator, coordinator and
# sidecars; Firedancer's are in fd-join.toml (17999-19007), all on
# 127.0.0.1. Firedancer uses the socket provider on lo: no XDP, no ethtool.
set -euo pipefail
WORK=${WORK:-/root/afterglow-fd}
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
AGAVE_BIN=${AGAVE_BIN:-/root/.local/share/solana/install/releases/4.4.1/solana-release/bin}
FD_DIR=${FD_DIR:-$WORK/firedancer}
AFTERGLOW=${AFTERGLOW:-$WORK/afterglow}
STAKES=${STAKES:-$WORK/epoch-stakes-program}
C=$WORK/cluster
FD=$(ls "$FD_DIR"/build/native/*/*/bin/firedancer-dev | head -1)
TAP=$(ls "$FD_DIR"/build/native/*/*/bin/afterglow-fd-tap | head -1)
BIN=$AFTERGLOW/target/release
RPC=http://127.0.0.1:28899
COORD=http://127.0.0.1:28180
FDM=127.0.0.1:17999
LOGS=$WORK/logs/cluster
CFG=$C/fd-join.toml
mkdir -p "$C" "$LOGS/fd"
log() { echo "[$(date +%T)] $*"; }
sol() { "$AGAVE_BIN/solana" -u "$RPC" "$@"; }
fdm() { curl -s "http://$FDM/metrics" | awk -v k="$1" '$1 ~ "^"k"[{ ]" {print $2; exit}'; }
start() { # <name> <cmd...>: setsid, log to $LOGS/<name>.log, pid in $C/<name>.pid
  local n=$1; shift
  setsid nohup "$@" >"$LOGS/$n.log" 2>&1 </dev/null &
  echo $! >"$C/$n.pid"
}
stop() { # <name>: TERM the process group, KILL after 30 s
  local f=$C/$1.pid p
  [ -f "$f" ] || return 0
  p=$(cat "$f"); rm -f "$f"
  kill -0 "$p" 2>/dev/null || return 0
  kill -TERM -- "-$p" 2>/dev/null || kill -TERM "$p"
  for _ in $(seq 30); do kill -0 "$p" 2>/dev/null || return 0; sleep 1; done
  kill -KILL -- "-$p" 2>/dev/null || true
}

record() { # <dir>
  mkdir -p "$1"
  ss -ltn | awk 'NR>1 {print $4}' | sort -u >"$1/tcp.txt"
  ss -lun | awk 'NR>1 {print $4}' | sort -u >"$1/udp.txt"
  for f in /sys/kernel/mm/hugepages/*/nr_hugepages /sys/devices/system/node/node*/hugepages/*/nr_hugepages; do
    echo "$f $(cat "$f")"
  done >"$1/hugepages.txt"
  mount | grep -i huge >"$1/mounts-huge.txt" || true
  for p in net/core/rmem_max net/core/wmem_max vm/max_map_count fs/file-max fs/nr_open; do
    echo "$p $(cat /proc/sys/$p)"
  done >"$1/sysctls.txt"
  getfacl -p /root >"$1/acl.txt" 2>/dev/null
}

render_cfg() {
  sed "s|@WORK@|$C|g; s|@GENESIS@|$1|; s|@ENTRYPOINT@|127.0.0.1:28001|; s|@RPC@|$RPC|" \
    "$HERE/fd-join.toml" >"$CFG"
}

fd_start() {
  rm -rf "$C/fd-run"; mkdir -p "$C/fd-run"
  "$FD" --config "$CFG" configure init snapshots >>"$LOGS/configure.log" 2>&1
  # Firedancer's genesis client asks the entrypoint's IP on port 8899, which
  # on a shared host is someone else's node: give it this cluster's file.
  cp "$C/ledger/genesis.bin" "$C/fd-run/genesis.bin"
  chown -R nobody:nogroup "$C/fd-run" "$C/keys" "$LOGS/fd"
  : >"$LOGS/fd/fd.log"
  start fd "$FD" --config "$CFG" --log-path "$LOGS/fd/fd.log" run
}

fdrestart() { # Firedancer again, from the test validator's newest snapshot
  stop fd
  fd_start
  until [ -n "$(fdm replay_root_slot || true)" ] && [ $(( $(sol slot --commitment finalized) - $(fdm replay_root_slot) )) -lt 20 ]; do
    kill -0 "$(cat "$C/fd.pid")" 2>/dev/null || { echo "firedancer exited" >&2; exit 1; }
    sleep 2
  done
  log "firedancer root $(fdm replay_root_slot)"
}

case "${1:-}" in
prep)
  [ "$(id -u)" = 0 ] || { echo "run as root" >&2; exit 1; }
  for port in 28001 28180 28181 28182 28899 28900 17999 18001 18003 18004 18005 18010 18701 18702 18899 18902 19001 19007; do
    ss -Htuln "sport = :$port" | grep -q . && { echo "port $port is in use" >&2; exit 1; }
  done
  record "$WORK/before"
  render_cfg 11111111111111111111111111111111
  setfacl -m u:nobody:x /root
  "$FD" --config "$CFG" configure init hugetlbfs sysctl >"$LOGS/configure.log" 2>&1
  log "hugepages: $(grep HugePages_Total /proc/meminfo)"
  ;;
up)
  rm -rf "$C/ledger"
  start tv "$AGAVE_BIN/solana-test-validator" --alpenglow --reset --quiet --ledger "$C/ledger" \
    --slots-per-epoch "${SLOTS_PER_EPOCH:-512}" --rpc-port 28899 --faucet-port 28900 --gossip-port 28001 \
    --dynamic-port-range 28010-28100 --bind-address 127.0.0.1 \
    --bpf-program 9N2YhE1G6m2ZVUj7VTeG1NTEsnQZdgq1zp2pa72xggRc "$AFTERGLOW/target/deploy/afterglow_program.so" \
    --bpf-program Stakes3chUwJJn6hX3Ts5oBP9nJCjd6HRRLyFa1mzYH "$STAKES/target/deploy/epoch_stakes_program.so"
  until sol slot >/dev/null 2>&1; do sleep 1; done
  # Firedancer boots from the test validator's full snapshot (every 100
  # slots); started too early, it was not listed in the validator's gossip.
  until [ "$(sol slot)" -gt 300 ]; do sleep 2; done
  GENESIS=$(sol genesis-hash); echo "$GENESIS" >"$C/genesis"
  render_cfg "$GENESIS"
  mkdir -p "$C/keys"
  for k in fd-identity fd-vote; do
    [ -f "$C/keys/$k.json" ] || "$FD" --config "$CFG" keys new "$C/keys/$k.json" >/dev/null 2>&1
  done
  for attempt in 1 2 3; do
    fd_start
    ok=""
    for _ in $(seq 60); do
      sleep 2
      root=$(fdm replay_root_slot || true)
      if sol gossip 2>/dev/null | grep -q "$("$FD" --config "$CFG" keys pubkey "$C/keys/fd-identity.json" 2>/dev/null | tail -1)" \
         && [ -n "$root" ] && [ $(( $(sol slot --commitment finalized) - root )) -lt 20 ]; then ok=1; break; fi
    done
    [ -n "$ok" ] && break
    log "firedancer not following after 120 s (attempt $attempt), restarting it"
    stop fd
  done
  [ -n "$ok" ] || { echo "firedancer never followed the cluster" >&2; exit 1; }
  log "up: genesis $GENESIS, test validator at $(sol slot --commitment finalized), firedancer root $(fdm replay_root_slot)"
  ;;
fdrestart)
  # Firedancer again, from the test validator's newest snapshot.
  fdrestart
  ;;
stake)
  mkdir -p "$C/e2e"
  cp "$C/ledger/faucet-keypair.json" "$C/e2e/local-payer.json"
  "$BIN/examples/e2e" local-validator --rpc "$RPC" --dir "$C/e2e" --identity "$C/keys/fd-identity.json" \
    --vote-keypair "$C/keys/fd-vote.json" --stake-sol 900000 | tee "$LOGS/stake.log"
  # The next full snapshot (every 100 slots) holds the new vote account.
  s=$(sol slot); until [ "$(sol slot)" -gt $((s + 120)) ]; do sleep 2; done
  fdrestart
  ;;
afterglow)
  GENESIS=$(cat "$C/genesis")
  for n in sidecar-fd sidecar-tv stream coordinator crank; do stop "$n"; done
  start crank "$STAKES/target/release/epoch-stakes-crank" --url "$RPC" --keypair "$C/e2e/local-payer.json" --watch 3
  "$AGAVE_BIN/solana-keygen" new --no-bip39-passphrase -s --force -o "$C/coordinator-payer.json" >/dev/null
  sol airdrop 1000 "$C/coordinator-payer.json" >/dev/null
  cat >"$C/coordinator.toml" <<EOF
rpc = "$RPC"
bind = "127.0.0.1:28180"
genesis_hash = "$GENESIS"
payer = "$C/coordinator-payer.json"
priority_fee = 0
EOF
  RUST_LOG=info start coordinator "$BIN/afterglow-coordinator" --config "$C/coordinator.toml"
  until curl -sf "$COORD/health" >/dev/null; do sleep 1; done
  start stream curl -sN "$COORD/v1/stream"
  FD_VOTE=$("$AGAVE_BIN/solana-keygen" pubkey "$C/keys/fd-vote.json")
  TV_VOTE=$("$AGAVE_BIN/solana-keygen" pubkey "$C/ledger/vote-account-keypair.json")
  echo "fd $FD_VOTE" >"$C/votes"; echo "tv $TV_VOTE" >>"$C/votes"
  # The test validator's authorized voter is its vote account keypair.
  for v in "fd $FD_VOTE $C/keys/fd-identity.json" "tv $TV_VOTE $C/ledger/vote-account-keypair.json"; do
    set -- $v
    [ -f "$C/$1.falcon" ] || "$BIN/afterglow-sidecar" keygen --out "$C/$1.falcon" >/dev/null
    [ -f "$C/$1.registered" ] && continue
    deadline=$((SECONDS + 1800))
    until "$BIN/afterglow-sidecar" register --voter "$3" --vote "$2" --falcon "$C/$1.falcon" \
            --coordinator "$COORD" >>"$LOGS/register-$1.log" 2>&1; do
      [ "$SECONDS" -lt "$deadline" ] || { echo "registering $1 timed out" >&2; exit 1; }
      sleep 5
    done
    touch "$C/$1.registered"
    log "registered $1 ($2)"
  done
  cat >"$C/sidecar-tv.toml" <<EOF
coordinator = "$COORD"
vote = "$TV_VOTE"
falcon_key = "$C/tv.falcon"
genesis_hash = "$GENESIS"
rpc = "$RPC"
metrics_bind = "127.0.0.1:28182"
EOF
  # Firedancer's sidecar: the tap only. No `rpc`, so nothing is read from
  # Firedancer's RPC (or any RPC) for checkpoints.
  cat >"$C/sidecar-fd.toml" <<EOF
coordinator = "$COORD"
vote = "$FD_VOTE"
falcon_key = "$C/fd.falcon"
genesis_hash = "$GENESIS"
client = "firedancer"
fd_tap_path = "$TAP"
fd_config_path = "$CFG"
metrics_bind = "127.0.0.1:28181"
EOF
  RUST_LOG=info start sidecar-tv "$BIN/afterglow-sidecar" run --config "$C/sidecar-tv.toml"
  RUST_LOG=info start sidecar-fd "$BIN/afterglow-sidecar" run --config "$C/sidecar-fd.toml"
  log "afterglow: coordinator $COORD, sidecars up"
  ;;
watch)
  python3 "$HERE/watch.py" "$COORD" "$(awk '$1=="fd"{print $2}' "$C/votes")" "${2:-3}" "${3:-1800}"
  ;;
restart)
  before=$(curl -s http://127.0.0.1:28181/metrics | awk '/^afterglow_sidecar_windows_signed /{print $2}')
  mark=$(cat "$C"/*.slot 2>/dev/null | tr '\n' ' ')
  log "restarting firedancer's sidecar (signed $before, slot marks: $mark)"
  stop sidecar-fd
  mv "$LOGS/sidecar-fd.log" "$LOGS/sidecar-fd-1.log"
  RUST_LOG=info start sidecar-fd "$BIN/afterglow-sidecar" run --config "$C/sidecar-fd.toml"
  ;;
tapkill)
  p=$(pgrep -f "^$TAP --config $CFG tap" | head -1)
  [ -n "$p" ] || { echo "no tap running" >&2; exit 1; }
  log "killing tap $p"
  kill -KILL "$p"
  ;;
down)
  for n in sidecar-fd sidecar-tv stream coordinator crank fd tv; do stop "$n"; done
  "$FD" --config "$CFG" configure fini hugetlbfs sysctl >>"$LOGS/configure.log" 2>&1 || true
  while read -r f n; do echo "$n" >"$f"; done <"$WORK/before/hugepages.txt"
  while read -r p v; do [ "$(cat /proc/sys/$p)" = "$v" ] || echo "$v" >/proc/sys/$p; done <"$WORK/before/sysctls.txt"
  setfacl -b /root
  mv /tmp/fd-*_nobody_* /tmp/fd-*_root_* "$LOGS/fd/" 2>/dev/null || true
  rm -rf "$C/fd-run" "$C/ledger"
  record "$WORK/after"
  st=0
  for f in tcp udp hugepages mounts-huge sysctls acl; do
    if diff -q "$WORK/before/$f.txt" "$WORK/after/$f.txt" >/dev/null; then echo "  $f: same"
    else echo "  $f: DIFFERS"; diff "$WORK/before/$f.txt" "$WORK/after/$f.txt" || true; st=1; fi
  done
  exit $st
  ;;
*) sed -n '2,40p' "$0"; exit 1 ;;
esac
