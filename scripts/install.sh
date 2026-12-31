#!/usr/bin/env bash
# Install an Afterglow sidecar as a systemd service, on Linux, as root.
#
#   scripts/install.sh agave      [--user U] [--prefix P] [--unit-name N] [--dry-run]
#   scripts/install.sh firedancer --fd-src DIR [--user U] [--prefix P] [--unit-name N] [--dry-run]
#
# Idempotent: run it again to upgrade. It
#   1. builds the release binary (as the user who ran sudo, if any) and
#      installs it to <P>/usr/local/bin;
#   2. firedancer: builds afterglow-fd-tap against the Firedancer checkout
#      --fd-src (at the validator's exact commit) and installs it root-owned,
#      0755, to <P>/usr/local/libexec/afterglow/ (kept if --fd-src is not
#      given and a tap is already there);
#   3. agave: creates the `afterglow` system user (or --user); firedancer:
#      uses the validator's user (--user, or the `user` of the Firedancer
#      config the sidecar config names), never root. On a rerun the default
#      is the installed unit's User=;
#   4. creates <P>/etc/afterglow (root:<group>, 0750) and <P>/var/lib/afterglow
#      (<user>, 0700: the key, slot record, kept posts and lock);
#   5. installs the example config as <P>/etc/afterglow/<client>.toml unless
#      one exists (never overwritten);
#   6. installs the systemd unit as <P>/etc/systemd/system/<N>.service (N:
#      afterglow-<client>) unless one exists (never overwritten, so edits
#      survive an upgrade), and verifies it with systemd-analyze if present;
#   7. runs `check` as the service user, in the unit's sandbox (failures are
#      expected until the config is edited and the key registered; skipped
#      while the service runs, since it holds the lock);
#   8. prints the next steps. It never starts, restarts or enables the service.
#
# --prefix installs the whole tree (binaries, config, state, unit) under P,
# for a throwaway install: the unit then runs the tap from
# <P>/usr/local/libexec/afterglow (the hidden --tap-path flag), and with P
# under /home or /root it gets ProtectHome=read-only. P cannot be under /tmp
# or /var/tmp, which PrivateTmp= hides from the service. Such a unit is not
# where systemd looks; `systemctl link` it to try it.
# --dry-run prints every action and the files it would write, and changes
# nothing; it runs anywhere (macOS too) and needs no root.
set -euo pipefail

ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
usage() { sed -n '2,6p' "$0" | sed 's/^# \{0,1\}//' >&2; exit 2; }

CLIENT=${1:-}
case "$CLIENT" in agave|firedancer) shift ;; *) usage ;; esac
FD_SRC="" SVC_USER="" PREFIX="" UNIT_NAME="" DRY=0
while [ $# -gt 0 ]; do
  case "$1" in
    --fd-src) FD_SRC=${2:?--fd-src needs a directory}; shift 2 ;;
    --user) SVC_USER=${2:?--user needs a name}; shift 2 ;;
    --prefix) PREFIX=${2:?--prefix needs a directory}; shift 2 ;;
    --unit-name) UNIT_NAME=${2:?--unit-name needs a name}; shift 2 ;;
    --dry-run) DRY=1; shift ;;
    -h|--help) usage ;;
    *) echo "install.sh: unknown argument $1" >&2; usage ;;
  esac
done
[ "$CLIENT" = agave ] && [ -n "$FD_SRC" ] && { echo "install.sh: --fd-src is for firedancer" >&2; exit 2; }
PREFIX=${PREFIX%/}
case "$PREFIX" in ""|/*) ;; *) echo "install.sh: --prefix must be absolute" >&2; exit 2 ;; esac
UNIT_NAME=${UNIT_NAME:-afterglow-$CLIENT}
UNIT_NAME=${UNIT_NAME%.service}
# These go into the config and the unit as they are.
for v in "$PREFIX" "$UNIT_NAME" "$SVC_USER"; do
  case "$v" in *[!A-Za-z0-9._/-]*) echo "install.sh: $v: only letters, digits and . _ / - are allowed" >&2; exit 2 ;; esac
done
case "$PREFIX/" in /tmp/*|/var/tmp/*) echo "install.sh: --prefix cannot be under /tmp or /var/tmp (the unit has PrivateTmp=yes)" >&2; exit 2 ;; esac

BIN=afterglow-$CLIENT
BIN_DIR=$PREFIX/usr/local/bin
LIBEXEC=$PREFIX/usr/local/libexec/afterglow
TAP=$LIBEXEC/afterglow-fd-tap
ETC=$PREFIX/etc/afterglow
STATE=$PREFIX/var/lib/afterglow
CONFIG=$ETC/$CLIENT.toml
UNIT_DIR=$PREFIX/etc/systemd/system
UNIT=$UNIT_DIR/$UNIT_NAME.service
# Given to cargo explicitly: the build may run as another user, whose own
# CARGO_TARGET_DIR or cargo config would put the binary somewhere else.
TARGET=${CARGO_TARGET_DIR:-$ROOT/target}
case "$TARGET" in /*) ;; *) TARGET=$PWD/$TARGET ;; esac

die() { echo "install.sh: $*" >&2; exit 1; }
say() { echo "==> $*"; }
# Print a command, then run it unless --dry-run.
run() {
  printf '+'; printf ' %q' "$@"; printf '\n'
  [ "$DRY" = 1 ] || "$@"
}
# As the user who ran sudo (builds stay theirs, with their toolchain), else as is.
as_builder() {
  if [ -n "${SUDO_USER:-}" ] && [ "$SUDO_USER" != root ]; then
    run sudo -u "$SUDO_USER" -i -- bash -c "cd $(printf %q "$ROOT") && $(printf '%q ' "$@")"
  else
    run "$@"
  fi
}
# write <dest> <owner> <group> <mode>: stdin to <dest>, atomically.
write() {
  local body tmp
  body=$(cat)
  printf '+ write %s (%s:%s %s)\n' "$1" "$2" "$3" "$4"
  if [ "$DRY" = 1 ]; then
    printf '%s\n' "$body" | sed 's/^/    | /'
    return
  fi
  tmp=$(mktemp)
  printf '%s\n' "$body" >"$tmp"
  install -o "$2" -g "$3" -m "$4" "$tmp" "$1"
  rm -f "$tmp"
}
toml_str() { # <file> <key>: a top-level string value (before the first [section])
  sed -n "1,/^[[:space:]]*\[/ s/^[[:space:]]*$2[[:space:]]*=[[:space:]]*\"\([^\"]*\)\".*/\1/p" "$1" | head -1
}

if [ "$DRY" = 0 ]; then
  [ "$(uname -s)" = Linux ] || die "Linux only (try --dry-run to see what it does)"
  [ "$(id -u)" = 0 ] || die "run as root (sudo scripts/install.sh $CLIENT ...)"
  command -v systemctl >/dev/null || die "systemd is required"
fi

# unit_value <key>: the last value the installed unit gives <key>, if any.
unit_value() { if [ -f "$UNIT" ]; then sed -n "s/^$1=//p" "$UNIT" | tail -1; fi; }

# --- The service user.
[ -n "$SVC_USER" ] || SVC_USER=$(unit_value User)
FD_CONFIG=""
if [ "$CLIENT" = firedancer ]; then
  [ -f "$CONFIG" ] && FD_CONFIG=$(toml_str "$CONFIG" fd_config_path)
  if [ -z "$SVC_USER" ] && [ -n "$FD_CONFIG" ] && [ -r "$FD_CONFIG" ]; then
    SVC_USER=$(toml_str "$FD_CONFIG" user)
    [ -n "$SVC_USER" ] && say "the validator's user, from $FD_CONFIG: $SVC_USER"
  fi
  [ -n "$SVC_USER" ] || die "pass --user <the validator's user> (the \`user\` in its Firedancer config)"
else
  SVC_USER=${SVC_USER:-afterglow}
fi
[ "$SVC_USER" != root ] && [ "$SVC_USER" != 0 ] || die "the sidecar never runs as root"
if id "$SVC_USER" >/dev/null 2>&1; then
  [ "$(id -u "$SVC_USER")" != 0 ] || die "the sidecar never runs as root ($SVC_USER is uid 0)"
  SVC_GROUP=$(id -gn "$SVC_USER")
elif [ "$CLIENT" = agave ]; then
  SVC_GROUP=$SVC_USER
else
  [ "$DRY" = 1 ] || die "user $SVC_USER does not exist; the Firedancer sidecar runs as the validator's user"
  SVC_GROUP=$SVC_USER
fi

# Refused before anything is touched: step 4 gives $STATE to $SVC_USER, which
# would lock a sidecar running as another user out of its slot record.
if [ -e "$UNIT" ]; then
  UNIT_USER=$(unit_value User)
  [ "$UNIT_USER" = "$SVC_USER" ] || die "$UNIT runs as ${UNIT_USER:-root}, not $SVC_USER: stop the service, edit or delete the unit, and give $STATE to $SVC_USER"
fi
if [ -d "$STATE" ]; then
  STATE_USER=$(stat -c %U "$STATE" 2>/dev/null || stat -f %Su "$STATE")
  case "$STATE_USER" in
    "$SVC_USER"|root) ;;
    *) die "$STATE belongs to $STATE_USER, not $SVC_USER (the other client's sidecar?): stop and disable that service, then chown -R $SVC_USER $STATE" ;;
  esac
fi

say "afterglow-$CLIENT as $SVC_USER:$SVC_GROUP, prefix ${PREFIX:-/}, unit $UNIT_NAME"
[ "$DRY" = 1 ] && say "dry run: nothing is changed"

# --- 1. The binary.
say "building $BIN (release)"
# Removed first: if the builder's cargo config sends the output elsewhere, the
# install below fails instead of installing an old build.
as_builder rm -f "$TARGET/release/$BIN"
as_builder cargo build --release --locked --manifest-path "$ROOT/Cargo.toml" --target-dir "$TARGET" -p "$BIN"
run install -d -m 0755 "$BIN_DIR"
run install -o root -g root -m 0755 "$TARGET/release/$BIN" "$BIN_DIR/$BIN"

# --- 2. The tap.
if [ "$CLIENT" = firedancer ]; then
  if [ -n "$FD_SRC" ]; then
    # Absolute: the build runs from another directory.
    if [ -d "$FD_SRC" ]; then FD_SRC=$(cd "$FD_SRC" && pwd); fi
    say "building afterglow-fd-tap against $FD_SRC (must be the validator's commit)"
    [ "$DRY" = 1 ] || [ -f "$FD_SRC/src/app/firedancer/main.c" ] || die "$FD_SRC is not a Firedancer checkout"
    if [ "$DRY" = 1 ]; then
      as_builder "$ROOT/firedancer-tap/build.sh" "$FD_SRC"
      built="<the tap build.sh printed>"
    elif [ -n "${SUDO_USER:-}" ] && [ "$SUDO_USER" != root ]; then
      built=$(as_builder "$ROOT/firedancer-tap/build.sh" "$FD_SRC" | tail -1)
    else
      built=$(run "$ROOT/firedancer-tap/build.sh" "$FD_SRC" | tail -1)
    fi
    run install -d -o root -g root -m 0755 "$LIBEXEC"
    run install -o root -g root -m 0755 "$built" "$TAP"
  elif [ -e "$TAP" ]; then
    say "keeping the installed tap $TAP (give --fd-src to rebuild it, e.g. after a Firedancer upgrade)"
  else
    die "--fd-src <Firedancer checkout at the validator's commit> is needed to build the tap"
  fi
fi

# --- 3. The user (agave only: Firedancer's is the validator's, which exists).
if [ "$CLIENT" = firedancer ]; then
  id "$SVC_USER" >/dev/null 2>&1 || say "dry run: user $SVC_USER does not exist here; a real install stops"
elif ! id "$SVC_USER" >/dev/null 2>&1; then
  say "creating system user $SVC_USER"
  run useradd --system --user-group --no-create-home --home-dir "$STATE" \
    --shell /usr/sbin/nologin "$SVC_USER"
fi

# --- 4. Directories.
run install -d -o root -g "$SVC_GROUP" -m 0750 "$ETC"
run install -d -o "$SVC_USER" -g "$SVC_GROUP" -m 0700 "$STATE"

# --- 5. The config, never overwritten.
if [ -e "$CONFIG" ]; then
  say "keeping $CONFIG"
else
  sed "s|/var/lib/afterglow/|$STATE/|g; s|sudo -u afterglow afterglow-agave|sudo -u $SVC_USER $BIN_DIR/$BIN|; s|sudo -u <validator user> afterglow-firedancer|sudo -u $SVC_USER $BIN_DIR/$BIN|" \
    "$ROOT/packaging/config/$CLIENT.toml.example" | write "$CONFIG" root "$SVC_GROUP" 0640
fi

# --- 6. The unit.
TAP_FLAG=""
[ "$CLIENT" = firedancer ] && [ -n "$PREFIX" ] && TAP_FLAG=" --tap-path $TAP"
# The firedancer unit always has ProtectHome=read-only: Firedancer keeps its
# ledger, with the genesis.bin the tap reads, under /home by default.
PROTECT_HOME=$(sed -n 's/^ProtectHome=//p' "$ROOT/packaging/systemd/afterglow-$CLIENT.service")
case "$PREFIX" in /home/*|/root|/root/*)
  PROTECT_HOME=read-only
  say "ProtectHome=read-only: the prefix is under /home or /root" ;;
esac
if [ -e "$UNIT" ]; then
  say "keeping $UNIT (delete it first to install the packaged one)"
  PROTECT_HOME=$(unit_value ProtectHome)
  WRITABLE=$(unit_value ReadWritePaths)
else
  WRITABLE=$STATE
  run install -d -o root -g root -m 0755 "$UNIT_DIR"
  sed -e "s|^User=.*|User=$SVC_USER|; s|^Group=.*|Group=$SVC_GROUP|" \
      -e "s|^ExecStart=.*|ExecStart=$BIN_DIR/$BIN run --config $CONFIG$TAP_FLAG|" \
      -e "s|^ReadWritePaths=.*|ReadWritePaths=$STATE|; s|^ProtectHome=.*|ProtectHome=$PROTECT_HOME|" \
      -e "s|^SyslogIdentifier=.*|SyslogIdentifier=$UNIT_NAME|" \
      "$ROOT/packaging/systemd/afterglow-$CLIENT.service" | write "$UNIT" root root 0644
fi
if command -v systemd-analyze >/dev/null; then
  run systemd-analyze verify "$UNIT"
fi
[ -z "$PREFIX" ] && run systemctl daemon-reload

# --- 7. Check, as the service user and in the unit's sandbox: a path the
# service could not read must fail here, not after it is started.
CHECK=("$BIN_DIR/$BIN" check --config "$CONFIG")
[ -n "$TAP_FLAG" ] && CHECK+=(--tap-path "$TAP")
SANDBOXED=(systemd-run --quiet --wait --pipe --collect
  -p "User=$SVC_USER" -p "Group=$SVC_GROUP" -p NoNewPrivileges=yes -p PrivateTmp=yes
  -p ProtectSystem=strict -p "ProtectHome=${PROTECT_HOME:-no}" -p "ReadWritePaths=$WRITABLE"
  -- "${CHECK[@]}")
RUNNING=0
if [ "$DRY" = 0 ] && systemctl is-active --quiet "$UNIT_NAME"; then RUNNING=1; fi
if [ "$RUNNING" = 1 ]; then
  say "$UNIT_NAME is running the old binary: systemctl restart $UNIT_NAME"
  say "check skipped: it needs the lock the service holds (stop the service to run it)"
  exit 0
fi
say "check (as $SVC_USER, in the unit's sandbox)"
if [ "$DRY" = 1 ]; then
  run "${SANDBOXED[@]}"
elif "${SANDBOXED[@]}"; then
  say "check passed"
else
  say "check failed: expected until the config is edited and the key made and registered (below)"
fi

# --- 8. What is left to do.
cat <<EOF

Next steps:
  1. Edit $CONFIG: coordinator, vote, genesis_hash, $([ "$CLIENT" = agave ] && echo "rpc (your own node)" || echo "fd_config_path (and rpc, optional)").
  2. Make the Falcon key (as $SVC_USER, so the service can lock it):
       sudo -u $SVC_USER $BIN_DIR/$BIN keygen --out $STATE
       (prints the key file, <name>.json; set falcon_key in $CONFIG to it)
  3. Register it, authorized by the vote account's authorized voter (BLS):
       sudo $BIN_DIR/$BIN register --voter <authorized-voter.json> --vote <VOTE> \\
         --falcon $STATE/<name>.json --coordinator <COORDINATOR URL>
  4. Set After= in $UNIT to your validator's unit$([ -z "$PREFIX" ] && echo ", then: systemctl daemon-reload").
  5. sudo -u $SVC_USER ${CHECK[*]}
  6. systemctl enable --now $UNIT_NAME$([ -n "$PREFIX" ] && echo "   (a --prefix unit: systemctl link $UNIT first)")
     journalctl -u $UNIT_NAME -f
EOF
