#!/usr/bin/env bash
# Build afterglow-fd-tap against a Firedancer checkout.
#
#   firedancer-tap/build.sh <firedancer checkout> [make args...]
#
# The checkout must be at the exact commit the validator runs: the tap
# reads the validator's shared memory with the struct layouts it was
# compiled with, and refuses to attach to a validator of another commit
# or topology layout. Builds with the checkout's own toolchain (run its
# ./deps.sh first, as for the validator) and prints the binary's path.
# The only change to the checkout is the added src/app/afterglow-fd-tap/.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
fd=${1:?usage: build.sh <firedancer checkout> [make args...]}
shift
fd=$(cd "$fd" && pwd)
[ -f "$fd/src/app/firedancer/main.c" ] || { echo "$fd is not a Firedancer checkout" >&2; exit 1; }
mkdir -p "$fd/src/app/afterglow-fd-tap"
cp "$here/tap.c" "$here/tap_mcache_head.h" "$here/Local.mk" "$fd/src/app/afterglow-fd-tap/"
cd "$fd"
make -j"$(nproc)" afterglow-fd-tap "$@" >&2
bin=$(ls -t build/*/*/*/bin/afterglow-fd-tap | head -1)
echo "$fd/$bin"
