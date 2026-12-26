#!/usr/bin/env bash
# Builds the program for SBF v3 and fails if the build reports a stack frame
# overflow (LLVM's "Stack offset ... exceeded max offset" / "overflows").
set -euo pipefail
root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
log="$(mktemp)"
trap 'rm -f "$log"' EXIT
(cd "$root/program" && cargo build-sbf --arch v3 2>&1) | tee "$log"
status="${PIPESTATUS[0]}"
if [ "$status" -ne 0 ]; then
    echo "check-sbf-frames: cargo build-sbf failed ($status)" >&2
    exit "$status"
fi
if grep -Eq 'overflows|Stack offset|exceeded max offset' "$log"; then
    echo "check-sbf-frames: stack frame overflow reported:" >&2
    grep -E 'overflows|Stack offset|exceeded max offset' "$log" >&2
    exit 1
fi
echo "check-sbf-frames: ok"
