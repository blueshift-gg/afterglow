#!/usr/bin/env python3
"""Waits for N consecutive windows' checkpoints `finalized` on the
coordinator's /v1/checkpoints/{slot} with Firedancer's signature among
the signers and needed for 60%.

  watch.py <coordinator> <firedancer vote> <N> <timeout s>

For each checkpoint slot S (one per 64-slot window), it reads
/v1/checkpoints/S and counts S if:
  - state is `finalized`;
  - Firedancer's sidecar logged `signed checkpoint slot=S` (its signature
    was made from the tap and posted; the coordinator has two registered
    votes, so `signers == 2` means both are in);
  - without Firedancer the rest is under 60%: total_stake minus
    Firedancer's stake (its activated stake on the test validator's RPC,
    which the crank publishes as the epoch's set) is below 60% of
    total_stake.
The count resets on a window that fails any of these.
"""
import json, re, sys, time, urllib.request

coord, fd_vote, need, timeout = sys.argv[1], sys.argv[2], int(sys.argv[3]), int(sys.argv[4])
RPC = "http://127.0.0.1:28899"
LOG = "/root/afterglow-fd/logs/cluster/sidecar-fd.log"


def get(url):
    try:
        with urllib.request.urlopen(url, timeout=10) as r:
            return json.load(r)
    except Exception:
        return None


def rpc(method, params):
    body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": params}).encode()
    req = urllib.request.Request(RPC, body, {"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=10) as r:
        return json.load(r)["result"]


def fd_signed():
    text = re.sub(r"\x1b\[[0-9;]*m", "", open(LOG, errors="replace").read())
    return {int(s) for s in re.findall(r"signed checkpoint slot=(\d+)", text)}


def fd_stake():
    for v in rpc("getVoteAccounts", [])["current"]:
        if v["votePubkey"] == fd_vote:
            return v["activatedStake"]
    return 0


STREAM = "/root/afterglow-fd/logs/cluster/stream.log"


def finalized_slots():
    """Slots the coordinator's /v1/stream reported `finalized`, in order."""
    out = []
    for line in open(STREAM, errors="replace"):
        if line.startswith("data:") and '"state":"finalized"' in line:
            out.append(json.loads(line[5:])["slot"])
    return out


deadline = time.time() + timeout
judged, run = set(), []
start = max(finalized_slots(), default=0)  # only checkpoints from now on
while time.time() < deadline:
    for slot in finalized_slots():
        if slot <= start or slot in judged:
            continue
        judged.add(slot)
        cp = get(f"{coord}/v1/checkpoints/{slot}")  # the record of success
        fds = fd_stake()
        total = cp["total_stake"] if cp else 1
        required = (total - fds) * 10_000 < 6_000 * total
        signed = slot in fd_signed()
        ok = bool(cp) and cp["state"] == "finalized" and signed and cp["signers"] == 2 and required
        # Consecutive windows: each checkpoint in the window after the last.
        if ok and run and slot // 64 != run[-1] // 64 + 1:
            run = []
        run = run + [slot] if ok else []
        print(f"{time.strftime('%T')} slot {slot}: {cp and cp['state']}, signers {cp and cp['signers']}, "
              f"firedancer signed {signed}, firedancer stake {fds / total:.1%} of {total / 1e9:,.0f} SOL "
              f"-> {'needed' if required else 'not needed'}; consecutive {len(run)}", flush=True)
        if len(run) >= need:
            print(f"PASS: {need} consecutive finalized checkpoints needing Firedancer: {run}")
            for s in run:
                print(json.dumps(get(f"{coord}/v1/checkpoints/{s}")))
            sys.exit(0)
    time.sleep(3)
print("FAIL: timed out")
sys.exit(1)
