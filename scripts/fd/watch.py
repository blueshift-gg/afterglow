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
  - without Firedancer the rest is under 60%: the activated stake of every
    other vote account (on the test validator's RPC) is below 60% of the
    checkpoint's total_stake. The other stake is the bootstrap's, which
    only grows by rewards, so this holds even if the RPC's epoch is one
    ahead of the coordinator's stake set at an epoch boundary (Firedancer's
    own stake there can be an epoch apart and is only printed).
The count resets on a window that fails any of these.
"""
import glob, json, os, re, sys, time, urllib.request

coord, fd_vote, need, timeout = sys.argv[1], sys.argv[2], int(sys.argv[3]), int(sys.argv[4])
RPC = "http://127.0.0.1:28899"
WORK = os.environ.get("WORK", "/root/afterglow-fd")
LOGS = os.path.join(WORK, "logs", "cluster")
# The running sidecar's log, and those of earlier runs (cluster.sh restart
# renames the old one to sidecar-fd-1.log).
LOG_GLOB = os.path.join(LOGS, "sidecar-fd*.log")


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
    out = set()
    for path in glob.glob(LOG_GLOB):
        text = re.sub(r"\x1b\[[0-9;]*m", "", open(path, errors="replace").read())
        out |= {int(s) for s in re.findall(r"signed checkpoint slot=(\d+)", text)}
    return out


def stakes():
    """(Firedancer's activated stake, everyone else's)."""
    va = rpc("getVoteAccounts", [])
    fd = other = 0
    for v in va["current"] + va["delinquent"]:
        if v["votePubkey"] == fd_vote:
            fd += v["activatedStake"]
        else:
            other += v["activatedStake"]
    return fd, other


STREAM = os.path.join(LOGS, "stream.log")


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
        fds, other = stakes()
        total = cp["total_stake"] if cp else 1
        required = other * 10_000 < 6_000 * total
        signed = slot in fd_signed()
        ok = bool(cp) and cp["state"] == "finalized" and signed and cp["signers"] == 2 and required
        # Consecutive windows: each checkpoint in the window after the last.
        if ok and run and slot // 64 != run[-1] // 64 + 1:
            run = []
        run = run + [slot] if ok else []
        print(f"{time.strftime('%T')} slot {slot}: {cp and cp['state']}, signers {cp and cp['signers']}, "
              f"firedancer signed {signed}, others {other / total:.1%} / firedancer {fds / total:.1%} of {total / 1e9:,.0f} SOL "
              f"-> {'needed' if required else 'not needed'}; consecutive {len(run)}", flush=True)
        if len(run) >= need:
            print(f"PASS: {need} consecutive finalized checkpoints needing Firedancer: {run}")
            for s in run:
                print(json.dumps(get(f"{coord}/v1/checkpoints/{s}")))
            sys.exit(0)
    time.sleep(3)
print("FAIL: timed out")
sys.exit(1)
