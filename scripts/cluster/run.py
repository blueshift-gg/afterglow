"""Afterglow end-to-end checks on four local Agave validators."""

import base64
import hashlib
import json
import os
import struct
import subprocess as sp
import sys
import tempfile
import threading
import time
from pathlib import Path
from urllib.request import Request, urlopen

if not __debug__:
    sys.exit("Run without -O so that the test assertions are active")
target = Path(__file__).resolve().parents[2] / "target"
profile = os.getenv("PROFILE", "release")
stakes = Path(os.environ["EPOCH_STAKES_DIR"]).resolve() / "target"
crank = stakes / profile / "epoch-stakes-crank"
coordinator = target / profile / "afterglow-coordinator"
sidecar = target / profile / "afterglow-sidecar"
cluster = Path(sys.argv[1]).resolve()
work = Path(tempfile.mkdtemp(prefix="afterglow-cluster-")).resolve()
print("Work directory", work, flush=True)
os.environ["FARF_DIR"] = str(work)
os.environ["RUST_LOG"] = "warn,agave_votor::event_handler=info"
for key in ["RAYON_NUM_THREADS", "SOLANA_RAYON_THREADS", "TOKIO_WORKER_THREADS"]:
    os.environ.setdefault(key, "4")
port = int(os.getenv("COORDINATOR_PORT", "20080"))
api = f"http://127.0.0.1:{port}"
procs = []
events = []  # (slot, state, signers, tx) from /v1/stream, in order
streaming = threading.Event()
# Quorum offsets, from crates/afterglow/src/lib.rs.
TOTAL, STATUS, MESSAGE = 56, 76, 110


def start(name, *args):
    with (work / f"{name}.log").open("w") as log:
        proc = sp.Popen(args, stdout=log, stderr=sp.STDOUT)
    procs.append(proc)
    return proc


def wait(description, poll, timeout=150):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        for p in procs:
            if p.poll() is not None:
                raise RuntimeError(f"{p.args[0]} exited with {p.returncode}")
        try:
            if result := poll():
                return result
        except OSError:
            pass
        time.sleep(0.5)
    raise TimeoutError(description)


def get(path):
    with urlopen(api + "/v1/" + path, timeout=5) as r:
        return json.load(r)


def rpc(url, method, *params):
    body = {"jsonrpc": "2.0", "id": 1, "method": method, "params": params}
    req = Request(url, json.dumps(body).encode(), {"Content-Type": "application/json"})
    with urlopen(req, timeout=5) as r:
        return json.load(r)["result"]


def account(url, key):
    a = rpc(url, "getAccountInfo", key, {"encoding": "base64", "commitment": "finalized"})["value"]
    return a and base64.b64decode(a["data"][0])


def stream():
    """Records every /v1/stream event; reconnects across coordinator restarts."""
    with (work / "stream.log").open("a") as log:
        while True:
            try:
                with urlopen(api + "/v1/stream", timeout=30) as r:
                    streaming.set()
                    for line in r:
                        line = line.decode().strip()
                        if line.startswith("data:"):
                            log.write(line[5:].strip() + "\n")
                            log.flush()
                            e = json.loads(line[5:])
                            events.append((e["slot"], e["state"], e["signers"], e.get("tx")))
            except (OSError, ValueError):
                pass
            streaming.clear()
            time.sleep(0.5)


def reposted(i):
    """Sidecar i's afterglow_sidecar_reposts counter."""
    with urlopen(f"http://127.0.0.1:{port + 1 + i}/metrics", timeout=5) as r:
        for line in r.read().decode().splitlines():
            if line.startswith("afterglow_sidecar_reposts"):
                return int(float(line.split()[-1]))
    return 0


def states(slot):
    """The states the stream showed for `slot`, repeats dropped."""
    seen = []
    for s, state, _, _ in list(events):
        if s == slot and (not seen or seen[-1] != state):
            seen.append(state)
    return seen


def config(path, **entries):
    path.write_text(
        "".join(f"{key} = {json.dumps(str(value))}\n" for key, value in entries.items())
    )
    return path


def check(at):
    latest = wait(f"Latest at {at}", lambda: (l := get("latest"))["slot"] == at and l)
    wait("finalized status", lambda: get(f"checkpoints/{at}")["state"] == "finalized")

    def finalized(url):
        q = account(url, latest["quorum"])
        return q if q and q[STATUS] == 1 else None

    # Every node holds the quorum and froze the bank it names.
    for _, _, url in nodes:
        q = wait("finalized quorum", lambda url=url: finalized(url))
        total, signed, count = struct.unpack_from("<QQI", q, TOTAL)
        assert count == 3 and signed * 100 >= total * 60
        message = q[MESSAGE : -(4 + 1)]  # then the bitmap: u32 length, one byte for four ranks
        assert hashlib.sha256(message).hexdigest() == latest["message_hash"]
        header, bank_hash = message[:-32], message[-32:]
        assert struct.unpack("<Q", header[-8:])[0] == at
        hashes = account(url, "SysvarS1otHashes111111111111111111111111111")
        n = struct.unpack_from("<Q", hashes)[0]
        assert dict(struct.iter_unpack("<Q32s", hashes[8 : 8 + 40 * n]))[at] == bank_hash
    wait("finalized event", lambda: "finalized" in states(at))
    try:  # the finalizing transaction, once the coordinator knows it
        tx = wait("finalizing tx", lambda: next((t for s, _, _, t in list(events) if s == at and t), None), 10)
    except TimeoutError:
        tx = None
    print("Finalized", latest, "stake", signed, "/", total, "tx", tx, flush=True)
    done.append((at, tx))
    return at


def run():
    url = nodes[0][2]
    genesis = rpc(url, "getGenesisHash")
    assert len(nodes) == 4 and all(len(set(col)) == 4 for col in zip(*nodes))
    # Agave logs "Voting notarize" before it checks for a voting key.
    # Check the authorized keys installed at startup instead.
    log = (work / "validator.log").read_text()
    voting = [i for i, (_, vote, _) in enumerate(nodes) if f"authorized voter: {vote}" in log]
    assert voting == ([0, 1, 2] if "NONVOTING" in os.environ else [0, 1, 2, 3])
    assert log.count("] voting disabled") == 4 - len(voting)
    print("Voting enabled", voting, flush=True)
    for identity, _, endpoint in nodes:
        assert rpc(endpoint, "getIdentity")["identity"] == identity
        assert rpc(endpoint, "getGenesisHash") == genesis
    wait("first epoch boundary", lambda: rpc(url, "getEpochInfo")["epoch"] > 0)
    assert rpc(url, "getMinimumBalanceForRentExemption", 1122) > 0
    payer = work / "payer.json"
    cfg = config(
        work / "coordinator.toml",
        rpc=url,
        payer=payer,
        genesis_hash=genesis,
        bind=api[7:],
    )
    start("crank", crank, "--url", url, "--keypair", payer, "--watch", "3")
    start("coordinator", coordinator, "--config", cfg)
    wait("Latest initialization", lambda: get("latest"))
    threading.Thread(target=stream, daemon=True).start()
    wait("stream connected", streaming.is_set)
    for i, (_, vote, endpoint) in enumerate(nodes):
        key = work / f"{i}.falcon"
        sp.run([sidecar, "keygen", "--out", key], check=True)
        args = [
            sidecar,
            "register",
            "--voter",
            work / f"vote-{i}.json",
            "--vote",
            vote,
            "--falcon",
            key,
            "--coordinator",
            api,
        ]
        wait(
            f"register {vote}",
            lambda args=args: sp.run(args, check=False, timeout=95).returncode == 0,
        )
        config(
            work / f"{i}.toml",
            coordinator=api,
            vote=vote,
            falcon_key=key,
            rpc=endpoint,
            genesis_hash=genesis,
            metrics_bind=f"127.0.0.1:{port + 1 + i}",
        )

    def launch(i):
        return start(f"sidecar-{i}", sidecar, "run", "--config", work / f"{i}.toml")

    first = launch(0)
    launch(1)

    def half():
        slot = int((work / f"{nodes[0][1]}.slot").read_text())
        c = get(f"checkpoints/{slot}")
        return c if c["signed_stake"] * 3 > c["total_stake"] else None

    c = wait("two matching endorsements", half)
    assert c["state"] == "pending" and c["signed_stake"] * 100 < c["total_stake"] * 60
    time.sleep(2)
    assert get(f"checkpoints/{c['slot']}")["state"] == "pending" and get("latest")["slot"] == 0
    print("Below threshold", c, flush=True)
    launch(2)

    def newer(s):
        slot = get("latest")["slot"]
        return slot if slot > s else None

    s = wait("three signatures", lambda: newer(c["slot"]))
    check(s)
    first.terminate()
    first.wait(timeout=10)
    procs.remove(first)
    launch(3)
    s = check(wait("different three signatures", lambda: newer(s)))
    path = states(s)
    assert path[-3:] == ["pending", "final_offchain", "finalized"], path
    print("Stream", s, " -> ".join(path), flush=True)

    # Restart the coordinator while a checkpoint is being collected: the
    # sidecars that already had a 202 for it re-post it to the new process.
    def collecting():
        return next((sl for sl, st, _, _ in list(events) if sl > s and st == "pending"), None)

    y = wait("next checkpoint collecting", collecting)
    old = next(p for p in procs if p.args[0] == coordinator)
    procs.remove(old)
    old.terminate()
    try:  # within its 5 s shutdown grace, though /v1/stream is still open
        old.wait(timeout=20)
    except sp.TimeoutExpired:
        old.kill()
        old.wait()
        raise
    assert "finalized" not in states(y), states(y)
    print("Coordinator stopped with", y, "collecting", states(y), flush=True)
    time.sleep(2)
    start("coordinator-2", coordinator, "--config", cfg)
    wait("restarted coordinator", lambda: get("latest"))
    # The new process holds all three of y's signatures again: retried
    # posts and re-posts (a sidecar learns of the restart from the answer to
    # its next post, so the re-post races the next window's checkpoint).
    wait("re-posted checkpoint", lambda: (y, "final_offchain", 3) in [e[:3] for e in list(events)], 300)
    reposts = {i: reposted(i) for i in (1, 2, 3)}
    assert any(reposts.values()), "no sidecar re-posted after the restart"
    print("Re-posts by sidecar", reposts, flush=True)
    # Then three consecutive checkpoints finalize: y itself, or the next
    # window's if it won the race (y is then superseded, and Latest still
    # commits to it through the bank hash chain).
    first = check(wait("first checkpoint after the restart", lambda: newer(s), 300))
    assert first == y or (first // 64 == y // 64 + 1 and wait("y superseded", lambda: "superseded" in states(y))), (first, states(y))
    print("Stream", y, " -> ".join(states(y)), flush=True)
    for _ in range(2):
        nxt = check(wait("next checkpoint", lambda: newer(done[-1][0])))
        assert nxt // 64 == done[-2][0] // 64 + 1, ("not consecutive", done)
    # Sidecars 1-3 posted after one of their signatures finalized, so the
    # coordinator told them to lock their keys (0 only if it posted again
    # before it was stopped).
    hint = "lock it against BLS takeover: afterglow-sidecar disable-bls-recovery"
    hinted = [i for i in range(4) if hint in (work / f"sidecar-{i}.log").read_text()]
    assert {1, 2, 3} <= set(hinted), hinted
    print("Lock prompt logged by sidecars", hinted, flush=True)
    with urlopen(api + "/metrics", timeout=5) as r:
        (work / "metrics.txt").write_bytes(r.read())
    for slot, tx in done:
        print("Checkpoint", slot, "finalized by", tx, flush=True)


done = []  # finalized checkpoints: (slot, finalizing transaction)
validators = start(
    "validator",
    cluster,
    target / "deploy/afterglow_program.so",
    stakes / "deploy/epoch_stakes_program.so",
)
try:
    wait("cluster startup", (work / "nodes").exists)
    nodes = [line.split() for line in (work / "nodes").read_text().splitlines()]
    run()
finally:
    for p in reversed(procs[1:]):
        p.terminate()
    (work / "stop").touch()
    for p in reversed(procs):
        try:
            p.wait(timeout=20)
        except sp.TimeoutExpired:
            p.kill()
            p.wait()
if validators.returncode:
    sys.exit(f"Cluster exited with {validators.returncode}")
print("PASS")
