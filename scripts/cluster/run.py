"""Afterglow end-to-end checks on four local Agave validators."""

import base64
import hashlib
import json
import os
import struct
import subprocess as sp
import sys
import tempfile
import time
from pathlib import Path
from urllib.error import HTTPError
from urllib.request import Request, urlopen

if not __debug__:
    sys.exit("Run without -O so that the test assertions are active")
target = Path(__file__).resolve().parents[2] / "target"
profile = os.getenv("PROFILE", "release")
stakes = Path(os.environ["EPOCH_STAKES_DIR"]).resolve() / "target"
server = target / profile / "afterglow-server"
sidecar = target / profile / "afterglow-sidecar"
cluster = Path(sys.argv[1]).resolve()
work = Path(tempfile.mkdtemp(prefix="afterglow-cluster-")).resolve()
print("Work directory", work, flush=True)
os.environ["FARF_DIR"] = str(work)
os.environ["RUST_LOG"] = "warn,agave_votor::event_handler=info"
for key in ["RAYON_NUM_THREADS", "SOLANA_RAYON_THREADS", "TOKIO_WORKER_THREADS"]:
    os.environ.setdefault(key, "4")
port = int(os.getenv("SERVER_PORT", "20080"))
api = f"http://127.0.0.1:{port}"
procs = []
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
    print("Finalized", latest, "stake", signed, "/", total, flush=True)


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
    cfg = work / "server.toml"
    offline = f"127.0.0.1:{port + 5}"
    cfg.write_text(f"""payer = "{payer}"

[networks.local]
rpc = "{url}"
bind = "{api[7:]}"
genesis_hash = "{genesis}"

[networks.offline]
rpc = "http://127.0.0.1:1"
bind = "{offline}"
genesis_hash = "11111111111111111111111111111111"
""")
    start("server", server, "--config", cfg)
    # The network that never answers must not hold up the other one.
    wait("server ready", lambda: urlopen(api + "/ready", timeout=5).status == 200)
    assert urlopen(f"http://{offline}/health", timeout=5).status == 200
    for path in ["ready", "v1/latest"]:
        try:
            urlopen(f"http://{offline}/{path}", timeout=5)
            raise AssertionError(f"offline network answered /{path}")
        except HTTPError as e:
            assert e.code == 503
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
            "--server",
            api,
        ]
        wait(
            f"register {vote}",
            lambda args=args: sp.run(args, check=False, timeout=95).returncode == 0,
        )
        config(
            work / f"{i}.toml",
            server=api,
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
    check(wait("different three signatures", lambda: newer(s)))
    with urlopen(api + "/metrics", timeout=5) as r:
        (work / "metrics.txt").write_bytes(r.read())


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
