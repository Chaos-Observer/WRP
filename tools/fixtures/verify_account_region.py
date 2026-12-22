"""Three real Rust processes. All addresses are IPv6 loopback and keys are temporary."""
from concurrent.futures import ThreadPoolExecutor
from hashlib import sha256
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
from urllib.request import Request, urlopen
from urllib.error import HTTPError
import time

if not __debug__:
    raise RuntimeError("run without Python optimization")

BIN = Path(sys.argv[1]).resolve(strict=True)
EXE = ".exe" if os.name == "nt" else ""
CLIENT = BIN / ("wrp-account-client" + EXE)
REPLICA = BIN / ("wrp-account-replica" + EXE)
FIXTURE = Path(__file__).with_name("create_browser_replica_fixture.py")


def run(root):
    hosts = {}
    bridges = {}
    origin = "https://wrp.example.invalid"

    def fixture(*args):
        subprocess.run([sys.executable, str(FIXTURE), str(root), *args], check=True, timeout=15)

    def start(initial):
        endpoints = []
        for i in (2, 3, 1):
            args = [REPLICA, root / f"voter-{i}.json"]
            if initial and i == 1:
                args.append("--initialize")
            process = subprocess.Popen(args, stdout=subprocess.PIPE, stdin=subprocess.DEVNULL)
            hosts[i] = process
            with ThreadPoolExecutor(1) as pool:
                try:
                    ready = json.loads(pool.submit(process.stdout.readline).result(15))
                except Exception:
                    process.kill()
                    raise
            assert ready["member"] == i and ready["profile"] == "account-pelagos-raft-host/1"
            endpoints.append(dict(id=i, address=ready["client_address"], policy=ready["enrollment_policy"]))
        fixture(endpoints[0]["address"], "2")
        fixture("--account-group", json.dumps(endpoints))

    def start_bridge(name):
        process = subprocess.Popen([BIN / ("wrp-account-companion" + EXE), root / (name + ".json"), origin],
                                   stdout=subprocess.PIPE, stderr=subprocess.PIPE, stdin=subprocess.DEVNULL)
        bridges[name] = (process, None)
        with ThreadPoolExecutor(1) as pool:
            try:
                ready = json.loads(pool.submit(process.stdout.readline).result(18))
            except Exception:
                process.kill()
                raise RuntimeError("account companion readiness failed") from None
        bridges[name] = (process, ready)

    def http(name, command=None, *, overrides=None, path=None):
        _, ready = bridges[name]
        headers = dict(Origin=origin, Authorization="Bearer " + ready["capability"])
        if overrides:
            headers.update(overrides)
        body = json.dumps(command).encode() if command is not None else None
        if body is not None:
            headers["Content-Type"] = "application/json"
        url = "http://" + ready["address"] + (path or ("/request" if body is not None else "/session"))
        try:
            with urlopen(Request(url, body, headers), timeout=18) as response:
                status, raw = response.status, response.read()
        except HTTPError as error:
            status, raw = error.code, error.read()
        return status, json.loads(raw) if raw[:1] in (b"{", b'"') else None

    def stop(i):
        p = hosts.pop(i)
        p.kill()
        p.wait(timeout=10)
        p.stdout.close()

    def call(name, command):
        result = subprocess.run([CLIENT, root / (name + ".json")], input=json.dumps(command).encode(),
                                capture_output=True, timeout=18)
        if result.returncode:
            error = json.loads(result.stderr)
            if error["error"] == "no enrolled account replica provided a matching quorum read":
                return "Unavailable"
            raise RuntimeError(error["error"])
        return json.loads(result.stdout)

    def leader():
        deadline = time.monotonic() + 35
        while time.monotonic() < deadline:
            for i in hosts:
                if "Leader" in call(f"two-direct-{i}", "Probe"):
                    return i
            time.sleep(.2)
        raise RuntimeError("quorum unavailable")

    def pin(name):
        return list(sha256((root / (name + ".cert.der")).read_bytes()).digest())

    def control(actor, key, command, epoch=0):
        return {"Control": dict(account=[actor]*32, intent=dict(
            operation=[key]*16, expected_epoch=epoch, command=command))}

    def enroll(actor, name, key, epoch=0):
        return control(actor, key, {"AddDevice": dict(device=[actor]*32, key=pin(name),
                       capabilities=["pelagos.submit"], expires_at_unix=4000000000)}, epoch)

    def submit(actor, key, site, revision, enrollment=1, epoch=0):
        return {"Submit": dict(account=[actor]*32, device=[actor]*32, epoch=epoch,
                enrollment=[enrollment]*16, operation=[key]*16, seed=42, site=site,
                action="Sample" if revision == 0 else "Restore", expected_revision=revision)}

    fixture("--account")
    cfg = json.loads((root / "voter-1.json").read_text())
    cfg.pop("account_genesis")
    cfg["database"] = "must-not-be-created.sqlite"
    (root / "missing-genesis.json").write_text(json.dumps(cfg), encoding="utf8")
    output = subprocess.run([REPLICA, root / "missing-genesis.json"], capture_output=True, timeout=12)
    assert output.returncode and not output.stdout
    assert not (root / "must-not-be-created.sqlite").exists()
    try:
        start(True)
        first = leader()
        assert call("one", "Snapshot") == {"Decision": "Denied"}
        assert call("one-controller", enroll(1, "two", 1)) == "Invalid"
        for actor, name in enumerate(("one", "two"), 1):
            reply = call(name+"-controller", enroll(actor, name, 1))
            assert reply["Decision"]["Controlled"]["outcome"] == "DeviceAdded"
        for name in ("one", "two"):
            start_bridge(name)
            status, view = http(name)
            assert status == 200 and view["Snapshot"]["history"] == []
        assert http("one", overrides={"Origin": "https://other.example.invalid"})[0] == 403
        assert http("one", overrides={"Host": "other.example.invalid"})[0] == 403
        assert http("one", overrides={"Authorization": "Bearer " + "0"*64})[0] == 403
        assert http("one", control(1, 2, {"RevokeDevice": {"device": [1]*32}}))[0] == 403
        assert http("one", "Probe")[0] == 403
        for field, value in [("account",[2]*32), ("device",[2]*32), ("epoch",1),
                             ("enrollment",[2]*16), ("seed",43)]:
            invalid = submit(1, 3, 0, 0)
            invalid["Submit"][field] = value
            assert http("one", invalid)[0] == 403
        invalid = submit(1, 3, 0, 0)
        invalid["Submit"]["actor"] = [2]*32
        assert http("one", invalid)[0] == 400
        assert http("one", path="/request", command="x"*8193)[0] == 413
        ops = [submit(1, 3, 0, 0), submit(2, 4, 1, 0)]
        with ThreadPoolExecutor(2) as pool:
            responses = list(pool.map(http, ["one", "two"], ops))
        assert all(status == 200 for status, _ in responses)
        results = [reply for _, reply in responses]
        assert results.count({"Decision": {"Rejected": "Stale"}}) == 1
        winner = results.index({"Decision": {"Applied": {"revision": 1, "replayed": False}}})
        site = ops[winner]["Submit"]["site"]
        stop(first)
        new = leader()
        assert call(["one","two"][winner], ops[winner])["Decision"]["Applied"]["replayed"]
        assert call("two", "Snapshot")["Snapshot"]["history"][0]["actor"] == [winner+1]*32

        proposal = dict(proposal=[7]*16, old_epoch=0, new_controllers=[pin("one-guardian")],
                        new_recovery=dict(threshold=1, members=[pin("one-controller")]))
        for key, kind, payload in [(8,"ProposeRecovery",proposal),(9,"ApproveRecovery",[7]*16),
                                   (10,"CommitRecovery",[7]*16)]:
            result = call("one-guardian", control(1, key, {kind:{"proposal":payload}}))
            assert not result["Decision"]["Controlled"]["replayed"]
        assert call("one", "Snapshot") == {"Decision":"Denied"}
        assert http("one") == (200, {"Decision":"Denied"})
        assert call("one-controller", enroll(1, "one", 11, 1)) == {"Decision":"Denied"}
        assert call("one-guardian", enroll(1, "one", 11, 1))["Decision"]["Controlled"]["epoch"] == 1
        assert call("one", submit(1, 12, site, 1)) == {"Decision":"Denied"}
        assert http("one")[0] == 403
        assert http("one", submit(1, 12, site, 1)) == (200, {"Decision":"Denied"})
        assert http("one", submit(1, 12, site, 1, 11, 1))[0] == 403
        restore = submit(1, 12, site, 1, 11, 1)
        assert call("one", restore)["Decision"]["Applied"]["revision"] == 2

        stop(next(i for i in hosts if i != new))
        assert call("two","Snapshot") == "Unavailable"
        assert call("one",restore) == "Unavailable"
        stop(new)
        path = root / "voter-1.json"
        original = path.read_bytes()
        edited = json.loads(original)
        edited["account_genesis"]["seed"] = 43
        path.write_text(json.dumps(edited),encoding="utf8")
        result = subprocess.run([REPLICA,path],capture_output=True,timeout=12)
        assert result.returncode and not result.stdout and b"policy" in result.stderr.lower()
        path.write_bytes(original)
        start(False)
        leader()
        assert call("one",restore)["Decision"]["Applied"]["replayed"]
        exported = subprocess.check_output([CLIENT,root/"two.json","--export"],timeout=18)
        checked = subprocess.check_output([BIN/("wrp-pelagos"+EXE),"replay","42"],input=exported,timeout=10)
        assert json.loads(checked)["revision"] == 2
        assert json.loads(exported)["history"] == call("one","Snapshot")["Snapshot"]["history"]
        print(json.dumps(dict(passed=True, scope="single-host IPv6 loopback", voters=3,
              accounts=2, concurrent_winners=1, revisions=2, failover=True, recovery=True,
              quorum_loss=True, policy_edit_rejected=True, restart=True, offline_replay=True,
              companion_scope=True, companion_reenrollment_fenced=True, companion_controls_forbidden=True)))
    finally:
        for process, _ in bridges.values():
            process.kill()
            process.wait(timeout=10)
            process.stdout.close()
            process.stderr.close()
        for i in list(hosts):
            stop(i)


if __name__ == "__main__":
    with tempfile.TemporaryDirectory(prefix="wrp-account-process-") as directory:
        run(Path(directory))
