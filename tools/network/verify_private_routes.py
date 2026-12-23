"""Check the same Helios operation across two enrolled Linux hosts and a Windows client.

Use verified, independently extracted native preview archives. The control plane
uses pre-enrolled SSH hosts. All application identities and TURN users are
synthetic. Do not deploy this fixture as a public service.
"""
import argparse
from contextlib import ExitStack
from datetime import datetime, timezone
import io
import json
from pathlib import Path
import secrets
import shlex
import socket
import subprocess
import sys
import tempfile
import time

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives import serialization

TOOLS = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(TOOLS))
sys.path.insert(0, str(TOOLS / "release"))

from check_preview import check, decode, require, sha, valid_revision
from multihost.enrollment import connect, enrolled
from multihost.hosts import remote_port
from multihost.inputs import identity
from network.verify_zero_config_multihost import discovery_for, write_client_files

TARGETS = {
    "windows": ("x86_64-pc-windows-msvc", ("wrp-world-client.exe",)),
    "aarch64": ("aarch64-unknown-linux-musl", ("wrp-world-host", "wrp-zeroconf")),
    "x86_64": ("x86_64-unknown-linux-musl", ("wrp-zeroconf",)),
}
CASES = (
    "signed-offline-invite", "wrong-directory-key-refused", "signed-lookup-and-join",
    "tunnel-lookup", "turn-replay", "automatic-lookup", "missing-record-automatic-tunnel",
    "offline-directory-automatic-tunnel", "directory-failover", "persisted-directory-lookup",
    "withdrawal-confirmed", "withdrawn-record-absent", "other-publication-still-usable",
    "withdrawn-route-unavailable", "persisted-absence", "persisted-control-publication",
    "persisted-withdrawal-unavailable", "prior-publication-refused", "fresh-sequence",
    "fresh-publication", "original-key-after-republication",
)


def inputs(folder, revision):
    require(valid_revision(revision), "expected a pinned runtime commit")
    binaries, hashes = {}, {}
    versions = set()
    for arch, (target, names) in TARGETS.items():
        root = folder / ("windows" if arch == "windows" else target)
        report = check(root)
        info = decode((root / "preview.json").read_bytes())
        require(report["target"] == target and report["revision"] == revision and info["web"] is None,
                "incorrect preview for " + arch)
        versions.add(info["version"])
        binaries[arch] = {name: root / "bin" / name for name in names}
        hashes[arch] = {name: sha(path.read_bytes()) for name, path in binaries[arch].items()}
        for name, digest in hashes[arch].items():
            require(any(row["path"] == "bin/" + name and row["sha256"] == digest for row in info["files"]),
                    "program not listed")
    require(len(versions) == 1, "mixed preview versions")
    return binaries, hashes


class Station:
    def __init__(self, remote, binaries, hashes, *, legacy=False):
        self.legacy = legacy
        self.remote = remote
        self.address = remote.record["address"]
        remote.setup(None)
        for name, binary in binaries.items():
            data = binary.read_bytes()
            require(sha(data) == hashes[name], "input changed")
            path = remote.directory + "/" + name
            remote.sftp.putfo(io.BytesIO(data), path, file_size=len(data), confirm=True)
            code, raw = remote.command("sha256sum -- " + shlex.quote(path))
            require(code == 0 and raw.split(maxsplit=1)[0] == hashes[name].encode("ascii"), "upload mismatch")
            remote.sftp.chmod(path, 0o700)
        remote.put("roles.py", Path(__file__).with_name("remote_roles.py").read_bytes(), private=True)
        self.pipe, self.stdout, _ = remote.client.exec_command(
            "cd " + shlex.quote(remote.directory) + " && umask 077 && exec python3 -B roles.py", timeout=45)

    def message(self, **data):
        self.pipe.write(json.dumps(data) + "\n")
        self.pipe.flush()
        raw = self.stdout.readline(32769)
        require(0 < len(raw) <= 32768, "no valid response")
        result = json.loads(raw)
        require("error" not in result, "role did not start")
        return result

    def start(self, role, *args):
        return self.message(role=role, args=args, legacy=self.legacy)["ready"]

    def stop(self, role):
        require(self.message(role=role, stop=True)["stopped"], "role did not stop")

    def finish(self):
        require(self.message(role="end")["finished"], "remote roles remain")
        require(self.stdout.channel.recv_exit_status() == 0, "remote worker failed")


def key_pair():
    key = Ed25519PrivateKey.generate()
    seed = key.private_bytes(serialization.Encoding.Raw, serialization.PrivateFormat.Raw,
                             serialization.NoEncryption()).hex()
    public = key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw).hex()
    return seed, public


def directory_request(service, request):
    # Only the specific directory bound by this run. The control reply is an
    # observation, never a substitute for a signed route or a QUIC peer pin.
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as peer:
        peer.settimeout(2)
        peer.connect(service)
        peer.send(json.dumps(request).encode("ascii"))
        raw = peer.recv(4097)
        require(len(raw) <= 4096, "oversized directory reply")
        return decode(raw)


def client_failure(run, expected):
    if run.returncode != 1 or run.stdout:
        return False
    try:
        reply = decode(run.stderr)
    except (ValueError, UnicodeError):
        return False
    return reply == {"error": expected, "outcome": "unknown_if_sent",
                     "retry": "retain original operation and intent"}


def test_routes(root, client, host, relay, report):
    seed, public = key_pair()
    other_seed, control = key_pair()
    name = "wrp-" + secrets.token_hex(6)
    directory = (relay.address, remote_port(relay.remote))
    service = "%s:%d" % directory

    def start_directory():
        event = relay.start("directory", "serve", "--listen", service, "--trust-key", public,
                            "--trust-key", control, "--records-store", "records.json",
                            "--revocation-store", "withdrawals.json")
        require(event["event"] == "listening", "no directory")

    start_directory()
    turn = relay.address + ":" + str(remote_port(relay.remote))
    password = secrets.token_hex(18)
    event = relay.start("turn", "turn-server", "--listen", turn, "--public-ip", relay.address,
                        "--realm", "wrp-fixture", "--relay-bind", relay.address, "--user", name + "=" + password,
                        "--credential-ttl", "300")
    require(event["event"] == "turn-listening", "no TURN service")
    cert, key = identity("synthetic-host")
    user_cert, user_key = identity("synthetic-client")
    for file, data in (("host.cert.der", cert), ("host.key.der", key), ("client.cert.der", user_cert)):
        host.remote.put(file, data, private=True)
    for file, data in (("host.cert.der", cert), ("client.cert.der", user_cert), ("client.key.der", user_key)):
        (root / file).write_bytes(data)
    port = remote_port(host.remote)
    endpoint = host.address + ":" + str(port)
    cfg = {"bind": "0.0.0.0:" + str(port), "world": [5]*32, "database": "world.sqlite",
           "certificate": "host.cert.der", "private_key": "host.key.der",
           "peers": [{"certificate": "client.cert.der", "actor": [1]*32}]}
    host.remote.put("host.json", json.dumps(cfg).encode(), private=True)
    require(host.start("world", "host.json")["ready"], "no world")
    common = ["--listen", host.address + ":0", "--rendezvous", service, "--no-direct",
              "--advertise", endpoint, "--refresh-seconds", "0"]
    args = ["node", "--signing-key", seed, "--publisher-store", "publisher.sqlite", *common]
    publication = host.start("publisher", *args)
    other = host.start("control", "node", "--signing-key", other_seed, "--publisher-store", "control.sqlite", *common)
    for event, signer in ((publication, public), (other, control)):
        require(event["event"] == "ready" and event["signed"] is True and event["node_id"] == signer,
                "missing signed publication")
    target = "127.0.0.1:" + str(port)
    tunnel = "t-" + name
    listening = host.start("tunnel", "tunnel-host", "--id", tunnel, "--relay", service, "--target", target)
    require(listening["event"] == "tunnel-host-ready", "no tunnel")
    turn_host = host.start("turn-host", "turn-host", "--server", turn, "--username", name, "--password",
                           password, "--realm", "wrp-fixture", "--target", target)
    require(turn_host["event"] == "turn-host-ready" and turn_host["relayed"], "no TURN allocation")
    info = {"host_id": public, "tunnel_id": tunnel, "client_id": "c-" + name, "session": "auto", "relay": service,
            "allow_loopback": False, "world": [5]*32, "actor": [1]*32, "direct_address": endpoint,
            "turn": {"server": turn, "username": name, "password": password, "realm": "wrp-fixture",
                     "peer_address": turn_host["relayed"]},
            "certificates": {"certificate": "client.cert.der", "private_key": "client.key.der",
                             "server_certificate": "host.cert.der"}, "invite": publication["invite"]}
    write_client_files(info, root)

    def verify(case, predicate):
        require(case == CASES[len(report["checks"])], "incorrect case order")
        start = time.monotonic()
        row = dict(name=case, passed=False)
        report["checks"].append(row)
        try:
            row["passed"] = bool(predicate())
            require(row["passed"], case)
        finally:
            row["elapsed_ms"] = int((time.monotonic()-start)*1000)
            print(case, row["passed"], row["elapsed_ms"], "ms", flush=True)

    def request(case, mode, body, expected, operation=8, *, peer=None, trust=None, error=None, servers=None):
        config = discovery_for(info, mode)
        if mode != "turn":
            config["trusted_keys"] = [trust or public]
        if peer:
            config["peer"] = peer
        if servers:
            config.update(rendezvous=servers, timeout_ms=250)
        (root / "route.json").write_text(json.dumps(config), encoding="utf8")
        data = json.dumps({"operation": [operation]*16, "request": body}).encode()

        diagnostic = {}

        def passed():
            run = subprocess.run([client, "client.json", "route.json"], input=data, cwd=root,
                                 capture_output=True, timeout=45)
            diagnostic.update(returncode=run.returncode, stdout_bytes=len(run.stdout),
                              stderr_bytes=len(run.stderr))
            try:
                detail = decode(run.stderr)
            except (ValueError, UnicodeError):
                detail = None
            if isinstance(detail, dict) and isinstance(detail.get("error"), str):
                diagnostic["error"] = detail["error"][:256]
            if error:
                return client_failure(run, error)
            return not run.returncode and expected(decode(run.stdout))

        try:
            verify(case, passed)
        finally:
            report["checks"][-1]["client_result"] = diagnostic

    def description(data):
        return data.get("Description", {}).get("host_profile") == "helios-single-host/2"

    def found(data):
        return data.get("Found", {}).get("revision") == "1"

    def confirm(data):
        return data.get("Applied", {}).get("revision") == "1" and data["Applied"]["replayed"] is True

    def absent():
        return directory_request(directory, {"type": "lookup", "peer": public}) == {"type": "not_found"}

    original = {"Admit": {"operation": [1]*16, "command": "Join"}}
    lookup = {"Lookup": {"operation": [1]*16}}
    timeout = f"{service}: rendezvous lookup timed out for {public}"
    request("signed-offline-invite", "direct", "Describe", description)
    request("wrong-directory-key-refused", "rendezvous", "Describe", None, trust=control,
            error=f"{service}: record failed signature or trust-anchor checks")
    request("signed-lookup-and-join", "rendezvous", original,
            lambda d: d.get("Applied", {}).get("revision") == "1" and d["Applied"]["replayed"] is False, 1)
    request("tunnel-lookup", "tunnel", lookup, found)
    request("turn-replay", "turn", original, confirm, 1)
    request("automatic-lookup", "auto", lookup, found)
    request("missing-record-automatic-tunnel", "auto", original, confirm, 1, peer="missing-" + name)
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as inactive:
        inactive.bind(("127.0.0.1", 0))
        no_service = "127.0.0.1:" + str(inactive.getsockname()[1])
        request("offline-directory-automatic-tunnel", "auto", lookup, found, servers=[no_service])
        request("directory-failover", "rendezvous", lookup, found, servers=[no_service, service])
    host.stop("publisher")
    host.stop("control")
    relay.stop("directory")
    start_directory()
    request("persisted-directory-lookup", "rendezvous", lookup, found)
    withdrawal = host.start("withdraw", *args, "--revoke")
    verify("withdrawal-confirmed", lambda:
           withdrawal["event"] == "revoke" and withdrawal["complete"] is True
           and withdrawal["through"] == publication["sequence"] and withdrawal["node_id"] == public
           and withdrawal["confirmed"] == withdrawal["directories"] == 1)
    verify("withdrawn-record-absent", absent)
    request("other-publication-still-usable", "rendezvous", lookup, found, peer=control, trust=control)
    request("withdrawn-route-unavailable", "rendezvous", "Describe", None, error=timeout)
    relay.stop("directory")
    start_directory()
    verify("persisted-absence", absent)
    request("persisted-control-publication", "rendezvous", lookup, found, peer=control, trust=control)
    request("persisted-withdrawal-unavailable", "rendezvous", "Describe", None, error=timeout)
    verify("prior-publication-refused", lambda:
           directory_request(directory, {"type": "register", "advertisement": publication["invite"]["advertisement"]})
           == {"type": "error", "session": "", "reason": "revoked"} and absent())
    host.stop("withdraw")
    fresh = host.start("publisher", *args)
    verify("fresh-sequence", lambda: fresh["event"] == "ready" and fresh["signed"] is True
           and fresh["node_id"] == public and int(fresh["sequence"]) > int(withdrawal["through"]))
    request("fresh-publication", "rendezvous", lookup, found)
    request("original-key-after-republication", "direct", original, confirm, 1)


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--prior-evidence", type=Path, required=True)
    cli.add_argument("--prebuilt-root", type=Path, required=True)
    cli.add_argument("--revision", required=True)
    cli.add_argument("--output", type=Path, required=True)
    cli.add_argument("--arm-user", required=True)
    cli.add_argument("--x64-user", required=True)
    cli.add_argument("--legacy-synthetic-arguments", action="store_true",
                     help="Only for trusted earlier builds without --private-stdin. Test values appear in process listings.")
    args = cli.parse_args()
    records = enrolled(args.prior_evidence)
    root = args.prebuilt_root.resolve(strict=True)
    binaries, hashes = inputs(root, args.revision)
    report = {
        "schema": "wrp-private-routes/1", "physical_hosts": 3, "transport": "QUIC with fixed peer pins",
        "scope": "private IPv4 and explicit bootstrap, synthetic operation, single host world",
        "public_network": False, "independent_operators": False, "revision": args.revision,
        "started_utc": datetime.now(timezone.utc).isoformat(), "programs": hashes, "checks": [],
        "cleanup": [], "passed": False,
        "synthetic_role_inputs": "legacy-arguments" if args.legacy_synthetic_arguments else "private-stdin",
    }

    def cleanup(remote):
        try:
            report["cleanup"].append(remote.cleanup())
        finally:
            remote.close()

    with args.output.open("x", encoding="utf8") as stream:
        try:
            with ExitStack() as stack:
                stations = []
                for arch, user in (("aarch64", args.arm_user), ("x86_64", args.x64_user)):
                    remote = connect(records[arch], user)
                    stack.callback(cleanup, remote)
                    station = Station(remote, binaries[arch], hashes[arch], legacy=args.legacy_synthetic_arguments)
                    stack.callback(station.finish)
                    stations.append(station)
                with tempfile.TemporaryDirectory(prefix="wrp-test-routes-") as scratch:
                    test_routes(Path(scratch), binaries["windows"]["wrp-world-client.exe"], *stations, report)
            require(inputs(root, args.revision)[1] == hashes, "programs changed during run")
            require(report["cleanup"] == [True, True] and tuple(row["name"] for row in report["checks"]) == CASES
                    and all(row["passed"] for row in report["checks"]), "incomplete trial")
            report["passed"] = True
        finally:
            report["finished_utc"] = datetime.now(timezone.utc).isoformat()
            json.dump(report, stream, indent=2)
            print("completed", len(report["checks"]), "passed", report["passed"], "cleanup", report["cleanup"])


if __name__ == "__main__":
    main()
