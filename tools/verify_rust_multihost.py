"""Verify Rust on the two authorized Linux hosts and real cross-host QUIC world/social services.

Credentials are read only from WRP_VERIFY_SSH_CREDENTIALS JSON in this process's
inherited environment. They never enter archives, reports, config files or logs.
SSH host keys must equal the fingerprints in the supplied prior evidence file.
All remote work uses fresh temporary directories. No system packages are changed.
"""
import argparse
import base64
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
import hashlib
import io
import ipaddress
import json
import os
from pathlib import Path
import shlex
import socket
import subprocess
import tarfile
import tempfile
import time

import paramiko
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID, ExtendedKeyUsageOID

ROOT = Path(__file__).resolve().parents[1]


def digest(data):
    return hashlib.sha256(data).hexdigest()


def bundle():
    files = [ROOT / "Cargo.toml", ROOT / "Cargo.lock", Path(__file__).resolve()]
    # Rust tests include shared protocol vectors outside specs/examples.
    for folder in ("crates", "specs"):
        files.extend(p for p in (ROOT / folder).rglob("*") if p.is_file())
    data = io.BytesIO()
    inventory = {}
    with tarfile.open(fileobj=data, mode="w:gz") as archive:
        for path in sorted(files):
            name = path.relative_to(ROOT).as_posix()
            raw = path.read_bytes()
            inventory[name] = digest(raw)
            item = tarfile.TarInfo(name)
            item.size = len(raw)
            item.mode = 0o644
            archive.addfile(item, io.BytesIO(raw))
    return data.getvalue(), inventory


class Pinned(paramiko.MissingHostKeyPolicy):
    def __init__(self, expected):
        self.expected = expected

    def missing_host_key(self, client, hostname, key):
        actual = "SHA256:" + base64.b64encode(hashlib.sha256(key.asbytes()).digest()).decode().rstrip("=")
        if actual != self.expected:
            raise paramiko.SSHException("remote host key differs from recorded evidence pin")


class Remote:
    def __init__(self, record, credential):
        self.record = record
        self.client = paramiko.SSHClient()
        self.client.set_missing_host_key_policy(Pinned(record["ssh_host_key_sha256"]))
        self.client.connect(record["address"], username=credential["username"], password=credential["password"],
                            timeout=10, banner_timeout=10, auth_timeout=10, look_for_keys=False, allow_agent=False)
        self.sftp = self.client.open_sftp()
        self.directory = None

    def command(self, command, deadline=1000):
        _, stdout, _ = self.client.exec_command("{ " + command + "; } 2>&1", timeout=deadline)
        output = stdout.read()
        return stdout.channel.recv_exit_status(), output

    def setup(self, archive):
        code, raw = self.command('mkdir -p "$HOME/.cache" && mktemp -d "$HOME/.cache/wrp-rust-verify-XXXXXXXX"')
        if code:
            raise RuntimeError("cannot create remote temporary directory")
        path = raw.decode().strip()
        home = self.sftp.normalize(".")
        if not path.startswith(home + "/.cache/wrp-rust-verify-") or "/../" in path:
            raise RuntimeError("unexpected temporary directory")
        self.directory = path
        self.put("source.tar.gz", archive)
        code, raw = self.command("cd " + shlex.quote(path) + " && tar -xzf source.tar.gz")
        if code:
            raise RuntimeError("cannot extract remote test sources")

    def put(self, name, raw, private=False):
        path = self.directory + "/" + name
        with self.sftp.open(path, "wb") as stream:
            stream.write(raw)
        self.sftp.chmod(path, 0o600 if private else 0o644)

    def check(self):
        command = ('cd ' + shlex.quote(self.directory) +
                   ' && export PATH="$HOME/.cargo/bin:$PATH" CARGO_BUILD_JOBS=1 CARGO_PROFILE_DEV_DEBUG=0 CARGO_PROFILE_TEST_DEBUG=0'
                   ' && rustc --version && cargo --version && timeout 900 cargo test --workspace --locked')
        return self.command(command)

    def cleanup(self):
        if self.directory:
            # The exact path was obtained from mktemp and checked against the
            # authenticated user's private cache prefix above.
            code, _ = self.command("rm -rf -- " + shlex.quote(self.directory))
            self.directory = None
            return code == 0
        return True

    def close(self):
        self.sftp.close()
        self.client.close()


def identity(name):
    key = ec.generate_private_key(ec.SECP256R1())
    now = datetime.now(timezone.utc)
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)])
    certificate = (x509.CertificateBuilder().subject_name(subject).issuer_name(subject)
                   .public_key(key.public_key()).serial_number(x509.random_serial_number())
                   .not_valid_before(now - timedelta(minutes=5)).not_valid_after(now + timedelta(days=1))
                   .add_extension(x509.SubjectAlternativeName([x509.DNSName("localhost")]), critical=False)
                   .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
                   .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH, ExtendedKeyUsageOID.CLIENT_AUTH]), critical=False)
                   .sign(key, hashes.SHA256()))
    return (certificate.public_bytes(serialization.Encoding.DER),
            key.private_bytes(serialization.Encoding.DER, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))


def cross_host(remotes, output, local_binary, service="world"):
    if service not in ("world", "social"):
        raise ValueError("unsupported verification service")
    host = next(remote for remote in remotes if remote.record["architecture"] == "x86_64")
    other = next(remote for remote in remotes if remote is not host)
    credentials = {name: identity(name) for name in ("host", "local", "remote")}
    for remote in remotes:
        for name, (cert, key) in credentials.items():
            # Each host receives only the private key for its configured role.
            remote.put(name + ".cert.der", cert)
            if (remote is host and name == "host") or (remote is other and name == "remote"):
                remote.put(name + ".key.der", key, private=True)
    config = {"bind": "0.0.0.0:0", "world": [5] * 32, "database": "shared-" + service + ".sqlite",
              "certificate": "host.cert.der", "private_key": "host.key.der",
              "peers": [{"certificate": "local.cert.der", "actor": [1] * 32},
                        {"certificate": "remote.cert.der", "actor": [2] * 32}]}
    host.put("host.json", json.dumps(config).encode(), private=True)
    binary = shlex.quote(host.directory + "/target/debug/wrp-" + service + "-host")
    config_path = shlex.quote(host.directory + "/host.json")
    # Keep the SSH channel open and use a bounded timeout guardian. A separate
    # PID file permits graceful shutdown of exactly this generated test process.
    command = "cd " + shlex.quote(host.directory) + " && timeout -s INT 180 sh -c 'echo $$ > host.pid; exec " + binary + " " + config_path + "'"
    _, stdout, stderr = host.client.exec_command(command, timeout=20)
    line = stdout.readline()
    ready = json.loads(line)
    if not ready.get("ready"):
        raise RuntimeError("remote service did not report readiness")
    address = host.record["address"] + ":" + ready["address"].rsplit(":", 1)[1]
    client_base = {"bind": "0.0.0.0:0", "server_address": address, "server_name": "localhost", "world": [5] * 32,
                   "server_certificate": "host.cert.der"}
    reports = []
    try:
        with tempfile.TemporaryDirectory(prefix="wrp-quic-local-") as local:
            local = Path(local)
            for name, (cert, key) in credentials.items():
                (local / (name + ".cert.der")).write_bytes(cert)
                if name == "local":
                    (local / (name + ".key.der")).write_bytes(key)
            local_config = dict(client_base, certificate="local.cert.der", private_key="local.key.der")
            (local / "client.json").write_text(json.dumps(local_config), encoding="utf-8")
            remote_config = dict(client_base, certificate="remote.cert.der", private_key="remote.key.der")
            other.put("client.json", json.dumps(remote_config).encode(), private=True)
            remote_binary = shlex.quote(other.directory + "/target/debug/wrp-" + service + "-client")
            remote_config_path = shlex.quote(other.directory + "/client.json")

            def local_request(value):
                result = subprocess.run([str(local_binary), str(local / "client.json")],
                                        input=json.dumps(value).encode(), stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=15)
                if result.returncode:
                    raise RuntimeError("local QUIC client failed " + result.stderr.decode(errors="replace"))
                return json.loads(result.stdout)

            def remote_request(value):
                other.put("request.json", json.dumps(value).encode(), private=True)
                code, raw = other.command("timeout 15 " + remote_binary + " " + remote_config_path + " < " + shlex.quote(other.directory + "/request.json"), deadline=20)
                if code:
                    raise RuntimeError("remote QUIC client failed " + raw.decode(errors="replace"))
                return json.loads(raw)

            if service == "social":
                checks = social_scenario(local_request, remote_request)
                return {"passed": True,
                        "transport": "real QUIC with mutual TLS and explicit certificate pins over private IPv4",
                        "host_architecture": host.record["architecture"],
                        "client_architectures": ["Windows x86_64", other.record["architecture"]],
                        "portal_running_required": False, "checks": checks}

            one = {"operation": [1] * 16, "request": {"Submit": {"intent": {"actor": [1] * 32, "operation": [1] * 16, "expected_revision": 0, "command": "Join"}}}}
            two = {"operation": [1] * 16, "request": {"Submit": {"intent": {"actor": [2] * 32, "operation": [1] * 16, "expected_revision": 1, "command": "Join"}}}}
            first = local_request(one)
            second = remote_request(two)
            if first.get("Applied", {}).get("revision") != "1" or second.get("Applied", {}).get("revision") != "2":
                raise RuntimeError("expected two accepted cross-host joins")
            reports.extend([{"check": "windows-client-join", "reply": first}, {"check": "arm-client-join", "reply": second}])
            snapshots = [local_request({"operation": [2] * 16, "request": "Snapshot"}), remote_request({"operation": [2] * 16, "request": "Snapshot"})]
            for snapshot in snapshots:
                state = snapshot.get("Snapshot", {})
                if state.get("revision") != "2" or len(state.get("players", [])) != 2:
                    raise RuntimeError("clients did not observe the same two-player committed world")
            # Logical tick advances independently, so compare durable content and revision.
            for value in snapshots:
                value["Snapshot"].pop("tick")
            if snapshots[0] != snapshots[1]:
                raise RuntimeError("cross-host world projections diverged")
            retry = remote_request(two)
            if not retry.get("Applied", {}).get("replayed"):
                raise RuntimeError("original remote request did not replay")
            reports.extend([{"check": "shared-world-projection", "passed": True}, {"check": "remote-original-key-replay", "reply": retry}])
            def admission(key, command):
                return {"operation": [key] * 16,
                        "request": {"Admit": {"operation": [key] * 16, "command": command}}}

            # Each actor moves independently without taking a shared revision
            # from a snapshot. Retained conditional Submit remains checked above.
            with ThreadPoolExecutor(max_workers=2) as clients:
                for key in range(3, 9):
                    value = admission(key, {"Move": {"x": 1, "z": 0}})
                    a = clients.submit(local_request, value)
                    b = clients.submit(remote_request, value)
                    results = [a.result(), b.result()]
                    if not all("Applied" in result for result in results):
                        raise RuntimeError("independent execution-time movement was rejected")
                value = admission(10, {"Gather": {"resource": 0}})
                a = clients.submit(local_request, value)
                b = clients.submit(remote_request, value)
                results = [a.result(), b.result()]
            if sum("Applied" in result for result in results) != 1 or sum(result == {"Rejected": "ResourceGone"} for result in results) != 1:
                raise RuntimeError("scarce resource did not have exactly one admission winner")
            winner_request = local_request if "Applied" in results[0] else remote_request
            if not winner_request(value).get("Applied", {}).get("replayed"):
                raise RuntimeError("admission original key did not replay")
            final_states = [local_request({"operation": [11] * 16, "request": "Snapshot"})["Snapshot"],
                            remote_request({"operation": [11] * 16, "request": "Snapshot"})["Snapshot"]]
            for state in final_states:
                state.pop("tick")
                if state.get("revision") != "15" or state.get("harvested") != [0] or sum(p["materials"] for p in state.get("players", [])) != 1:
                    raise RuntimeError("admission state or material conservation mismatch")
            if final_states[0] != final_states[1]:
                raise RuntimeError("admission final projections diverged")
            reports.extend([{"check": "two-actor-execution-time-movement", "moves_per_actor": 6, "passed": True},
                            {"check": "scarce-resource-single-winner-and-original-key", "passed": True},
                            {"check": "post-admission-shared-projection", "revision": "15", "passed": True}])
        return {"passed": True, "transport": "real QUIC with mutual TLS and explicit certificate pins over private IPv4",
                "host_architecture": host.record["architecture"], "client_architectures": ["Windows x86_64", other.record["architecture"]], "checks": reports}
    finally:
        # Stop only the process whose PID this test wrote in its private directory.
        host.command("test ! -f " + shlex.quote(host.directory + "/host.pid") + " || kill -INT $(cat " + shlex.quote(host.directory + "/host.pid") + ")")
        stdout.channel.settimeout(15)
        stdout.read()
        stderr.read()
        stdout.channel.recv_exit_status()



def social_scenario(local_request, remote_request):
    """Synthetic data only. Keep payloads out of reports and validate both directions."""
    profile = "social-single-host/1"
    checks = []

    def query(client, key, variant, body):
        request = {"operation": [key] * 16,
                   "request": {variant: dict(profile=profile, **body)}}
        response = client(request)
        if response.get("profile") != profile:
            raise RuntimeError("unexpected social profile")
        encoded = json.dumps(response)
        if '"revision"' in encoded or '"message_cursor"' in encoded:
            raise RuntimeError("global social positions exposed")
        return response["reply"]

    def submit(client, key, command, replayed=False):
        reply = query(client, key, "Submit", {"operation": [key] * 16, "command": command})
        if reply != {"Accepted": {"replayed": replayed}}:
            raise RuntimeError("unexpected social admission result")

    def mailbox(client, key, scope="Direct", cursor=None):
        reply = query(client, key, "ReadMailbox", {"scope": scope, "cursor": cursor})
        if "Page" not in reply:
            raise RuntimeError("social mailbox unavailable")
        return reply["Page"]

    blocked_command = {"Direct": {"to": [2] * 32, "envelope_base64": 'V1JQIHN5bnRoZXRpYyBtYWlsYm94IHRlc3QgLyAx'}}
    if query(local_request, 1, "Submit", {"operation": [1] * 16, "command": blocked_command}) != {"Rejected": "Forbidden"}:
        raise RuntimeError("unsolicited private message admitted")
    submit(remote_request, 1, {"Follow": [1] * 32})
    unsafe = {"Direct": {"to": [2] * 32, "envelope_base64": "cHJpdmF0ZSBwbGFpbnRleHQ="}}
    if query(local_request, 99, "Submit", {"operation": [99] * 16, "command": unsafe}) != {"Rejected": "InvalidRequest"}:
        raise RuntimeError("non-synthetic payload admitted")
    if query(local_request, 100, "Lookup", {"operation": [99] * 16}) != {"Found": False}:
        raise RuntimeError("rejected payload created an accepted operation")
    checks.append({"check": "non-synthetic-payload-rejected-before-admission", "passed": True})
    submit(local_request, 1, blocked_command)
    if query(local_request, 90, "Lookup", {"operation": [1] * 16}) != {"Found": True}:
        raise RuntimeError("original key lookup failed")
    submit(local_request, 1, blocked_command, replayed=True)
    page = mailbox(remote_request, 91)
    if len(page["messages"]) != 1 or page["messages"][0]["envelope_base64"] != 'V1JQIHN5bnRoZXRpYyBtYWlsYm94IHRlc3QgLyAx':
        raise RuntimeError("Windows-to-ARM private message mismatch")
    checks.append({"check": "consent-delivery-original-key-replay", "passed": True})
    submit(local_request, 2, {"Follow": [2] * 32})
    submit(remote_request, 2, {"Direct": {"to": [1] * 32, "envelope_base64": 'V1JQIHN5bnRoZXRpYyBtYWlsYm94IHRlc3QgLyAxAA=='}})
    if [m["envelope_base64"] for m in mailbox(local_request, 92)["messages"]] != ['V1JQIHN5bnRoZXRpYyBtYWlsYm94IHRlc3QgLyAx', 'V1JQIHN5bnRoZXRpYyBtYWlsYm94IHRlc3QgLyAxAA==']:
        raise RuntimeError("ARM-to-Windows private message mismatch")
    checks.append({"check": "bidirectional-private-mailbox", "passed": True})
    # Begin after both small messages, then force the maximum-size two-plus-one page.
    cursor = mailbox(remote_request, 93)["cursor"]
    marker = b'WRP synthetic mailbox test / 1'
    payload = marker + bytes(65536 - len(marker))
    encoded = base64.b64encode(payload).decode("ascii")
    for key in (3, 4, 5):
        submit(local_request, key, {"Direct": {"to": [2] * 32, "envelope_base64": encoded}})
    first = mailbox(remote_request, 94, cursor=cursor)
    second = mailbox(remote_request, 95, cursor=first["cursor"])
    if len(first["messages"]) != 2 or len(second["messages"]) != 1:
        raise RuntimeError("maximum envelope pagination mismatch")
    if any(base64.b64decode(m["envelope_base64"], validate=True) != payload
           for m in first["messages"] + second["messages"]):
        raise RuntimeError("maximum envelope content mismatch")
    if mailbox(remote_request, 96, cursor=second["cursor"])["messages"]:
        raise RuntimeError("pagination duplicated a message")
    checks.append({"check": "maximum-envelope-pagination", "envelope_bytes": 65536,
                   "page_messages": [2, 1], "passed": True})
    stolen = query(local_request, 97, "ReadMailbox", {"scope": "Direct", "cursor": second["cursor"]})
    if stolen != {"Rejected": "InvalidCursor"}:
        raise RuntimeError("mailbox cursor accepted for another actor")
    room = [7] * 16
    scope = {"Room": room}
    submit(local_request, 6, {"CreateRoom": room})
    submit(local_request, 7, {"Post": {"room": room, "envelope_base64": 'V1JQIHN5bnRoZXRpYyBtYWlsYm94IHRlc3QgLyAx'}})
    submit(local_request, 8, {"Invite": {"room": room, "member": [2] * 32}})
    submit(remote_request, 3, {"AcceptInvite": room})
    joined = mailbox(remote_request, 98, scope=scope)
    if joined["messages"]:
        raise RuntimeError("pre-join room history exposed")
    submit(local_request, 9, {"Post": {"room": room, "envelope_base64": 'V1JQIHN5bnRoZXRpYyBtYWlsYm94IHRlc3QgLyAxAA=='}})
    if len(mailbox(remote_request, 99, scope=scope, cursor=joined["cursor"])["messages"]) != 1:
        raise RuntimeError("room message delivery failed")
    submit(remote_request, 4, {"LeaveRoom": room})
    if query(remote_request, 100, "ReadMailbox", {"scope": scope, "cursor": None}) != {"Rejected": "Forbidden"}:
        raise RuntimeError("departed room member retained read access")
    checks.append({"check": "room-history-boundary-and-leave", "passed": True})
    submit(remote_request, 5, {"Block": [1] * 32})
    visible_after_block = mailbox(remote_request, 101)["messages"]
    if any(message["envelope_base64"] == 'V1JQIHN5bnRoZXRpYyBtYWlsYm94IHRlc3QgLyAx' for message in visible_after_block):
        raise RuntimeError("blocked sender remains visible in recipient mailbox")
    denied = query(local_request, 10, "Submit", {"operation": [10] * 16, "command": blocked_command})
    if denied != {"Rejected": "Forbidden"}:
        raise RuntimeError("blocked sender admitted")
    submit(local_request, 1, blocked_command, replayed=True)
    checks.append({"check": "block-immediate-and-original-key-stable", "passed": True})
    return checks


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--prior-evidence", type=Path, required=True)
    args = parser.parse_args()
    output = args.output.resolve()
    if (ROOT / "artifacts").resolve() not in output.parents:
        parser.error("output must be inside WRP/artifacts")
    output.mkdir(parents=True, exist_ok=False)
    credentials = json.loads(os.environ.pop("WRP_VERIFY_SSH_CREDENTIALS"))
    records = json.loads(args.prior_evidence.read_text(encoding="utf-8"))["remote_hosts"]
    archive, inventory = bundle()
    report = {"schema": "wrp-rust-multihost/1", "created_utc": datetime.now(timezone.utc).isoformat(),
              "source_inventory": inventory, "source_archive_sha256": digest(archive), "hosts": [], "cleanup": [], "passed": False,
              "scope": "Rust workspace on two Linux architectures and private-IPv4 three-device QUIC world and social services. No public IPv6, independent operators, replicated authority or production account/E2EE claim."}
    remotes = []
    try:
        local_build = subprocess.run(["cargo", "build", "-p", "wrp-node", "--bins", "--locked"], cwd=ROOT,
                                     stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=1200)
        build_log = output / "local-node-build.log"
        build_log.write_bytes(local_build.stdout)
        report["local_build"] = {"exit_code": local_build.returncode, "log_file": build_log.name,
                                 "log_sha256": digest(local_build.stdout)}
        if local_build.returncode:
            raise RuntimeError("local node build failed before remote deployment")
        target = Path(os.environ.get("CARGO_TARGET_DIR", ROOT / "target"))
        local_binary = target / "debug" / ("wrp-world-client.exe" if os.name == "nt" else "wrp-world-client")
        report["local_build"]["client_binary_sha256"] = digest(local_binary.read_bytes())
        social_binary = target / "debug" / ("wrp-social-client.exe" if os.name == "nt" else "wrp-social-client")
        report["local_build"]["social_client_binary_sha256"] = digest(social_binary.read_bytes())
        for record in records:
            remote = Remote(record, credentials[record["address"]])
            remotes.append(remote)
            remote.setup(archive)
        credentials.clear()
        with ThreadPoolExecutor(max_workers=2) as pool:
            futures = {pool.submit(remote.check): remote for remote in remotes}
            for future, remote in futures.items():
                code, raw = future.result()
                filename = "rust-" + remote.record["architecture"] + ".log"
                (output / filename).write_bytes(raw)
                report["hosts"].append({"architecture": remote.record["architecture"], "exit_code": code,
                                        "log_file": filename, "log_sha256": digest(raw),
                                        "ssh_pin_matches_prior_evidence": True,
                                        "ssh_trust_limit": "original pin had no independent out-of-band confirmation"})
        if all(host["exit_code"] == 0 for host in report["hosts"]):
            report["cross_host"] = cross_host(remotes, output, local_binary)
            report["cross_host_social"] = cross_host(remotes, output, social_binary, service="social")
            report["passed"] = report["cross_host"]["passed"] and report["cross_host_social"]["passed"]
    except Exception as error:
        report["error"] = type(error).__name__ + " " + str(error)
    finally:
        for remote in remotes:
            try:
                report["cleanup"].append({"architecture": remote.record["architecture"], "removed_temporary_directory": remote.cleanup()})
            except Exception as error:
                report["cleanup"].append({"architecture": remote.record["architecture"], "error": type(error).__name__})
            remote.close()
        _, after = bundle()
        report["changed_inputs"] = sorted(name for name in set(inventory) | set(after) if inventory.get(name) != after.get(name))
        report["passed"] = report["passed"] and not report["changed_inputs"] and all(item.get("removed_temporary_directory") for item in report["cleanup"])
        (output / "verification.json").write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(json.dumps({key: report[key] for key in ("passed", "hosts", "cleanup", "changed_inputs")}, ensure_ascii=False, indent=2))
    if "error" in report:
        print(report["error"])
    return 0 if report["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
