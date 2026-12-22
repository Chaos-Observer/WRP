"""Multi-host verification harness for zero-config WRP connectivity.

Roles can be run on separate machines:
  serve   - run the rendezvous/relay (wrp-zeroconf serve) on a reachable host
  host    - run the world host, record publisher and relay tunnel host forwarder
  client  - run wrp-world-client through direct discovery or the relay tunnel
  local   - orchestrate all roles on one machine and emit verification.json
  preflight - inspect binaries, openssl and LAN address on a machine

The harness proves WRP QUIC world traffic over discovery/direct and
relay-tunnel paths. It does not create public IPv6 or multi-operator evidence.
Credentials are ephemeral synthetic test certificates generated with openssl.
"""
import argparse
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time
import uuid

ROOT = Path(__file__).resolve().parents[2]
PROFILE = "wrp-zero-config-multihost/1"
BIN_NAMES = ("wrp-zeroconf", "wrp-world-host", "wrp-world-client")


def utc_now():
    return datetime.now(timezone.utc).isoformat()


def exe_name(name):
    return name + ".exe" if os.name == "nt" else name


def find_binaries(bin_dir=None):
    candidates = []
    if bin_dir:
        candidates.append(Path(bin_dir))
    if os.environ.get("WRP_BIN_DIR"):
        candidates.append(Path(os.environ["WRP_BIN_DIR"]))
    candidates.extend([ROOT / "target" / "debug", ROOT / "target-check" / "debug"])
    for directory in candidates:
        found = {}
        for name in BIN_NAMES:
            path = directory / exe_name(name)
            if path.is_file():
                found[name] = str(path)
        if len(found) == len(BIN_NAMES):
            return found
    raise SystemExit(
        "cannot find binaries "
        + ", ".join(BIN_NAMES)
        + "; build with `cargo build -p wrp-node --bins` and pass --bin-dir"
    )


def file_sha256(path):
    digest = hashlib.sha256()
    with open(path, "rb") as stream:
        for block in iter(lambda: stream.read(1 << 20), b""):
            digest.update(block)
    return digest.hexdigest()


def detect_lan_ipv4():
    try:
        probe = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        probe.connect(("192.0.2.1", 9))
        address = probe.getsockname()[0]
        probe.close()
    except OSError:
        return None
    try:
        ip = ipaddress.ip_address(address)
    except ValueError:
        return None
    if ip.is_loopback or ip.is_link_local or ip.is_unspecified:
        return None
    return address


def free_udp_port(host="127.0.0.1"):
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe:
        probe.bind((host, 0))
        return probe.getsockname()[1]


def spawn(command, cwd=None, env=None):
    return subprocess.Popen(
        [str(part) for part in command],
        cwd=cwd,
        env=env,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )


def read_json_line(process, timeout=20.0):
    box = {}

    def reader():
        try:
            box["line"] = process.stdout.readline()
        except Exception as error:  # pragma: no cover - defensive
            box["error"] = str(error)

    thread = threading.Thread(target=reader, daemon=True)
    thread.start()
    thread.join(timeout)
    if thread.is_alive():
        raise RuntimeError("timed out reading process output")
    if "error" in box:
        raise RuntimeError(box["error"])
    line = box.get("line", "")
    if not line.strip():
        stderr = ""
        if process.stderr is not None:
            try:
                stderr = process.stderr.read()
            except Exception:
                stderr = ""
        raise RuntimeError(
            f"process produced no output (exit={process.poll()}): {stderr[:500]}"
        )
    return json.loads(line)


def stop_process(process):
    if process is None or process.poll() is not None:
        return
    try:
        process.terminate()
        process.wait(timeout=5)
    except Exception:
        try:
            process.kill()
            process.wait(timeout=5)
        except Exception:
            pass


def openssl_command(args):
    result = subprocess.run(
        ["openssl"] + args, capture_output=True, text=True, timeout=60
    )
    if result.returncode != 0:
        raise RuntimeError(
            "openssl failed: " + " ".join(args) + "\n" + result.stderr[:500]
        )


def generate_credentials(workdir: Path, days: int = 2):
    required = [
        workdir / name
        for name in (
            "host.cert.der",
            "host.key.der",
            "client.cert.der",
            "client.key.der",
        )
    ]
    if all(path.is_file() for path in required):
        return
    workdir.mkdir(parents=True, exist_ok=True)
    for name in ("host", "client"):
        cert_pem = workdir / f"{name}.cert.pem"
        key_pem = workdir / f"{name}.key.pem"
        openssl_command(
            [
                "req",
                "-x509",
                "-newkey",
                "ec",
                "-pkeyopt",
                "ec_paramgen_curve:prime256v1",
                "-nodes",
                "-keyout",
                str(key_pem),
                "-out",
                str(cert_pem),
                "-days",
                str(days),
                "-subj",
                "/CN=localhost",
                "-addext",
                "subjectAltName=DNS:localhost",
                "-addext",
                "basicConstraints=critical,CA:FALSE",
                "-addext",
                "keyUsage=digitalSignature",
                "-addext",
                "extendedKeyUsage=serverAuth,clientAuth",
            ]
        )
        openssl_command(
            [
                "x509",
                "-in",
                str(cert_pem),
                "-outform",
                "DER",
                "-out",
                str(workdir / f"{name}.cert.der"),
            ]
        )
        openssl_command(
            [
                "pkcs8",
                "-topk8",
                "-nocrypt",
                "-in",
                str(key_pem),
                "-outform",
                "DER",
                "-out",
                str(workdir / f"{name}.key.der"),
            ]
        )


class HostStack:
    def __init__(
        self,
        workdir: Path,
        binaries: dict,
        relay: str,
        session: str,
        advertise_ip=None,
        world_bind="0.0.0.0:0",
        host_id="alice",
        tunnel_id="alice-tunnel",
        client_id="bob",
        record=True,
        turn=None,
    ):
        self.workdir = Path(workdir)
        self.binaries = binaries
        self.relay = relay
        self.session = session
        self.advertise_ip = advertise_ip
        self.world_bind = world_bind
        self.host_id = host_id
        self.tunnel_id = tunnel_id
        self.client_id = client_id
        self.record = record
        self.turn = turn
        self.children = []
        self.info = None

    def start(self):
        self.workdir.mkdir(parents=True, exist_ok=True)
        generate_credentials(self.workdir)
        host_config = {
            "bind": self.world_bind,
            "world": [5] * 32,
            "database": "world.sqlite",
            "certificate": "host.cert.der",
            "private_key": "host.key.der",
            "peers": [{"certificate": "client.cert.der", "actor": [1] * 32}],
        }
        (self.workdir / "host.json").write_text(json.dumps(host_config), encoding="utf-8")
        host = spawn(
            [self.binaries["wrp-world-host"], self.workdir / "host.json"],
            cwd=self.workdir,
        )
        self.children.append(host)
        ready = read_json_line(host, timeout=25)
        if not ready.get("ready"):
            raise RuntimeError(f"world host not ready: {ready}")
        host_address = ready["address"]
        host_port = int(host_address.rsplit(":", 1)[1])

        ip = self.advertise_ip or detect_lan_ipv4() or "127.0.0.1"
        self.advertise_ip = ip
        allow_loopback = ipaddress.ip_address(ip).is_loopback
        candidate = {
            "scope": "near-local",
            "address": ip,
            "port": str(host_port),
            "priority": "250",
            "generation": "1",
        }
        invite = {
            "profile": "wrp-zero-config/1",
            "node_id": self.host_id,
            "candidates": [candidate],
        }
        (self.workdir / "invite.json").write_text(json.dumps(invite), encoding="utf-8")

        if self.record:
            publisher = spawn(
                [
                    self.binaries["wrp-zeroconf"],
                    "node",
                    "--id",
                    self.host_id,
                    "--listen",
                    "127.0.0.1:0",
                    "--rendezvous",
                    self.relay,
                    "--advertise",
                    f"{ip}:{host_port}",
                ],
                cwd=self.workdir,
            )
            self.children.append(publisher)
            published = read_json_line(publisher, timeout=15)
            if published.get("event") != "ready":
                raise RuntimeError(f"record publisher not ready: {published}")

        tunnel_target = f"127.0.0.1:{host_port}"
        tunnel_command = [
            self.binaries["wrp-zeroconf"],
            "tunnel-host",
            "--id",
            self.tunnel_id,
            "--relay",
            self.relay,
            "--target",
            tunnel_target,
            "--listen",
            "127.0.0.1:0",
        ]
        if self.session != "auto":
            tunnel_command.extend(["--session", self.session])
        tunnel = spawn(tunnel_command, cwd=self.workdir)
        self.children.append(tunnel)
        tunnel_ready = read_json_line(tunnel, timeout=15)
        if tunnel_ready.get("event") != "tunnel-host-ready":
            raise RuntimeError(f"tunnel host not ready: {tunnel_ready}")

        # When a TURN server is configured, allocate a host-side TURN relayed
        # address so a host behind NAT is reachable without inbound ports.
        if self.turn:
            turn_host = spawn(
                [
                    self.binaries["wrp-zeroconf"],
                    "turn-host",
                    "--server",
                    self.turn["server"],
                    "--username",
                    self.turn["username"],
                    "--password",
                    self.turn["password"],
                    "--realm",
                    self.turn["realm"],
                    "--target",
                    tunnel_target,
                ],
                cwd=self.workdir,
            )
            self.children.append(turn_host)
            turn_ready = read_json_line(turn_host, timeout=20)
            if turn_ready.get("event") != "turn-host-ready":
                raise RuntimeError(f"turn host not ready: {turn_ready}")
            self.turn = dict(self.turn, peer_address=turn_ready["relayed"])

        self.info = {
            "host_id": self.host_id,
            "tunnel_id": self.tunnel_id,
            "client_id": self.client_id,
            "relay": self.relay,
            "session": self.session,
            "direct_address": f"{ip}:{host_port}",
            "advertise_ip": ip,
            "host_bind_address": host_address,
            "allow_loopback": allow_loopback,
            "world": [5] * 32,
            "actor": [1] * 32,
            "invite": invite,
            "tunnel_target": tunnel_target,
            "turn": self.turn,
            "certificates": {
                "certificate": "client.cert.der",
                "private_key": "client.key.der",
                "server_certificate": "host.cert.der",
            },
        }
        (self.workdir / "client-info.json").write_text(
            json.dumps(self.info, indent=2), encoding="utf-8"
        )
        return self.info

    def stop(self):
        for child in reversed(self.children):
            stop_process(child)
        self.children.clear()


def write_client_files(info, workdir: Path):
    workdir.mkdir(parents=True, exist_ok=True)
    for name in ("client.cert.der", "client.key.der", "host.cert.der"):
        if not (workdir / name).is_file():
            raise RuntimeError(
                f"missing {name} in {workdir}; copy it from the host workdir"
            )
    (workdir / "invite.json").write_text(json.dumps(info["invite"]), encoding="utf-8")
    client_config = {
        "actor": info["actor"],
        "bind": "0.0.0.0:0",
        "server_address": info["direct_address"],
        "server_name": "localhost",
        "world": info["world"],
        "certificate": info["certificates"]["certificate"],
        "private_key": info["certificates"]["private_key"],
        "server_certificate": info["certificates"]["server_certificate"],
    }
    (workdir / "client.json").write_text(json.dumps(client_config), encoding="utf-8")


def discovery_for(info, mode):
    tunnel = {
        "relay": info["relay"],
        "node_id": info["client_id"],
        "session": info["session"],
        "peer": info["tunnel_id"],
        "local_bind": "127.0.0.1:0",
    }
    allow_loopback = bool(info.get("allow_loopback"))
    if mode == "turn":
        turn = info.get("turn")
        if not turn:
            raise RuntimeError("TURN mode requires --turn-server settings in host info")
        return {
            "peer": info["host_id"],
            "turn": {
                "server": turn["server"],
                "username": turn["username"],
                "password": turn["password"],
                "realm": turn["realm"],
                "peer_address": turn.get("peer_address") or info["direct_address"],
                "local_bind": "127.0.0.1:0",
            },
            "timeout_ms": 800,
        }
    if mode == "direct":
        return {
            "invite_file": "invite.json",
            "peer": info["host_id"],
            "allow_loopback": allow_loopback,
            "timeout_ms": 800,
        }
    if mode == "tunnel":
        return {"peer": info["host_id"], "tunnel": tunnel, "timeout_ms": 800}
    if mode == "rendezvous":
        return {
            "rendezvous": [info["relay"]],
            "peer": info["host_id"],
            "allow_loopback": allow_loopback,
            "timeout_ms": 800,
        }
    if mode == "auto":
        return {
            "rendezvous": [info["relay"]],
            "peer": info["host_id"],
            "allow_loopback": allow_loopback,
            "timeout_ms": 800,
            "tunnel": tunnel,
        }
    raise ValueError(f"unknown mode {mode!r}")


def run_client(info, workdir, mode, binaries, operation=None):
    write_client_files(info, workdir)
    discovery = discovery_for(info, mode)
    discovery_path = workdir / f"discovery-{mode}.json"
    discovery_path.write_text(json.dumps(discovery), encoding="utf-8")
    request = {
        "operation": operation or [9] * 16,
        "request": "Describe",
    }
    started = time.time()
    result = {"mode": mode, "started_utc": utc_now()}
    try:
        completed = subprocess.run(
            [
                binaries["wrp-world-client"],
                str(workdir / "client.json"),
                str(discovery_path),
            ],
            cwd=workdir,
            input=json.dumps(request),
            capture_output=True,
            text=True,
            timeout=30,
        )
        elapsed = round((time.time() - started) * 1000, 1)
        output = None
        try:
            output = json.loads(completed.stdout.strip().splitlines()[-1])
        except Exception:
            output = None
        passed = (
            completed.returncode == 0
            and isinstance(output, dict)
            and "Description" in output
        )
        result.update(
            {
                "passed": passed,
                "elapsed_ms": elapsed,
                "returncode": completed.returncode,
                "stdout": completed.stdout[:800],
                "stderr": completed.stderr[:800],
                "direct_address": info["direct_address"],
                "relay": info["relay"],
            }
        )
    except subprocess.TimeoutExpired as error:
        result.update(
            {
                "passed": False,
                "elapsed_ms": round((time.time() - started) * 1000, 1),
                "error": f"client timed out: {error}",
            }
        )
    return result


def command_serve(args):
    binaries = find_binaries(args.bin_dir)
    command = [binaries["wrp-zeroconf"], "serve", "--listen", args.listen]
    for key in args.trust_key or []:
        command.extend(["--trust-key", key])
    print(
        json.dumps(
            {
                "event": "starting",
                "profile": PROFILE,
                "command": command,
            }
        ),
        flush=True,
    )
    process = subprocess.Popen(command)
    try:
        return process.wait()
    except KeyboardInterrupt:
        stop_process(process)
        return 0


def command_turn_serve(args):
    binaries = find_binaries(args.bin_dir)
    command = [
        binaries["wrp-zeroconf"],
        "turn-server",
        "--listen",
        args.listen,
        "--public-ip",
        args.public_ip,
        "--realm",
        args.realm,
        "--relay-bind",
        args.relay_bind,
    ]
    if not args.user:
        args.user = ["wrp-user=wrp-pass"]
    for item in args.user:
        command.extend(["--user", item])
    process = subprocess.Popen(command)
    try:
        return process.wait()
    except KeyboardInterrupt:
        stop_process(process)
        return 0


def command_host(args):
    binaries = find_binaries(args.bin_dir)
    workdir = Path(args.workdir).resolve()
    session = args.session or "auto"
    turn = None
    if args.turn_server:
        turn = {
            "server": args.turn_server,
            "username": args.turn_username,
            "password": args.turn_password,
            "realm": args.turn_realm,
        }
    stack = HostStack(
        workdir=workdir,
        binaries=binaries,
        relay=args.relay,
        session=session,
        advertise_ip=args.advertise_ip,
        world_bind=args.world_bind,
        host_id=args.host_id,
        tunnel_id=args.tunnel_id,
        client_id=args.client_id,
        record=not args.no_record,
        turn=turn,
    )
    try:
        info = stack.start()
        print(
            json.dumps(
                {
                    "event": "host-ready",
                    "profile": PROFILE,
                    "workdir": str(workdir),
                    "info": info,
                    "copy_to_client": [
                        "client-info.json",
                        "client.cert.der",
                        "client.key.der",
                        "host.cert.der",
                    ],
                }
            ),
            flush=True,
        )
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        return 0
    finally:
        stack.stop()


def command_client(args):
    binaries = find_binaries(args.bin_dir)
    workdir = Path(args.workdir).resolve()
    info = json.loads(Path(args.info).read_text(encoding="utf-8"))
    if "info" in info:
        info = info["info"]
    if args.mode == "all":
        modes = ["direct", "tunnel", "auto"]
        if info.get("turn"):
            modes.append("turn")
    else:
        modes = [args.mode]
    results = [run_client(info, workdir, mode, binaries) for mode in modes]
    passed = all(item["passed"] for item in results)
    print(
        json.dumps(
            {
                "event": "client-result",
                "profile": PROFILE,
                "passed": passed,
                "results": results,
            }
        ),
        flush=True,
    )
    return 0 if passed else 1


def command_local(args):
    binaries = find_binaries(args.bin_dir)
    keep = bool(args.workdir) or args.keep
    workdir = Path(args.workdir) if args.workdir else Path(
        tempfile.mkdtemp(prefix="wrp-zeroconf-multihost-")
    )
    workdir = workdir.resolve()
    workdir.mkdir(parents=True, exist_ok=True)
    report = {
        "profile": PROFILE,
        "generated_utc": utc_now(),
        "topology": "local-multiprocess",
        "checks": [],
    }
    serve = None
    stack = None
    allowed_modes = [mode for mode in args.modes.split(",") if mode]
    try:
        relay_port = free_udp_port()
        relay = f"127.0.0.1:{relay_port}"
        serve = spawn(
            [binaries["wrp-zeroconf"], "serve", "--listen", relay],
            cwd=workdir,
        )
        listening = read_json_line(serve, timeout=15)
        if listening.get("event") != "listening":
            raise RuntimeError(f"relay not listening: {listening}")

        lan = args.advertise_ip or detect_lan_ipv4()
        if lan:
            advertise_ip = lan
            world_bind = "0.0.0.0:0"
            scope = "lan-address-same-machine"
        else:
            advertise_ip = "127.0.0.1"
            world_bind = "127.0.0.1:0"
            scope = "loopback-same-machine"
        session = "auto"
        turn = None
        turn_server = None
        if "turn" in allowed_modes:
            turn_port = free_udp_port()
            turn = {
                "server": f"127.0.0.1:{turn_port}",
                "username": "wrp-user",
                "password": "wrp-pass",
                "realm": "wrp-local",
            }
            turn_server = spawn(
                [
                    binaries["wrp-zeroconf"],
                    "turn-server",
                    "--listen",
                    turn["server"],
                    "--public-ip",
                    "127.0.0.1",
                    "--realm",
                    turn["realm"],
                    "--user",
                    f"{turn['username']}={turn['password']}",
                ],
                cwd=workdir,
            )
            turn_listening = read_json_line(turn_server, timeout=15)
            if turn_listening.get("event") != "turn-listening":
                raise RuntimeError(f"turn server not listening: {turn_listening}")
        stack = HostStack(
            workdir=workdir,
            binaries=binaries,
            relay=relay,
            session=session,
            advertise_ip=advertise_ip,
            world_bind=world_bind,
            turn=turn,
        )
        info = stack.start()
        report["environment"] = {
            "platform": sys.platform,
            "python": sys.version.split()[0],
            "binaries": {
                name: {"path": path, "sha256": file_sha256(path)}
                for name, path in binaries.items()
            },
            "relay": relay,
            "turn_server": turn["server"] if turn else None,
            "advertise_ip": advertise_ip,
            "session": session,
            "workdir": str(workdir),
        }
        for mode in allowed_modes:
            outcome = run_client(info, workdir, mode, binaries)
            scope_text = {
                "direct": scope
                + " (QUIC direct via invite; direct address "
                + info["direct_address"]
                + ")",
                "rendezvous": scope
                + " (QUIC direct via rendezvous record lookup)",
                "tunnel": "relay-tunnel over UDP relay (world client -> tunnel client -> relay -> tunnel host -> world host)",
                "turn": "standard TURN (RFC 8656) dual allocation (client turn forwarder -> TURN relay -> host turn-host forwarder -> world host)",
                "auto": scope + " with relay tunnel fallback configured",
            }.get(mode, mode)
            outcome["scope"] = scope_text
            report["checks"].append(outcome)
        report["passed"] = all(item["passed"] for item in report["checks"])
        report["honesty"] = {
            "physical_hosts": 1,
            "public_ipv6": False,
            "note": "Single-machine multi-process verification. Cross-host use the host/serve/client subcommands on separate machines; public IPv6 N2 and multi-operator acceptance remain separate evidence.",
        }
        report["finished_utc"] = utc_now()
        output = Path(args.output) if args.output else workdir / "verification.json"
        output.parent.mkdir(parents=True, exist_ok=True)
        output.write_text(json.dumps(report, indent=2), encoding="utf-8")
        print(
            json.dumps(
                {
                    "event": "local-result",
                    "profile": PROFILE,
                    "passed": report["passed"],
                    "checks": [
                        {"mode": item["mode"], "passed": item["passed"]}
                        for item in report["checks"]
                    ],
                    "report": str(output),
                }
            ),
            flush=True,
        )
        return 0 if report["passed"] else 1
    finally:
        if stack is not None:
            stack.stop()
        stop_process(serve)
        if "turn_server" in locals() and turn_server is not None:
            stop_process(turn_server)
        if not keep:
            shutil.rmtree(workdir, ignore_errors=True)


def command_preflight(args):
    binaries = None
    binaries_error = None
    try:
        binaries = find_binaries(args.bin_dir)
    except SystemExit as error:
        binaries_error = str(error)
    openssl_version = None
    try:
        result = subprocess.run(
            ["openssl", "version"], capture_output=True, text=True, timeout=10
        )
        if result.returncode == 0:
            openssl_version = result.stdout.strip()
    except Exception:
        pass
    print(
        json.dumps(
            {
                "profile": "wrp-zero-config-multihost-preflight/1",
                "platform": sys.platform,
                "python": sys.version.split()[0],
                "lan_ipv4": detect_lan_ipv4(),
                "openssl": openssl_version,
                "binaries": binaries,
                "binaries_error": binaries_error,
            },
            indent=2,
        )
    )
    return 0 if binaries else 2


def build_parser():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)

    turn_serve = sub.add_parser("turn-serve", help="run standard TURN server on a reachable host")
    turn_serve.add_argument("--listen", default="0.0.0.0:3478")
    turn_serve.add_argument("--public-ip", required=True)
    turn_serve.add_argument("--realm", default="wrp-zero-config")
    turn_serve.add_argument("--user", action="append", default=[])
    turn_serve.add_argument("--relay-bind", default="0.0.0.0")
    turn_serve.add_argument("--bin-dir")
    turn_serve.set_defaults(func=command_turn_serve)

    serve = sub.add_parser("serve", help="run rendezvous/relay on a reachable host")
    serve.add_argument("--listen", default="0.0.0.0:9000")
    serve.add_argument("--trust-key", action="append")
    serve.add_argument("--bin-dir")
    serve.set_defaults(func=command_serve)

    host = sub.add_parser("host", help="run world host, record publisher and tunnel host")
    host.add_argument("--workdir", required=True)
    host.add_argument("--relay", required=True)
    host.add_argument("--session")
    host.add_argument("--advertise-ip")
    host.add_argument("--world-bind", default="0.0.0.0:0")
    host.add_argument("--host-id", default="alice")
    host.add_argument("--tunnel-id", default="alice-tunnel")
    host.add_argument("--client-id", default="bob")
    host.add_argument("--no-record", action="store_true")
    host.add_argument("--turn-server")
    host.add_argument("--turn-username", default="wrp-user")
    host.add_argument("--turn-password", default="wrp-pass")
    host.add_argument("--turn-realm", default="wrp-zero-config")
    host.add_argument("--bin-dir")
    host.set_defaults(func=command_host)

    client = sub.add_parser("client", help="run world client through discovery/tunnel")
    client.add_argument("--workdir", required=True)
    client.add_argument("--info", required=True)
    client.add_argument(
        "--mode", choices=["direct", "rendezvous", "tunnel", "turn", "auto", "all"], default="all"
    )
    client.add_argument("--bin-dir")
    client.set_defaults(func=command_client)

    local = sub.add_parser("local", help="orchestrate all roles on one machine")
    local.add_argument("--output")
    local.add_argument("--workdir")
    local.add_argument("--bin-dir")
    local.add_argument("--advertise-ip")
    local.add_argument("--modes", default="rendezvous,tunnel,turn")
    local.add_argument("--keep", action="store_true")
    local.set_defaults(func=command_local)

    preflight = sub.add_parser("preflight", help="inspect machine prerequisites")
    preflight.add_argument("--bin-dir")
    preflight.set_defaults(func=command_preflight)
    return parser


def main():
    parser = build_parser()
    args = parser.parse_args()
    try:
        return args.func(args)
    except KeyboardInterrupt:
        return 130


if __name__ == "__main__":
    sys.exit(main())
