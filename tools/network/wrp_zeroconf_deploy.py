#!/usr/bin/env python3
"""Persistent zero-config WRP connectivity deployment helper.

Roles (subcommands):
  host    - start world host, rendezvous/relay, relay tunnel host, TURN
            server/host and record publisher on this machine, then write a
            portable join bundle for other machines.
  relay   - start rendezvous/relay + TURN server only (for a reachable VPS).
  join    - connect from a join bundle on a second machine using
            wrp-world-client (Describe over discovery/tunnel/TURN).
  status  - report recorded processes and optionally run a local probe.
  stop    - stop all processes recorded in the deployment state file.

The helper never edits firewall or router configuration. It writes a firewall
script next to the deployment state; run it as administrator/root once if the
second machine cannot reach the UDP ports.
"""
from __future__ import annotations

import argparse
from datetime import datetime, timezone
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import secrets
import shutil
import signal
import socket
import subprocess
import sys
import time
import zipfile

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(Path(__file__).resolve().parent))
import verify_zero_config_multihost as mh  # noqa: E402

PROFILE = "wrp-zero-config-deploy/1"
CREDENTIAL_DAYS = 3650
DEFAULT_DIR = ROOT / "deploy" / "zeroconf"
DEFAULT_REALM = "wrp-zero-config"
DEFAULT_TURN_USER = "wrp-user"
JOIN_REQUEST = {"operation": [9] * 16, "request": "Describe"}


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def host_port(host: str, port: int) -> str:
    return f"[{host}]:{port}" if ":" in host and not host.startswith("[") else f"{host}:{port}"


def listen_port(text: str) -> int:
    try:
        port = int(text.rsplit(":", 1)[1])
    except (IndexError, ValueError):
        raise SystemExit(f"invalid HOST:PORT value: {text!r}")
    if not 0 < port < 65536:
        raise SystemExit(f"invalid port in {text!r}")
    return port


def scope_for(address: str) -> str:
    ip = ipaddress.ip_address(address)
    if ip.is_loopback or ip.is_private:
        return "near-local"
    return "global-v6" if ip.version == 6 else "ipv4"


def resolve_public_host(host: str | None) -> str | None:
    if not host:
        return None
    try:
        return str(ipaddress.ip_address(host))
    except ValueError:
        pass
    try:
        infos = socket.getaddrinfo(host, None, socket.AF_INET, socket.SOCK_DGRAM)
    except OSError:
        return None
    return infos[0][4][0] if infos else None


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as stream:
        for block in iter(lambda: stream.read(1 << 20), b""):
            digest.update(block)
    return digest.hexdigest()


def pid_alive(pid: int) -> bool:
    if not isinstance(pid, int) or pid <= 0:
        return False
    if os.name == "nt":
        import ctypes

        kernel32 = ctypes.windll.kernel32
        kernel32.OpenProcess.argtypes = [ctypes.c_uint32, ctypes.c_int, ctypes.c_uint32]
        kernel32.OpenProcess.restype = ctypes.c_void_p
        kernel32.GetExitCodeProcess.argtypes = [ctypes.c_void_p, ctypes.POINTER(ctypes.c_ulong)]
        kernel32.GetExitCodeProcess.restype = ctypes.c_int
        kernel32.CloseHandle.argtypes = [ctypes.c_void_p]
        kernel32.CloseHandle.restype = ctypes.c_int
        handle = kernel32.OpenProcess(0x1000, 0, pid)
        if not handle:
            return False
        try:
            code = ctypes.c_ulong()
            if kernel32.GetExitCodeProcess(handle, ctypes.byref(code)):
                return code.value == 259
            return False
        finally:
            kernel32.CloseHandle(handle)
    try:
        os.kill(pid, 0)
        return True
    except OSError:
        return False


def terminate_pid(pid: int, timeout: float = 5.0) -> bool:
    if not pid_alive(pid):
        return False
    if os.name == "nt":
        try:
            subprocess.run(
                ["taskkill", "/PID", str(pid), "/T", "/F"],
                capture_output=True,
                timeout=15,
            )
        except Exception:
            pass
    else:
        try:
            os.kill(pid, signal.SIGTERM)
        except OSError:
            return False
        deadline = time.time() + timeout
        while time.time() < deadline:
            if not pid_alive(pid):
                return True
            time.sleep(0.1)
        try:
            os.kill(pid, signal.SIGKILL)
        except OSError:
            pass
    deadline = time.time() + timeout
    while time.time() < deadline:
        if not pid_alive(pid):
            return True
        time.sleep(0.1)
    return not pid_alive(pid)


def stop_processes(processes: list[dict]) -> list[int]:
    stopped = []
    for record in reversed(processes):
        pid = record.get("pid")
        if isinstance(pid, int) and terminate_pid(pid):
            stopped.append(pid)
    return stopped


def load_state(path: Path):
    if not path.is_file():
        return None
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as error:
        raise SystemExit(f"cannot read deployment state {path}: {error}")


def spawn_detached(command: list, cwd: Path, log_path: Path) -> int:
    log_path.parent.mkdir(parents=True, exist_ok=True)
    with open(log_path, "ab") as log:
        kwargs = {
            "cwd": str(cwd),
            "stdin": subprocess.DEVNULL,
            "stdout": log,
            "stderr": subprocess.STDOUT,
            "close_fds": True,
        }
        if os.name == "nt":
            kwargs["creationflags"] = (
                subprocess.DETACHED_PROCESS | subprocess.CREATE_NEW_PROCESS_GROUP
            )
        else:
            kwargs["start_new_session"] = True
        process = subprocess.Popen([str(part) for part in command], **kwargs)
    return process.pid


def read_log_tail(path: Path, limit: int = 1200) -> str:
    try:
        data = path.read_bytes()
    except OSError:
        return ""
    return data[-limit:].decode("utf-8", "replace").strip()


def wait_log_event(
    log_path: Path,
    offset: int,
    predicate,
    timeout: float,
    pid: int,
    label: str,
) -> dict:
    deadline = time.time() + timeout
    position = offset
    pending = ""
    while time.time() < deadline:
        try:
            with open(log_path, "rb") as stream:
                stream.seek(position)
                chunk = stream.read()
                position = stream.tell()
        except OSError:
            chunk = b""
        if chunk:
            pending += chunk.decode("utf-8", "replace")
            lines = pending.split("\n")
            pending = lines.pop()
            for line in lines:
                line = line.strip()
                if not line.startswith("{"):
                    continue
                try:
                    event = json.loads(line)
                except ValueError:
                    continue
                if predicate(event):
                    return event
        if not pid_alive(pid):
            raise RuntimeError(
                f"{label} exited before it became ready: {read_log_tail(log_path)}"
            )
        time.sleep(0.08)
    raise RuntimeError(
        f"{label} was not ready within {timeout:.0f}s: {read_log_tail(log_path)}"
    )


def launch(
    processes: list[dict],
    label: str,
    command: list,
    cwd: Path,
    logs_dir: Path,
    predicate,
    timeout: float = 20.0,
) -> tuple[dict, dict]:
    log_path = logs_dir / f"{label}.log"
    log_path.parent.mkdir(parents=True, exist_ok=True)
    offset = log_path.stat().st_size if log_path.exists() else 0
    pid = spawn_detached(command, cwd, log_path)
    record = {
        "name": label,
        "pid": pid,
        "command": [str(part) for part in command],
        "log": str(log_path),
    }
    processes.append(record)
    event = wait_log_event(log_path, offset, predicate, timeout, pid, label)
    return record, event


def is_admin() -> bool:
    if os.name == "nt":
        import ctypes

        try:
            return bool(ctypes.windll.shell32.IsUserAnAdmin())
        except Exception:
            return False
    return hasattr(os, "geteuid") and os.geteuid() == 0


def prepare_firewall(root: Path, binaries: dict) -> dict:
    programs = [
        ("wrp-zeroconf", binaries["wrp-zeroconf"]),
        ("wrp-world-host", binaries["wrp-world-host"]),
    ]
    elevated = is_admin()
    if os.name == "nt":
        script = root / "firewall.ps1"
        lines = [
            "# Run once in an elevated PowerShell if another machine cannot reach this host.",
            "$ErrorActionPreference = 'Stop'",
        ]
        for name, program in programs:
            rule = f"WRP zero-config {name}"
            escaped = program.replace("'", "''")
            lines.append(
                f"if (-not (Get-NetFirewallRule -DisplayName '{rule}' -ErrorAction SilentlyContinue)) {{ "
                f"New-NetFirewallRule -DisplayName '{rule}' -Direction Inbound -Action Allow "
                f"-Profile Any -Program '{escaped}' | Out-Null }}"
            )
        script.write_text("\n".join(lines) + "\n", encoding="utf-8")
        if elevated:
            applied = False
            try:
                completed = subprocess.run(
                    [
                        "powershell",
                        "-NoProfile",
                        "-ExecutionPolicy",
                        "Bypass",
                        "-File",
                        str(script),
                    ],
                    capture_output=True,
                    timeout=60,
                )
                applied = completed.returncode == 0
            except Exception:
                applied = False
            return {
                "applied": applied,
                "script": str(script),
                "note": "Windows inbound UDP rules for wrp-zeroconf and wrp-world-host",
            }
        return {
            "applied": False,
            "script": str(script),
            "note": (
                "Run in an elevated PowerShell once: "
                f"powershell -NoProfile -ExecutionPolicy Bypass -File \"{script}\""
            ),
        }
    script = root / "firewall.sh"
    script.write_text(
        "#!/bin/sh\n"
        "# Allow inbound WRP zero-config traffic (UDP 9000 relay, 3478 TURN, 7810 world, 49152-65535 TURN relay)\n"
        "ufw allow 9000/udp\nufw allow 3478/udp\nufw allow 7810/udp\nufw allow 49152:65535/udp\n",
        encoding="utf-8",
    )
    return {
        "applied": False,
        "script": str(script),
        "note": "Run as root once if another machine cannot reach this host: sh firewall.sh",
    }


HOST_CREDENTIALS = ("client.cert.der", "client.key.der", "host.cert.der")


def write_bundle(root: Path, info: dict) -> dict:
    bundle_dir = root / "bundle"
    if bundle_dir.exists():
        shutil.rmtree(bundle_dir)
    bundle_dir.mkdir(parents=True, exist_ok=True)
    host_dir = root / "host"
    for name in HOST_CREDENTIALS:
        shutil.copy2(host_dir / name, bundle_dir / name)

    host_id = info["host_id"]
    advertise_ip = info["advertise_ip"]
    allow_loopback = ipaddress.ip_address(advertise_ip).is_loopback
    world_port = info["world_port"]
    invite = {
        "profile": "wrp-zero-config/1",
        "node_id": host_id,
        "candidates": [
            {
                "scope": scope_for(advertise_ip),
                "address": advertise_ip,
                "port": str(world_port),
                "priority": "250",
                "generation": "1",
            }
        ],
    }
    (bundle_dir / "invite.json").write_text(json.dumps(invite), encoding="utf-8")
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
    (bundle_dir / "client.json").write_text(
        json.dumps(client_config, indent=2), encoding="utf-8"
    )
    tunnel = {
        "relay": info["relay"],
        "node_id": info["client_id"],
        "session": info["session"],
        "peer": info["tunnel_id"],
        "local_bind": "127.0.0.1:0",
    }
    turn = None
    if info.get("turn"):
        source = info["turn"]
        turn = {
            "server": source["server"],
            "username": source["username"],
            "password": source["password"],
            "realm": source["realm"],
            "host_id": info["host_id"],
            "peer_address": source["peer_address"],
            "local_bind": "127.0.0.1:0",
        }
    base = {"peer": host_id, "timeout_ms": 1200}
    if allow_loopback:
        base["allow_loopback"] = True
    discoveries = {
        "direct": dict(base, invite_file="invite.json"),
        "tunnel": dict(base, tunnel=tunnel),
        "auto": dict(base, rendezvous=[info["relay"]], tunnel=tunnel),
    }
    if turn:
        discoveries["turn"] = dict(base, turn=turn)
        discoveries["auto"]["turn"] = turn
    for mode, config in discoveries.items():
        (bundle_dir / f"discovery-{mode}.json").write_text(
            json.dumps(config, indent=2), encoding="utf-8"
        )

    info_doc = dict(info)
    info_doc["profile"] = PROFILE
    (bundle_dir / "host-info.json").write_text(
        json.dumps(info_doc, indent=2), encoding="utf-8"
    )
    join_command = (
        "python tools/network/wrp_zeroconf_deploy.py join --bundle join-bundle.zip "
        f"--workdir client-{info['client_id']} --mode auto"
    )
    modes = "auto, direct, tunnel" + (", turn" if turn else "")
    notes = [
        "WRP zero-config join bundle",
        f"generated_utc: {info['generated_utc']}",
        f"host_id: {host_id}",
        f"direct_address: {info['direct_address']}",
        f"relay: {info['relay']}",
        f"modes: {modes}",
        "",
        "On the second machine (after `git pull` on branch wrp-v1-alpha):",
        "  cargo build --locked -p wrp-node --bins",
        f"  {join_command}",
        "Continuous probe: append `--watch 10` to the join command.",
        "",
        "Same LAN: this bundle is sufficient (run the firewall script once on the host).",
        f"STUN binding probe endpoint (multiplexed on the relay port): {info['relay']}",
        "Different networks: first run `host` without --relay-addr then a reachable",
        "`relay` deployment on a public VPS, or pass --relay-addr HOST:PORT",
        "(--turn-server HOST:PORT --turn-password PW when using its TURN server),",
        "and re-copy the regenerated join-bundle.zip.",
        "Credentials in this bundle are synthetic per-deployment secrets; do not commit or publish them.",
    ]
    (bundle_dir / "JOIN.txt").write_text("\n".join(notes) + "\n", encoding="utf-8")
    zip_path = root / "join-bundle.zip"
    if zip_path.exists():
        zip_path.unlink()
    shutil.make_archive(str(root / "join-bundle"), "zip", root_dir=str(bundle_dir))
    return {
        "dir": str(bundle_dir),
        "zip": str(zip_path),
        "join_command": join_command,
    }


def run_single(binaries: dict, workdir: Path, mode: str) -> dict:
    discovery = workdir / f"discovery-{mode}.json"
    if not discovery.is_file():
        return {"mode": mode, "passed": False, "error": f"bundle has no {discovery.name}"}
    started = time.time()
    report = {"mode": mode}
    try:
        completed = subprocess.run(
            [
                binaries["wrp-world-client"],
                str(workdir / "client.json"),
                str(discovery),
            ],
            cwd=str(workdir),
            input=json.dumps(JOIN_REQUEST),
            capture_output=True,
            text=True,
            timeout=40,
        )
        elapsed = round((time.time() - started) * 1000, 1)
        output = None
        lines = [line for line in completed.stdout.splitlines() if line.strip()]
        if lines:
            try:
                output = json.loads(lines[-1])
            except ValueError:
                output = None
        passed = (
            completed.returncode == 0
            and isinstance(output, dict)
            and "Description" in output
        )
        report.update(
            {
                "passed": passed,
                "elapsed_ms": elapsed,
                "returncode": completed.returncode,
                "stdout": completed.stdout[:600],
                "stderr": completed.stderr[:600],
            }
        )
    except subprocess.TimeoutExpired as error:
        report.update(
            {
                "passed": False,
                "elapsed_ms": round((time.time() - started) * 1000, 1),
                "error": f"client timed out: {error}",
            }
        )
    return report


def run_modes(binaries: dict, workdir: Path, mode: str) -> list[dict]:
    if mode == "all":
        modes = ["auto", "direct", "tunnel"]
        if (workdir / "discovery-turn.json").is_file():
            modes.append("turn")
    else:
        modes = [mode]
    return [run_single(binaries, workdir, item) for item in modes]


def safe_extract_zip(archive: Path, destination: Path) -> None:
    destination.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(archive) as bundle:
        for item in bundle.infolist():
            target = (destination / item.filename).resolve()
            if destination.resolve() not in target.parents and target != destination.resolve():
                raise SystemExit(f"refusing unsafe zip entry: {item.filename}")
        bundle.extractall(destination)


def locate_bundle_root(workdir: Path) -> Path:
    if (workdir / "client.json").is_file():
        return workdir
    children = [item for item in workdir.iterdir() if item.is_dir()]
    matches = [item for item in children if (item / "client.json").is_file()]
    if len(matches) == 1:
        return matches[0]
    raise SystemExit(f"no client.json found in bundle or {workdir}")


def resolve_bundle(bundle_path: Path, workdir: Path) -> Path:
    workdir.mkdir(parents=True, exist_ok=True)
    if bundle_path.is_dir():
        if bundle_path.resolve() != workdir.resolve():
            shutil.copytree(bundle_path, workdir, dirs_exist_ok=True)
    elif bundle_path.is_file() and zipfile.is_zipfile(bundle_path):
        safe_extract_zip(bundle_path, workdir)
    else:
        raise SystemExit(f"bundle must be a directory or zip file: {bundle_path}")
    return locate_bundle_root(workdir)


def print_json(value: dict) -> None:
    print(json.dumps(value), flush=True)


def start_host(args) -> dict:
    root = Path(args.dir).expanduser().resolve()
    state_path = root / "state.json"
    existing = load_state(state_path)
    if existing:
        alive = [p for p in existing.get("processes", []) if pid_alive(p.get("pid", -1))]
        if alive and not args.force:
            raise SystemExit(
                f"deployment already running in {root} ({len(alive)} processes); "
                "use --force or run `stop` first"
            )
        if alive:
            stop_processes(existing["processes"])
            time.sleep(0.3)
        state_path.unlink(missing_ok=True)
    binaries = mh.find_binaries(args.bin_dir)
    advertise_ip = args.advertise_ip or mh.detect_lan_ipv4() or "127.0.0.1"
    try:
        ipaddress.ip_address(advertise_ip)
    except ValueError:
        raise SystemExit(f"--advertise-ip must be an IP address: {advertise_ip!r}")
    if ":" in advertise_ip:
        raise SystemExit("this deploy helper currently supports IPv4 advertise addresses only")
    root.mkdir(parents=True, exist_ok=True)
    host_dir = root / "host"
    logs_dir = root / "logs"
    host_dir.mkdir(parents=True, exist_ok=True)
    logs_dir.mkdir(parents=True, exist_ok=True)
    mh.generate_credentials(host_dir, days=CREDENTIAL_DAYS)

    local_relay = not args.relay_addr
    relay_port = listen_port(args.relay_listen)
    if local_relay:
        relay_local = f"127.0.0.1:{relay_port}"
        relay_client = host_port(args.public_host or advertise_ip, relay_port)
    else:
        relay_local = args.relay_addr
        relay_client = args.relay_addr

    local_turn = False
    turn_configured = False
    turn_username = args.turn_user
    turn_password = args.turn_password
    turn_realm = args.turn_realm
    turn_public_ip = None
    turn_server_local = None
    turn_server_client = None
    if not args.no_turn:
        if args.turn_server:
            if not turn_password:
                raise SystemExit(
                    "--turn-server requires --turn-password matching that TURN server "
                    "(and --turn-user/--turn-realm if they differ from defaults)"
                )
            turn_configured = True
            turn_server_local = args.turn_server
            turn_server_client = args.turn_server
        elif local_relay or args.turn_local:
            turn_public_ip = (
                args.turn_public_ip
                or resolve_public_host(args.public_host)
                or advertise_ip
            )
            try:
                ipaddress.ip_address(turn_public_ip)
            except ValueError:
                raise SystemExit(f"invalid --turn-public-ip: {turn_public_ip!r}")
            if not turn_password:
                turn_password = secrets.token_hex(12)
            turn_configured = True
            local_turn = True
            turn_client_host = args.turn_public_host or args.public_host or turn_public_ip
            turn_server_local = f"127.0.0.1:{listen_port(args.turn_listen)}"
            turn_server_client = host_port(turn_client_host, listen_port(args.turn_listen))

    processes: list[dict] = []
    started_utc = utc_now()
    try:
        world_bind = args.world_bind or f"0.0.0.0:{args.world_port}"
        host_config = {
            "bind": world_bind,
            "world": [5] * 32,
            "database": "world.sqlite",
            "certificate": "host.cert.der",
            "private_key": "host.key.der",
            "peers": [{"certificate": "client.cert.der", "actor": [1] * 32}],
        }
        (host_dir / "host.json").write_text(json.dumps(host_config, indent=2), encoding="utf-8")
        _, ready = launch(
            processes,
            "world-host",
            [binaries["wrp-world-host"], host_dir / "host.json"],
            host_dir,
            logs_dir,
            lambda event: event.get("ready") is True,
            timeout=30,
        )
        world_address = ready.get("address", "")
        try:
            world_port = int(world_address.rsplit(":", 1)[1])
        except (IndexError, ValueError):
            raise RuntimeError(f"world host returned an unexpected address: {ready}")
        world_target = f"127.0.0.1:{world_port}"

        if local_relay:
            (root / "relay").mkdir(parents=True, exist_ok=True)
            launch(
                processes,
                "relay",
                [
                    binaries["wrp-zeroconf"],
                    "serve",
                    "--listen",
                    args.relay_listen,
                    "--revocation-store",
                    root / "relay" / "revocations.json",
                    "--records-store",
                    root / "relay" / "records.json",
                ],
                root,
                logs_dir,
                lambda event: event.get("event") == "listening",
                timeout=15,
            )
        if local_turn:
            launch(
                processes,
                "turn-server",
                [
                    binaries["wrp-zeroconf"],
                    "turn-server",
                    "--listen",
                    args.turn_listen,
                    "--public-ip",
                    turn_public_ip,
                    "--realm",
                    turn_realm,
                    "--relay-bind",
                    "0.0.0.0",
                    "--user",
                    f"{turn_username}={turn_password}",
                    "--audit-log",
                    logs_dir / "turn-audit.jsonl",
                ],
                root,
                logs_dir,
                lambda event: event.get("event") == "turn-listening",
                timeout=20,
            )
        launch(
            processes,
            "tunnel-host",
            [
                binaries["wrp-zeroconf"],
                "tunnel-host",
                "--id",
                args.tunnel_id,
                "--relay",
                relay_local,
                "--target",
                world_target,
                "--listen",
                "127.0.0.1:0",
            ],
            root,
            logs_dir,
            lambda event: event.get("event") == "tunnel-host-ready",
            timeout=20,
        )
        turn_peer = None
        if turn_configured:
            _, turn_ready = launch(
                processes,
                "turn-host",
                [
                    binaries["wrp-zeroconf"],
                    "turn-host",
                    "--server",
                    turn_server_local,
                    "--username",
                    turn_username,
                    "--password",
                    turn_password,
                    "--realm",
                    turn_realm,
                    "--target",
                    world_target,
                    "--rendezvous",
                    relay_local,
                    "--id",
                    args.host_id,
                ],
                root,
                logs_dir,
                lambda event: event.get("event") == "turn-host-ready",
                timeout=25,
            )
            turn_peer = turn_ready.get("relayed")
            if not turn_peer:
                raise RuntimeError(f"turn-host did not report a relayed address: {turn_ready}")

        publish_direct = (not args.relay_addr) or bool(args.publish_direct)
        publisher_command = [
            binaries["wrp-zeroconf"],
            "node",
            "--id",
            args.host_id,
            "--listen",
            "127.0.0.1:0",
            "--rendezvous",
            relay_local,
            "--refresh-seconds",
            str(args.refresh_seconds),
            "--no-direct",
        ]
        if publish_direct:
            publisher_command += ["--advertise", f"{advertise_ip}:{world_port}"]
        _, publish_ready = launch(
            processes,
            "publisher",
            publisher_command,
            root,
            logs_dir,
            lambda event: event.get("event") == "ready",
            timeout=15,
        )
        direct_address = host_port(advertise_ip, world_port)
        info = {
            "generated_utc": started_utc,
            "host_id": args.host_id,
            "tunnel_id": args.tunnel_id,
            "client_id": args.client_id,
            "session": args.session,
            "relay": relay_client,
            "direct_address": direct_address,
            "advertise_ip": advertise_ip,
            "world_port": world_port,
            "world": [5] * 32,
            "actor": [1] * 32,
            "certificates": {
                "certificate": "client.cert.der",
                "private_key": "client.key.der",
                "server_certificate": "host.cert.der",
            },
            "turn": (
                {
                    "server": turn_server_client,
                    "username": turn_username,
                    "password": turn_password,
                    "realm": turn_realm,
                    "peer_address": turn_peer or direct_address,
                }
                if turn_configured
                else None
            ),
        }
        bundle = write_bundle(root, info)
        firewall = prepare_firewall(root, binaries)
        selfcheck = []
        if not args.skip_selfcheck:
            selfcheck_dir = root / "selfcheck"
            shutil.rmtree(selfcheck_dir, ignore_errors=True)
            shutil.copytree(bundle["dir"], selfcheck_dir)
            selfcheck = run_modes(binaries, selfcheck_dir, "all")
            failed = [item for item in selfcheck if not item.get("passed")]
            if failed:
                raise RuntimeError(
                    "deployment selfcheck failed: " + json.dumps(failed)[:800]
                )
        public_endpoints = {
            "advertise_ip": advertise_ip,
            "direct": direct_address,
            "relay_local": relay_local,
            "relay_client": relay_client,
            "stun": relay_client,
            "turn_server_local": turn_server_local,
            "turn_server_client": turn_server_client,
            "turn_peer": turn_peer,
            "turn_user": turn_username if turn_configured else None,
            "turn_realm": turn_realm if turn_configured else None,
            "world_port": world_port,
        }
        state = {
            "profile": PROFILE,
            "started_utc": started_utc,
            "dir": str(root),
            "role": "host",
            "local_relay": local_relay,
            "local_turn": local_turn,
            "endpoints": public_endpoints,
            "processes": processes,
            "bundle": bundle,
            "firewall": firewall,
            "selfcheck": selfcheck,
            "binaries": {
                name: {"path": path, "sha256": sha256_file(Path(path))}
                for name, path in binaries.items()
            },
        }
        state_path.write_text(json.dumps(state, indent=2), encoding="utf-8")
    except BaseException:
        stop_processes(processes)
        raise
    summary = {
        "event": "host-ready",
        "profile": PROFILE,
        "dir": str(root),
        "endpoints": public_endpoints,
        "bundle": bundle,
        "processes": [{"name": p["name"], "pid": p["pid"]} for p in processes],
        "selfcheck": [
            {"mode": item["mode"], "passed": item["passed"], "elapsed_ms": item.get("elapsed_ms")}
            for item in selfcheck
        ],
        "firewall": firewall,
        "note": "services are running detached; use `status`/`stop` with the same --dir",
    }
    return summary


def start_relay(args) -> dict:
    root = Path(args.dir).expanduser().resolve()
    state_path = root / "state.json"
    existing = load_state(state_path)
    if existing:
        alive = [p for p in existing.get("processes", []) if pid_alive(p.get("pid", -1))]
        if alive and not args.force:
            raise SystemExit(
                f"relay already running in {root} ({len(alive)} processes); "
                "use --force or run `stop` first"
            )
        if alive:
            stop_processes(existing["processes"])
            time.sleep(0.3)
        state_path.unlink(missing_ok=True)
    binaries = mh.find_binaries(args.bin_dir)
    public_ip = args.public_ip or mh.detect_lan_ipv4() or "127.0.0.1"
    try:
        ipaddress.ip_address(public_ip)
    except ValueError:
        raise SystemExit(f"--public-ip must be an IP address: {public_ip!r}")
    root.mkdir(parents=True, exist_ok=True)
    relay_dir = root / "relay"
    logs_dir = root / "logs"
    relay_dir.mkdir(parents=True, exist_ok=True)
    logs_dir.mkdir(parents=True, exist_ok=True)
    processes: list[dict] = []
    started_utc = utc_now()
    try:
        launch(
            processes,
            "relay",
            [
                binaries["wrp-zeroconf"],
                "serve",
                "--listen",
                args.relay_listen,
                "--revocation-store",
                relay_dir / "revocations.json",
                "--records-store",
                relay_dir / "records.json",
            ],
            root,
            logs_dir,
            lambda event: event.get("event") == "listening",
            timeout=15,
        )
        turn_info = None
        if not args.no_turn:
            password = args.turn_password or secrets.token_hex(12)
            launch(
                processes,
                "turn-server",
                [
                    binaries["wrp-zeroconf"],
                    "turn-server",
                    "--listen",
                    args.turn_listen,
                    "--public-ip",
                    public_ip,
                    "--realm",
                    args.turn_realm,
                    "--relay-bind",
                    "0.0.0.0",
                    "--user",
                    f"{args.turn_user}={password}",
                    "--audit-log",
                    logs_dir / "turn-audit.jsonl",
                ],
                root,
                logs_dir,
                lambda event: event.get("event") == "turn-listening",
                timeout=20,
            )
            turn_info = {
                "listen": args.turn_listen,
                "public_ip": public_ip,
                "user": args.turn_user,
                "password": password,
                "realm": args.turn_realm,
            }
        firewall = prepare_firewall(root, binaries)
        endpoints = {
            "public_ip": public_ip,
            "relay_listen": args.relay_listen,
            "relay_port": listen_port(args.relay_listen),
            "turn": (
                {
                    "listen": turn_info["listen"],
                    "public_ip": turn_info["public_ip"],
                    "user": turn_info["user"],
                    "realm": turn_info["realm"],
                }
                if turn_info
                else None
            ),
        }
        state = {
            "profile": PROFILE,
            "started_utc": started_utc,
            "dir": str(root),
            "role": "relay",
            "endpoints": endpoints,
            "turn_password": turn_info["password"] if turn_info else None,
            "processes": processes,
            "firewall": firewall,
            "binaries": {
                name: {"path": path, "sha256": sha256_file(Path(path))}
                for name, path in binaries.items()
            },
        }
        state_path.write_text(json.dumps(state, indent=2), encoding="utf-8")
    except BaseException:
        stop_processes(processes)
        raise
    summary = {
        "event": "relay-ready",
        "profile": PROFILE,
        "dir": str(root),
        "endpoints": endpoints,
        "turn_password": turn_info["password"] if turn_info else None,
        "processes": [{"name": p["name"], "pid": p["pid"]} for p in processes],
        "firewall": firewall,
    }
    return summary


def command_status(args) -> int:
    root = Path(args.dir).expanduser().resolve()
    state = load_state(root / "state.json")
    if not state:
        print_json(
            {
                "event": "status",
                "profile": PROFILE,
                "dir": str(root),
                "running": False,
                "note": "no deployment state file",
            }
        )
        return 1
    processes = []
    for record in state.get("processes", []):
        alive = pid_alive(record.get("pid", -1))
        processes.append(
            {
                "name": record.get("name"),
                "pid": record.get("pid"),
                "alive": alive,
                "log": record.get("log"),
            }
        )
    running = bool(processes) and all(item["alive"] for item in processes)
    report = {
        "event": "status",
        "profile": PROFILE,
        "dir": str(root),
        "role": state.get("role"),
        "running": running,
        "endpoints": state.get("endpoints"),
        "bundle": state.get("bundle"),
        "firewall": state.get("firewall"),
        "processes": processes,
    }
    if args.probe:
        binaries = mh.find_binaries(args.bin_dir)
        bundle = state.get("bundle", {})
        source_dir = Path(bundle.get("dir", root / "bundle"))
        if not source_dir.is_dir():
            raise SystemExit(f"bundle directory not found: {source_dir}")
        probe_dir = root / "selfcheck"
        shutil.rmtree(probe_dir, ignore_errors=True)
        shutil.copytree(source_dir, probe_dir)
        modes = args.probe if isinstance(args.probe, str) and args.probe not in ("", "all") else "all"
        results = run_modes(binaries, probe_dir, modes)
        report["probe"] = [
            {
                "mode": item["mode"],
                "passed": item["passed"],
                "elapsed_ms": item.get("elapsed_ms"),
                "error": item.get("error"),
            }
            for item in results
        ]
        report["probe_passed"] = all(item["passed"] for item in results)
    print_json(report)
    return 0 if running else 1


def command_stop(args) -> int:
    root = Path(args.dir).expanduser().resolve()
    state_path = root / "state.json"
    state = load_state(state_path)
    if not state:
        print_json({"event": "stopped", "profile": PROFILE, "dir": str(root), "stopped": []})
        return 0
    stopped = stop_processes(state.get("processes", []))
    state_path.unlink(missing_ok=True)
    print_json(
        {
            "event": "stopped",
            "profile": PROFILE,
            "dir": str(root),
            "stopped": stopped,
        }
    )
    return 0


def command_join(args) -> int:
    binaries = mh.find_binaries(args.bin_dir)
    bundle_path = Path(args.bundle).expanduser().resolve()
    workdir = Path(args.workdir).expanduser().resolve()
    bundle_root = resolve_bundle(bundle_path, workdir)
    while True:
        results = run_modes(binaries, bundle_root, args.mode)
        report = {
            "event": "join-result",
            "profile": PROFILE,
            "bundle_root": str(bundle_root),
            "passed": all(item.get("passed") for item in results),
            "results": results,
        }
        print_json(report)
        if not args.watch:
            return 0 if report["passed"] else 1
        try:
            time.sleep(args.watch)
        except KeyboardInterrupt:
            return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Persistent zero-config WRP host/relay/join deployment helper"
    )
    sub = parser.add_subparsers(dest="command", required=True)

    host = sub.add_parser("host", help="deploy and run the host-side zero-config services")
    host.add_argument("--dir", default=str(DEFAULT_DIR))
    host.add_argument("--bin-dir")
    host.add_argument("--advertise-ip", help="LAN/public IPv4 advertised to clients")
    host.add_argument("--public-host", help="hostname/IP placed in the client bundle for local relay/TURN")
    host.add_argument("--world-port", type=int, default=7810)
    host.add_argument("--world-bind", help="override world host bind (default 0.0.0.0:WORLD_PORT)")
    host.add_argument("--relay-listen", default="0.0.0.0:9000")
    host.add_argument("--relay-addr", help="use an external relay HOST:PORT instead of starting serve locally")
    host.add_argument("--turn-listen", default="0.0.0.0:3478")
    host.add_argument("--turn-server", help="use an external TURN server HOST:PORT")
    host.add_argument("--turn-local", action="store_true", help="run local TURN even with --relay-addr")
    host.add_argument("--turn-public-ip", help="public IP advertised by the local TURN server")
    host.add_argument("--turn-public-host", help="TURN host placed in the client bundle")
    host.add_argument("--turn-user", default=DEFAULT_TURN_USER)
    host.add_argument("--turn-password")
    host.add_argument("--turn-realm", default=DEFAULT_REALM)
    host.add_argument("--no-turn", action="store_true")
    host.add_argument("--host-id", default="alice")
    host.add_argument("--tunnel-id", default="alice-tunnel")
    host.add_argument("--client-id", default="bob")
    host.add_argument("--session", default="auto")
    host.add_argument("--refresh-seconds", type=int, default=60)
    host.add_argument("--publish-direct", action="store_true", help="also publish a direct candidate with an external relay")
    host.add_argument("--skip-selfcheck", action="store_true")
    host.add_argument("--force", action="store_true")
    host.set_defaults(func=lambda args: _print_and_zero(start_host(args), 0))

    relay = sub.add_parser("relay", help="deploy rendezvous/relay and TURN server on a reachable host")
    relay.add_argument("--dir", default=str(DEFAULT_DIR.parent / "relay"))
    relay.add_argument("--bin-dir")
    relay.add_argument("--listen", dest="relay_listen", default="0.0.0.0:9000")
    relay.add_argument("--turn-listen", default="0.0.0.0:3478")
    relay.add_argument("--public-ip")
    relay.add_argument("--turn-user", default=DEFAULT_TURN_USER)
    relay.add_argument("--turn-password")
    relay.add_argument("--turn-realm", default=DEFAULT_REALM)
    relay.add_argument("--no-turn", action="store_true")
    relay.add_argument("--force", action="store_true")
    relay.set_defaults(func=lambda args: _print_and_zero(start_relay(args), 0))

    join = sub.add_parser("join", help="connect from a join bundle on a second machine")
    join.add_argument("--bundle", required=True, help="join-bundle.zip or bundle directory")
    join.add_argument("--workdir", default="client-bob")
    join.add_argument("--mode", default="auto", choices=["auto", "direct", "tunnel", "turn", "all"])
    join.add_argument("--bin-dir")
    join.add_argument("--watch", type=float, default=0, help="repeat every N seconds until interrupted")
    join.set_defaults(func=command_join)

    status = sub.add_parser("status", help="show recorded deployment processes")
    status.add_argument("--dir", default=str(DEFAULT_DIR))
    status.add_argument("--bin-dir")
    status.add_argument("--probe", nargs="?", const="all", help="optionally run a local probe mode or all")
    status.set_defaults(func=command_status)

    stop = sub.add_parser("stop", help="stop processes recorded in the deployment state file")
    stop.add_argument("--dir", default=str(DEFAULT_DIR))
    stop.set_defaults(func=command_stop)

    return parser


def _print_and_zero(payload: dict, code: int) -> int:
    print_json(payload)
    return code


def main() -> int:
    parser = build_parser()
    args = parser.parse_args()
    try:
        return int(args.func(args) or 0)
    except RuntimeError as error:
        print_json({"event": "error", "profile": PROFILE, "error": str(error)})
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
