#!/usr/bin/env python3
"""End-to-end check of the persistent zero-config deployment helper.

Runs the real `host`, `status --probe`, `join --mode all`, STUN probe and
`stop` commands in a temporary directory on alternate UDP ports. This is
single-machine evidence (loopback advertise address); it validates the
deployment tooling and all four transport modes, not public multi-host N2.
"""
from __future__ import annotations

import argparse
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import shutil
import socket
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(Path(__file__).resolve().parent))
import verify_zero_config_multihost as mh  # noqa: E402

DEPLOY = Path(__file__).with_name("wrp_zeroconf_deploy.py")
PROFILE = "wrp-zero-config-deploy-verify/1"


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def free_udp_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe:
        probe.bind(("127.0.0.1", 0))
        return probe.getsockname()[1]


def run_json(command: list[str], timeout: float = 120.0):
    completed = subprocess.run(
        [str(part) for part in command],
        cwd=str(ROOT),
        capture_output=True,
        text=True,
        timeout=timeout,
    )
    payload = None
    lines = [line for line in completed.stdout.splitlines() if line.strip()]
    if lines:
        try:
            payload = json.loads(lines[-1])
        except ValueError:
            payload = None
    return completed.returncode, payload, completed.stdout, completed.stderr


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bin-dir")
    parser.add_argument("--output")
    parser.add_argument("--keep", action="store_true")
    parser.add_argument("--keep-running", action="store_true")
    args = parser.parse_args()
    binaries = mh.find_binaries(args.bin_dir)
    bindir = Path(binaries["wrp-zeroconf"]).resolve().parent
    workdir = Path(tempfile.mkdtemp(prefix="wrp-deploy-verify-")).resolve()
    deploy_dir = workdir / "host"
    world_port = free_udp_port()
    relay_port = free_udp_port()
    turn_port = free_udp_port()
    report = {
        "profile": PROFILE,
        "generated_utc": utc_now(),
        "scope": "single-machine loopback deployment tooling evidence",
        "workdir": str(workdir),
        "ports": {"world": world_port, "relay": relay_port, "turn": turn_port},
        "checks": [],
    }
    started = False
    try:
        code, host, stdout, stderr = run_json(
            [
                sys.executable,
                DEPLOY,
                "host",
                "--dir",
                deploy_dir,
                "--bin-dir",
                bindir,
                "--advertise-ip",
                "127.0.0.1",
                "--world-port",
                world_port,
                "--relay-listen",
                f"0.0.0.0:{relay_port}",
                "--turn-listen",
                f"0.0.0.0:{turn_port}",
                "--turn-public-ip",
                "127.0.0.1",
            ]
        )
        started = bool(host and host.get("event") == "host-ready")
        host_ok = (
            code == 0
            and isinstance(host, dict)
            and host.get("event") == "host-ready"
            and host.get("selfcheck")
            and all(item.get("passed") for item in host["selfcheck"])
            and host.get("endpoints", {}).get("stun") is not None
        )
        report["checks"].append(
            {
                "name": "host_ready_and_selfcheck",
                "passed": bool(host_ok),
                "returncode": code,
                "selfcheck": host.get("selfcheck") if isinstance(host, dict) else None,
                "stderr": stderr[:400],
            }
        )
        if not host_ok:
            raise RuntimeError("host deployment failed: " + (stderr or stdout)[:500])

        code, status, stdout, stderr = run_json(
            [
                sys.executable,
                DEPLOY,
                "status",
                "--dir",
                deploy_dir,
                "--bin-dir",
                bindir,
                "--probe",
            ]
        )
        status_ok = (
            code == 0
            and isinstance(status, dict)
            and status.get("running") is True
            and status.get("probe_passed") is True
            and len(status.get("probe", [])) == 4
            and all(item.get("passed") for item in status["probe"])
        )
        report["checks"].append(
            {
                "name": "status_probe_four_modes",
                "passed": bool(status_ok),
                "returncode": code,
                "probe": status.get("probe") if isinstance(status, dict) else None,
                "stderr": stderr[:400],
            }
        )

        code, stun, stdout, stderr = run_json(
            [
                binaries["wrp-zeroconf"],
                "stun-probe",
                "--server",
                f"127.0.0.1:{relay_port}",
                "--timeout-ms",
                "1000",
            ],
            timeout=15,
        )
        stun_ok = (
            code == 0
            and isinstance(stun, dict)
            and stun.get("event") == "stun-mapping"
            and stun.get("ip") == "127.0.0.1"
            and stun.get("port", 0) > 0
        )
        report["checks"].append(
            {
                "name": "stun_active_mapping",
                "passed": bool(stun_ok),
                "returncode": code,
                "result": stun,
                "stderr": stderr[:400],
            }
        )

        bundle_zip = deploy_dir / "join-bundle.zip"
        code, join, stdout, stderr = run_json(
            [
                sys.executable,
                DEPLOY,
                "join",
                "--bundle",
                bundle_zip,
                "--workdir",
                workdir / "join-client",
                "--mode",
                "all",
                "--bin-dir",
                bindir,
            ]
        )
        join_ok = (
            code == 0
            and isinstance(join, dict)
            and join.get("passed") is True
            and len(join.get("results", [])) == 4
            and all(item.get("passed") for item in join["results"])
        )
        report["checks"].append(
            {
                "name": "join_bundle_all_modes",
                "passed": bool(join_ok),
                "returncode": code,
                "modes": [
                    {"mode": item.get("mode"), "passed": item.get("passed")}
                    for item in (join.get("results", []) if isinstance(join, dict) else [])
                ],
                "stderr": stderr[:400],
            }
        )

        records_store = deploy_dir / "relay" / "records.json"
        audit_log = deploy_dir / "logs" / "turn-audit.jsonl"
        artifacts_ok = (
            records_store.is_file()
            and '"alice"' in records_store.read_text(encoding="utf-8")
            and audit_log.is_file()
            and '"turn-auth"' in audit_log.read_text(encoding="utf-8")
        )
        report["checks"].append(
            {
                "name": "records_store_and_turn_audit_artifacts",
                "passed": bool(artifacts_ok),
            }
        )

        pids = [item.get("pid") for item in host.get("processes", [])]
        code, stopped, stdout, stderr = run_json(
            [sys.executable, DEPLOY, "stop", "--dir", deploy_dir]
        )
        stop_ok = (
            code == 0
            and isinstance(stopped, dict)
            and stopped.get("event") == "stopped"
            and sorted(stopped.get("stopped", [])) == sorted(pids)
        )
        report["checks"].append(
            {
                "name": "stop_recorded_processes",
                "passed": bool(stop_ok),
                "returncode": code,
                "stopped": stopped.get("stopped") if isinstance(stopped, dict) else None,
            }
        )
        started = False
    except Exception as error:
        report["error"] = str(error)
    finally:
        if started and not args.keep_running:
            try:
                run_json([sys.executable, DEPLOY, "stop", "--dir", deploy_dir], timeout=30)
            except Exception:
                pass
    report["passed"] = bool(report["checks"]) and all(
        item.get("passed") for item in report["checks"]
    ) and "error" not in report
    if args.output:
        output = Path(args.output)
        output.parent.mkdir(parents=True, exist_ok=True)
        output.write_text(json.dumps(report, indent=2), encoding="utf-8")
        report["report"] = str(output)
    print(json.dumps(report), flush=True)
    if not args.keep and not args.keep_running:
        shutil.rmtree(workdir, ignore_errors=True)
    return 0 if report["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
