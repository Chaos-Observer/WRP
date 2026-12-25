"""Run local WRP evidence checks. No remote hosts, persistent services or credentials."""
import argparse
from concurrent.futures import ThreadPoolExecutor
import importlib.util
import os
from pathlib import Path
import shutil
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
SUITE = ROOT / "conformance"
QUICK_NODE = ("core_vector", "wire", "budget", "escrow", "witness", "segments")
# This process requires the temporary TLS endpoint created by its Python peer.
PAIRED_NODE = {"node/check_craft_session.mjs": "scenarios/check_craft_session.py"}


def plan(quick, node):
    """Return repository-relative names and argv, also usable on a Git-free export."""
    python = sys.executable
    jobs = {}

    def add(script, *args):
        path = script.relative_to(ROOT).as_posix()
        if path in jobs or not script.is_file():
            raise ValueError(f"duplicate or missing check {path}")
        command = node if script.suffix == ".mjs" else python
        jobs[path] = [command, str(script), *args]

    if quick:
        add(SUITE / "check_core_vector.py")
        add(SUITE / "check_handshake.py", "--vectors")
        for name in QUICK_NODE:
            add(SUITE / "node" / f"check_{name}.mjs")
        return jobs

    for script in sorted(SUITE.rglob("check_*.py")):
        add(script)
    for script in sorted(SUITE.rglob("check_*.mjs")):
        if script.relative_to(SUITE).as_posix() not in PAIRED_NODE:
            add(script)
    for peer, driver in PAIRED_NODE.items():
        if not (SUITE / peer).is_file() or "conformance/" + driver not in jobs:
            raise ValueError(f"missing paired check {peer} or {driver}")
    for script in ("verify_module_boundaries.py", "verify_nonpublic_readiness.py", "test_first_release.py",
                   "verify_module_map.py", "test_module_map.py", "verify_module_contracts.py", "test_module_contracts.py",
                   "verify_release_design.py", "verify_standard_baseline.py", "test_standard_baseline.py",
                   "test_account_onboarding.py", "models/test_simulate_region_capacity.py", "test_prebuilt_replicas.py", "test_replica_diagnostics.py",
                   "evidence/test_trial.py", "evidence/test_replication_run.py", "evidence/test_preview.py",
                   "release/test_preview.py",
                   "release/test_audit_github.py", "release/test_hosted_evidence.py"):
        add(ROOT / "tools" / script)
    add(ROOT / "tools/verify_asset_contract.py", "--check-only")
    for script in ("tools/test_control_migration_oracle.py", "tools/release/test_sign_manifest.py"):
        jobs[script] = [python, "-m", "pytest", "-q", "-p", "no:cacheprovider", script]
    add(SUITE / "peer_recovery.py")
    jobs["wrp_lab.test_lab"] = [python, "-m", "wrp_lab.test_lab"]
    return jobs


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--quick", action="store_true", help="check the core wire fixtures only")
    parser.add_argument("--list", action="store_true", help="show jobs without invoking them")
    parser.add_argument("--jobs", type=int, default=1, choices=range(1, 9))
    args = parser.parse_args()
    node = shutil.which("node")
    jobs = plan(args.quick, node or "node")
    if args.list:
        print(*jobs, sep="\n")
        return
    if not node:
        parser.error("Node.js 24 required")
    if not args.quick:
        missing = [module for module in ("cbor2", "cryptography", "jsonschema", "pytest")
                   if importlib.util.find_spec(module) is None]
        if missing:
            parser.error("full suite dependencies are missing: " + ", ".join(missing) +
                         '. Install them with `python -m pip install ".[test]"`')
    oracle_root = ROOT / "conformance" / "python"
    inherited_pythonpath = os.environ.get("PYTHONPATH")
    pythonpath = str(oracle_root)
    if inherited_pythonpath:
        pythonpath += os.pathsep + inherited_pythonpath
    env = dict(os.environ, PYTHONUTF8="1", PYTHONDONTWRITEBYTECODE="1",
               PYTHONPATH=pythonpath)
    env.pop("PYTHONOPTIMIZE", None)

    def execute(item):
        name, argv = item
        try:
            result = subprocess.run(argv, cwd=ROOT, env=env, timeout=240, capture_output=True,
                                    text=True, encoding="utf8", errors="replace")
            return name, result.returncode, result.stdout + result.stderr
        except subprocess.TimeoutExpired as exc:
            return name, 124, "TIMEOUT after 240 seconds\n" + str(exc)

    # Keep one paired-result log format for serial and concurrent evidence.
    failed = []
    with ThreadPoolExecutor(args.jobs) as workers:
        for name, code, output in workers.map(execute, jobs.items()):
            print("Running", name, flush=True)
            print(output, end="" if output.endswith("\n") else "\n", flush=True)
            print("exit_code", code, flush=True)
            if code:
                failed.append(name)
    if failed:
        raise SystemExit("FAIL: " + ", ".join(failed))
    print(f"PASS: {len(jobs)} local checks")


if __name__ == "__main__":
    main()
