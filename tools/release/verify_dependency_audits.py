"""Run version-bound advisory checks. Registry results are time-dependent.

Output must be a fresh WRP artifacts directory. Tools and dependencies are
already installed by the operator. No advisory suppression is applied.
"""
import argparse
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess

ROOT = Path(__file__).resolve().parents[2]
PORTAL = ROOT.parent / "WRP-Platform"


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def inputs():
    paths = [ROOT / "Cargo.toml", ROOT / "Cargo.lock", Path(__file__),
             PORTAL / "package.json", PORTAL / "pnpm-lock.yaml", PORTAL / "pnpm-workspace.yaml"]
    paths.extend((ROOT / "crates").glob("*/Cargo.toml"))
    return {os.path.relpath(p, ROOT).replace("\\", "/"): digest(p.read_bytes()) for p in paths if p.is_file()}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--cargo-audit", type=Path, required=True)
    parser.add_argument("--advisory-db", type=Path, help="Optional dedicated advisory database directory")
    args = parser.parse_args()
    output = args.output.resolve()
    if (ROOT / "artifacts").resolve() not in output.parents:
        parser.error("output must be inside WRP/artifacts")
    if not args.cargo_audit.is_file():
        parser.error("cargo-audit executable is unavailable")
    pnpm = shutil.which("pnpm.cmd" if os.name == "nt" else "pnpm")
    if not pnpm:
        parser.error("pnpm executable is unavailable")
    output.mkdir(parents=True, exist_ok=False)
    audit_env = dict(os.environ, GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL=os.devnull, GIT_CONFIG_SYSTEM=os.devnull)
    before = inputs()
    commands = [
        ("web", [pnpm, "audit", "--json"], PORTAL),
        ("rust", [str(args.cargo_audit.resolve()), "audit", "--json", "--file", str(ROOT / "Cargo.lock")], ROOT),
    ]
    if args.advisory_db:
        commands[1][1].extend(["--db", str(args.advisory_db.resolve())])
    report = {"schema": "wrp-dependency-audit/1", "started_utc": datetime.now(timezone.utc).isoformat(),
              "checks": [], "source_before": before,
              "git_configuration": "Audit subprocesses exclude user/system Git configuration. Advisory remote is the cargo-audit default.",
              "scope": "Known advisory database matches for locked dependencies at check time. No exploit testing, source review, binary provenance or complete security assurance."}
    for name, command, cwd in commands:
        entry = {"name": name, "command": command, "cwd": str(cwd)}
        try:
            result = subprocess.run(command, cwd=cwd, env=audit_env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=600)
            stdout, stderr, code = result.stdout, result.stderr, result.returncode
        except (OSError, subprocess.TimeoutExpired) as error:
            stdout, stderr, code = b"", (type(error).__name__ + " " + str(error)).encode(), 124
        for suffix, raw in [("json", stdout), ("stderr.log", stderr)]:
            path = output / (name + "." + suffix)
            path.write_bytes(raw)
            entry[suffix + "_file"] = path.name
            entry[suffix + "_sha256"] = digest(raw)
        entry["exit_code"] = code
        try:
            data = json.loads(stdout)
            if name == "web":
                counts = data["metadata"]["vulnerabilities"]
                entry["known_vulnerabilities"] = sum(counts.values())
                entry["warnings"] = {}
                entry["clear"] = not data["advisories"] and all(value == 0 for value in counts.values())
            else:
                entry["known_vulnerabilities"] = data["vulnerabilities"]["count"]
                entry["warnings"] = data.get("warnings", {})
                entry["clear"] = entry["known_vulnerabilities"] == 0 and not any(entry["warnings"].values())
            entry["clear"] = entry["clear"] and code == 0
        except (ValueError, KeyError, TypeError):
            entry["clear"] = False
            entry["parse_error"] = True
        report["checks"].append(entry)
    after = inputs()
    report["source_after"] = after
    report["changed_inputs"] = sorted(name for name in set(before) | set(after) if before.get(name) != after.get(name))
    report["finished_utc"] = datetime.now(timezone.utc).isoformat()
    report["passed"] = all(item["clear"] for item in report["checks"]) and not report["changed_inputs"]
    (output / "verification.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(json.dumps({"passed": report["passed"], "checks": [{key: item.get(key) for key in ("name", "exit_code", "known_vulnerabilities", "clear")} for item in report["checks"]], "changed_inputs": report["changed_inputs"]}, indent=2))
    return 0 if report["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
