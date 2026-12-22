"""Record actual Rust and WRP-Platform alpha checks with source-bound logs.

No dependencies are installed. Output must be a fresh directory under artifacts.
"""
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import platform
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
PORTAL = ROOT.parent / "WRP-Platform"
CHECK_TIMEOUT_SECONDS = 1200


def digest(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def timeout_log(error):
    """Keep subprocess output gathered before its timeout in the evidence log."""
    output = error.stdout or b""
    if isinstance(output, str):
        output = output.encode("utf-8", errors="replace")
    suffix = (f"\n[verification runner] command timed out after "
              f"{CHECK_TIMEOUT_SECONDS} seconds\n").encode("utf-8")
    return output + suffix


def source_inventory():
    paths = set()
    for name in ("Cargo.toml", "Cargo.lock", "README.md", "LICENSE", "AGENTS.md"):
        paths.add(ROOT / name)
    for directory in ("crates", "specs", "tools", "docs/current"):
        paths.update(p for p in (ROOT / directory).rglob("*") if p.is_file() and not any(x in ("target", "__pycache__") for x in p.parts))
    portal_files = ("AGENTS.md", "README.md", "package.json", "pnpm-lock.yaml", "pnpm-workspace.yaml",
                    "tsconfig.json", "tsconfig.app.json", "tsconfig.node.json", "vite.config.ts",
                    "vitest.config.ts", "playwright.config.ts", "playwright.production.config.ts", "index.html", ".gitignore")
    paths.update(PORTAL / name for name in portal_files)
    for directory in ("src", "tests/browser", "docs", "deploy", "public", "tools"):
        paths.update(p for p in (PORTAL / directory).rglob("*") if p.is_file() and p.suffix not in (".map", ".tsbuildinfo"))
    result = {}
    for path in sorted(paths):
        if path.is_file():
            relative = path.relative_to(ROOT).as_posix() if ROOT in path.parents else "../WRP-Platform/" + path.relative_to(PORTAL).as_posix()
            result[relative] = digest(path)
    return result


def main():
    if len(sys.argv) != 2:
        raise SystemExit("usage: python tools/verify_alpha_stack.py artifacts/<new-directory>")
    output = (ROOT / sys.argv[1]).resolve()
    artifact_root = (ROOT / "artifacts").resolve()
    if artifact_root not in output.parents:
        raise SystemExit("report must be inside WRP/artifacts")
    output.mkdir(parents=True, exist_ok=False)
    before = source_inventory()
    env = dict(os.environ, PYTHONUTF8="1")
    cargo_bin = Path.home() / ".cargo" / "bin"
    # Ensure per-user Cargo tools are available in Windows service shells.
    env["PATH"] = str(Path.home() / ".cargo" / "bin") + os.pathsep + env.get("PATH", "")
    env["RUSTUP_TOOLCHAIN"] = "1.89.0-x86_64-pc-windows-msvc"
    env["CARGO_BUILD_JOBS"] = "1"
    env["CARGO_PROFILE_DEV_DEBUG"] = "0"
    env["CARGO_PROFILE_TEST_DEBUG"] = "0"
    # Keep this evidence build separate from interactive Cargo/Clippy caches.
    env["CARGO_TARGET_DIR"] = str(Path(tempfile.gettempdir()) / "wrp-alpha-evidence-rust189")
    env["WRP_NODE_BIN_DIR"] = str(Path(env["CARGO_TARGET_DIR"]) / "debug")
    commands = [
        ("rust-node-binaries", [str(cargo_bin / "cargo.exe"), "build", "-p", "wrp-node", "--bins", "--locked"], ROOT),
        ("rust-workspace-test", [str(cargo_bin / "cargo.exe"), "test", "--workspace", "--locked"], ROOT),
        ("rust-clippy", [str(cargo_bin / "cargo.exe"), "clippy", "--workspace", "--all-targets", "--locked", "--", "-D", "warnings"], ROOT),
        ("rust-format", [str(cargo_bin / "cargo.exe"), "fmt", "--all", "--", "--check"], ROOT),
        ("web-typescript", ["node", "node_modules/typescript/bin/tsc", "-b"], PORTAL),
        ("web-build", ["node", "node_modules/vite/bin/vite.js", "build"], PORTAL),
        ("web-unit", ["node", "node_modules/vitest/vitest.mjs", "run", "--maxWorkers=1", "--no-file-parallelism"], PORTAL),
        ("web-browser", ["node", "node_modules/@playwright/test/cli.js", "test"], PORTAL),
        ("web-browser-production", ["node", "node_modules/@playwright/test/cli.js", "test", "--config", "playwright.production.config.ts"], PORTAL),
    ]
    started = datetime.now(timezone.utc).isoformat()
    checks = []
    for name, command, cwd in commands:
        log_path = output / (name + ".log")
        entry = {"name": name, "command": command, "cwd": str(cwd)}
        try:
            result = subprocess.run(command, cwd=cwd, env=env, stdout=subprocess.PIPE,
                                    stderr=subprocess.STDOUT, timeout=CHECK_TIMEOUT_SECONDS, check=False)
            log_path.write_bytes(result.stdout)
            entry.update(exit_code=result.returncode, log_file=log_path.name, log_sha256=digest(log_path))
        except subprocess.TimeoutExpired as error:
            log_path.write_bytes(timeout_log(error))
            entry.update(exit_code=124, error=type(error).__name__, timeout_seconds=CHECK_TIMEOUT_SECONDS,
                         log_file=log_path.name, log_sha256=digest(log_path))
        except OSError as error:
            log_path.write_bytes((str(error) + "\n").encode("utf-8", errors="replace"))
            entry.update(exit_code=127, error=type(error).__name__, log_file=log_path.name, log_sha256=digest(log_path))
        checks.append(entry)
    after = source_inventory()
    changed = sorted(name for name in set(before) | set(after) if before.get(name) != after.get(name))
    report = {
        "schema": "wrp-rust-web-alpha-evidence/1",
        "started_utc": started,
        "finished_utc": datetime.now(timezone.utc).isoformat(),
        "python": platform.python_version(),
        "platform": platform.platform(),
        "rust_toolchain": env["RUSTUP_TOOLCHAIN"],
        "build_environment": {key: env[key] for key in ("CARGO_BUILD_JOBS", "CARGO_PROFILE_DEV_DEBUG", "CARGO_PROFILE_TEST_DEBUG", "CARGO_TARGET_DIR", "WRP_NODE_BIN_DIR")},
        "checks": checks,
        "check_count": len(checks),
        "passed_count": sum(item["exit_code"] == 0 for item in checks),
        "source_before": before,
        "source_after": after,
        "changed_inputs": changed,
        "passed": all(item["exit_code"] == 0 for item in checks) and not changed,
        "scope": "Actual local Rust and Web commands only. No new physical multi-host, public IPv6, independent-operator, federation, production identity or release-package acceptance.",
    }
    (output / "verification.json").write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(json.dumps({key: report[key] for key in ("passed", "passed_count", "check_count", "changed_inputs")}, ensure_ascii=False, indent=2))
    return 0 if report["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
