#!/usr/bin/env python3
"""Run repository-level first-release checks without hiding unavailable evidence."""
from __future__ import annotations
import argparse, hashlib, json, subprocess, sys
from pathlib import Path

def fail(message: str) -> None:
    raise SystemExit(f"FAIL first release: {message}")

def run(root: Path, script: str, platform: Path | None) -> str:
    interpreter = sys.executable
    if platform:
        candidate = platform / ".venv-verification" / ("Scripts" if sys.platform == "win32" else "bin") / ("python.exe" if sys.platform == "win32" else "python")
        if candidate.is_file():
            interpreter = str(candidate)
    proc = subprocess.run([interpreter, str(root / "tools" / script)], cwd=root, text=True, capture_output=True)
    if proc.returncode:
        print(proc.stdout, end="")
        print(proc.stderr, end="", file=sys.stderr)
        fail(f"{script} exited {proc.returncode}")
    return proc.stdout.strip()

def check_platform(platform: Path) -> list[str]:
    package = json.loads((platform / "package.json").read_text(encoding="utf-8"))
    if package.get("name") != "wrp-platform-web": fail("platform package name changed")
    routes = (platform / "src" / "shell" / "routes.ts").read_text(encoding="utf-8")
    for route in ("/world/pelagos", "/world/alpine", "/world/helios", "/world/orbital-city", "/console", "/download", "/account"):
        if route not in routes: fail(f"platform route missing: {route}")
    manifest = (platform / "src" / "worlds" / "manifest.ts").read_text(encoding="utf-8")
    for world in ("pelagos", "alpine", "helios", "orbital-city"):
        if f"id: '{world}'" not in manifest: fail(f"world manifest missing: {world}")
    for file in ("src/platform/PlatformConsole.tsx", "src/platform/PlatformConsole.test.tsx", "src/worlds/manifest.test.ts"):
        if not (platform / file).is_file(): fail(f"platform verification surface missing: {file}")
    return [f"platform package {package['version']}", "7 required routes", "4 world manifests", "console tests present"]

def check_release(release: Path) -> list[str]:
    if not release.is_dir(): return ["pilot release directory not supplied"]
    candidates = [path for path in release.glob("0.1.0-alpha.*/verification.json") if path.parent.name.startswith("0.1.0-alpha.")]
    if not candidates: fail("no controlled preview verification.json found")
    def version_key(path: Path) -> int:
        return int(path.parent.name.rsplit(".", 1)[1])
    latest = max(candidates, key=version_key)
    data = json.loads(latest.read_text(encoding="utf-8-sig"))
    if data.get("production_ready") is True: fail(f"preview incorrectly marked production_ready: {latest}")
    if data.get("signed") is True: fail(f"unsigned preview incorrectly marked signed: {latest}")
    root = latest.parent
    inventory = data.get("files", [])
    for item in inventory:
        path = root / item["path"]
        if not path.is_file(): fail(f"release file missing: {path}")
        raw = path.read_bytes()
        if len(raw) != item["bytes"] or hashlib.sha256(raw).hexdigest() != item["sha256"]: fail(f"release digest mismatch: {path}")
    return [f"controlled preview {data.get('version')}", f"{len(inventory)} release digests", "production boundary explicit"]

def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--platform", type=Path, default=None)
    parser.add_argument("--release", type=Path, default=None)
    args = parser.parse_args()
    root = Path(__file__).resolve().parents[1]
    outputs = [run(root, "verify_module_boundaries.py", args.platform), run(root, "verify_module_contracts.py", args.platform), run(root, "verify_standard_baseline.py", args.platform), run(root, "verify_nonpublic_readiness.py", args.platform)]
    if args.platform: outputs.extend(check_platform(args.platform.resolve()))
    if args.release: outputs.extend(check_release(args.release.resolve()))
    print("PASS WRP first-release orchestration")
    for line in outputs: print(f"  {line}")
    print("  cargo workspace build: run separately on a machine with sufficient page file")
    return 0

if __name__ == "__main__": raise SystemExit(main())
