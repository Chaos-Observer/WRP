#!/usr/bin/env python3
"""Check WRP structure and optionally a sibling portal and controlled-preview/3 directory."""

from __future__ import annotations

import argparse
import os
from pathlib import Path
import re
import subprocess
import sys
from zipfile import BadZipFile

if __package__:
    from .release.check_preview import decode, require, valid_revision
    from .release.controlled import ROUTES, WORLDS, check_release
else:
    from release.check_preview import decode, require, valid_revision
    from release.controlled import ROUTES, WORLDS, check_release

ROOT = Path(__file__).resolve().parents[1]
CHECKS = (
    "conformance/review/check_repository_layout.py",
    "tools/verify_architecture.py",
    "tools/verify_module_boundaries.py",
    "tools/verify_module_map.py",
    "tools/verify_module_contracts.py",
    "tools/verify_standard_baseline.py",
    "tools/verify_nonpublic_readiness.py",
)


def run(script: str) -> str:
    # Always run WRP checks with the interpreter selected by the operator.
    result = subprocess.run(
        [sys.executable, "-B", str(ROOT / script)], cwd=ROOT, capture_output=True,
        encoding="utf-8", env=dict(os.environ, PYTHONUTF8="1", PYTHONIOENCODING="utf-8"),
        timeout=120,
    )
    if result.returncode:
        raise ValueError(f"{script} failed\n{result.stdout}{result.stderr}")
    return result.stdout.strip()


def check_platform(platform: Path) -> str:
    package = decode((platform / "package.json").read_bytes())
    require(package["name"] == "wrp-platform-web", "unexpected portal package")
    # These are source presence checks. Only the portal tests exercise routing.
    routes = (platform / "src/shell/routes.ts").read_text(encoding="utf-8")
    manifest = (platform / "src/worlds/manifest.ts").read_text(encoding="utf-8")
    for route in ROUTES:
        require(len(re.findall(r"""(?m)^\s*\{\s*path:\s*['"]""" + re.escape(route)
                               + r"""['"]\s*,""", routes)) == 1, f"missing or repeated route: {route}")
    for world in WORLDS:
        require(len(re.findall(r"""(?m)^\s*id:\s*['"]""" + re.escape(world) + r"""['"]\s*,""",
                               manifest)) == 1, f"missing or repeated world declaration: {world}")
    for path in ("src/platform/PlatformConsole.tsx", "src/platform/PlatformConsole.test.tsx",
                 "src/worlds/manifest.test.ts"):
        require((platform / path).is_file(), f"missing portal source file: {path}")
    return package["version"]


def clean_revision(path: Path) -> str:
    def git(*args: str) -> str:
        return subprocess.check_output(["git", "-C", str(path), *args], encoding="utf-8",
                                       timeout=30).strip()

    require(Path(git("rev-parse", "--show-toplevel")).resolve() == path.resolve(),
            f"{path.name} must be a Git repository root")
    revision = git("rev-parse", "HEAD")
    require(valid_revision(revision) and not git("status", "--porcelain", "--untracked-files=normal"),
            f"{path.name} requires a clean working tree at a known commit")
    return revision


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--platform", type=Path, help="WRP-Platform source tree")
    parser.add_argument("--release", type=Path, help="preview directory or its parent")
    parser.add_argument("--require-current", action="store_true",
                        help="also require matching versions and both clean Git revisions")
    args = parser.parse_args()
    if args.require_current and not (args.platform and args.release):
        parser.error("--require-current needs --platform and --release")
    try:
        version = check_platform(args.platform) if args.platform else None
        if version:
            print(f"Portal {version}, {len(ROUTES)} required route declarations, {len(WORLDS)} worlds")
        else:
            print("SKIP portal source checks (no --platform)")
        if args.release:
            preview = check_release(args.release)
            print(f"Integrity only: {preview.files} files, three native ZIPs, one web ZIP, unsigned")
            print(f"Native {preview.native_version}  WRP {preview.native_commit}")
            print(f"Web {preview.version}  WRP {preview.web_core_commit}  Platform {preview.web_commit}")
            if args.require_current:
                preview.require_current(clean_revision(ROOT), clean_revision(args.platform), version)
                print("Declared sources match both clean checkouts")
            else:
                print("SKIP current source match (use --require-current before distribution)")
        else:
            print("SKIP preview integrity and source match (no --release)")
        for script in CHECKS:
            print(run(script))
    except (OSError, KeyError, TypeError, ValueError, BadZipFile, subprocess.SubprocessError) as error:
        print(f"FAIL first release: {error}", file=sys.stderr)
        return 1
    print("PASS requested structural and inventory checks only")
    print("Separate evidence required for Rust, browser tests, origin, deployment and operator trust.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
