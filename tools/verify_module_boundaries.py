#!/usr/bin/env python3
"""Validate the logical-module to crate boundary catalog."""

from __future__ import annotations

import json
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
CATALOG = ROOT / "specs" / "architecture" / "module-map-v1.json"
BOUNDARIES = ROOT / "specs" / "architecture" / "module-boundaries-v1.json"


def fail(message: str) -> None:
    raise SystemExit(f"FAIL module boundaries: {message}")


def main() -> int:
    catalog = json.loads(CATALOG.read_text(encoding="utf-8"))
    boundaries = json.loads(BOUNDARIES.read_text(encoding="utf-8"))
    if boundaries.get("schema") != "wrp-module-boundaries/1":
        fail("unexpected schema")
    modules = {item["id"] for item in catalog.get("components", [])}
    ownership = boundaries.get("module_ownership", {})
    if modules != set(ownership):
        fail(f"ownership mismatch: catalog={sorted(modules)} ownership={sorted(ownership)}")
    crates = boundaries.get("crates", {})
    for module, entry in ownership.items():
        primary = entry.get("primary")
        if primary not in crates:
            fail(f"{module}: primary crate {primary!r} is not registered")
        if module not in crates[primary].get("owns", []):
            fail(f"{module}: primary crate {primary} does not declare ownership")
        if primary in entry.get("support", []):
            fail(f"{module}: primary crate is duplicated as support")
        for support in entry.get("support", []):
            if support not in crates:
                fail(f"{module}: support crate {support!r} is not registered")
            if module not in crates[support].get("supports", []):
                fail(f"{module}: support crate {support} does not declare participation")
        if not entry.get("facade"):
            fail(f"{module}: missing public facade")
    for crate, entry in crates.items():
        if entry.get("layer") not in {"standard", "kernel", "adapter", "runtime", "application"}:
            fail(f"{crate}: invalid layer")
        if not entry.get("owns"):
            fail(f"{crate}: empty ownership list")
        for module in entry["owns"]:
            if module not in modules:
                fail(f"{crate}: unknown module {module}")
        for module in entry.get("supports", []):
            if module not in modules:
                fail(f"{crate}: unknown supported module {module}")
    if len(modules) != 27:
        fail(f"expected 27 catalog modules, found {len(modules)}")
    print(
        "PASS module boundaries: "
        f"{len(modules)} modules, {len(crates)} crates, "
        f"{len(boundaries.get('split_triggers', []))} split triggers"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

