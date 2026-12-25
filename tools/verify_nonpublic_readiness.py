"""Check the readiness register and local evidence paths, without promoting any gate."""

from __future__ import annotations

from collections import Counter
import json
from pathlib import Path, PurePosixPath, PureWindowsPath
import re

ROOT = Path(__file__).resolve().parents[1]
PLAN = ROOT / "specs/release/nonpublic-readiness-v1.json"
STATES = ("done-scoped", "partial-local", "blocked-external", "deferred-product")
SIBLINGS = {"WRP-Platform", "WRP-Pilot-Release"}


def validate(plan, root: Path = ROOT):
    if (plan.get("schema") != "wrp-nonpublic-readiness/1"
            or plan.get("status_vocabulary") != list(STATES)):
        raise ValueError("unexpected readiness schema or vocabulary")
    gates = plan.get("gates", [])
    if not isinstance(gates, list) or len(gates) < 20:
        raise ValueError("incomplete gate register")
    seen, external = set(), set()
    counts = Counter()
    for gate in gates:
        key = gate.get("id")
        if not isinstance(key, str) or not re.fullmatch("[a-z][a-z0-9-]+", key) or key in seen:
            raise ValueError(f"invalid or repeated gate id {key!r}")
        seen.add(key)
        status = gate.get("status")
        if status not in STATES:
            raise ValueError(f"{key}: unknown status")
        for field in ("area", "blocker_class", "verification"):
            if not isinstance(gate.get(field), str) or not gate[field].strip():
                raise ValueError(f"{key}: missing {field}")
        if (type(gate.get("local_required")) is not bool
                or gate["local_required"] != (status in ("done-scoped", "partial-local"))):
            raise ValueError(f"{key}: inconsistent local scope")
        if (status == "done-scoped") != (gate["blocker_class"] == "none"):
            raise ValueError(f"{key}: inconsistent blocker")
        evidence = gate.get("evidence")
        if (not isinstance(evidence, list) or not evidence
                or any(not isinstance(path, str) or not path for path in evidence)
                or len(set(evidence)) != len(evidence)):
            raise ValueError(f"{key}: missing or duplicate evidence")
        for name in evidence:
            path = PurePosixPath(name)
            if (not path.parts or path.as_posix() != name or ".." in path.parts
                    or PureWindowsPath(name).anchor or ":" in name or "\\" in name):
                raise ValueError(f"{key}: invalid evidence reference {name}")
            if path.parts[0] in SIBLINGS and len(path.parts) > 1:
                external.add(name)
                continue
            target = root / path
            if not target.resolve().is_relative_to(root.resolve()) or not target.exists():
                raise ValueError(f"{key}: missing repository evidence {name}")
        counts[status] += 1
    return {state: counts[state] for state in STATES}, external


def main():
    try:
        counts, external = validate(json.loads(PLAN.read_text(encoding="utf-8")))
    except (OSError, ValueError, TypeError, AttributeError) as error:
        raise SystemExit(f"FAIL nonpublic readiness: {error}") from error
    print("PASS nonpublic readiness:", sum(counts.values()), "gates", counts)
    print(f"  {len(external)} sibling references outside this source-only check")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
