"""Check links, dependency IDs, and scenario references in the WRP release design."""

from __future__ import annotations

import json
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
PLAN_PATH = ROOT / "specs" / "release" / "v1-design-plan.json"
STATUS_VALUES = {
    "candidate",
    "specified",
    "implemented_unverified",
    "verified_scoped",
    "blocked_external",
    "deferred",
}


def verify_plan() -> dict[str, object]:
    plan = json.loads(PLAN_PATH.read_text(encoding="utf-8"))
    errors: list[str] = []
    requirements = plan.get("requirements", [])
    raw_ids = [item.get("id") for item in requirements]
    ids = set(raw_ids)
    raw_scenarios = plan.get("acceptance_scenarios", [])
    scenarios = set(raw_scenarios)
    if len(ids) != len(raw_ids):
        errors.append("duplicate requirement ID")
    if len(scenarios) != len(raw_scenarios):
        errors.append("duplicate acceptance scenario ID")

    for baseline in plan.get("baseline", []):
        if not (ROOT / baseline).exists():
            errors.append(f"missing baseline file: {baseline}")

    for item in requirements:
        requirement_id = item.get("id", "<unknown>")
        for field in (
            "scope",
            "contract",
            "owner_component",
            "blocking_reason",
            "next_action",
        ):
            if not item.get(field):
                errors.append(f"missing {field} for {requirement_id}")
        for field in ("design_status", "implementation_status", "test_status"):
            if item.get(field) not in STATUS_VALUES:
                errors.append(f"invalid {field} for {requirement_id}")
        for dependency in item.get("depends_on", []):
            if dependency not in ids:
                errors.append(f"unknown dependency {requirement_id} -> {dependency}")
        for scenario in item.get("acceptance_scenarios", []):
            if scenario not in scenarios:
                errors.append(f"unknown scenario {requirement_id} -> {scenario}")
        for reference in item.get("evidence", []):
            if not (ROOT / reference).exists():
                errors.append(f"missing evidence {requirement_id} -> {reference}")

    cycle_state: dict[str, int] = {}

    def visit(requirement_id: str) -> None:
        state = cycle_state.get(requirement_id, 0)
        if state == 1:
            errors.append(f"dependency cycle at {requirement_id}")
            return
        if state == 2:
            return
        cycle_state[requirement_id] = 1
        item = next((row for row in requirements if row.get("id") == requirement_id), None)
        if item is not None:
            for dependency in item.get("depends_on", []):
                if dependency in ids:
                    visit(dependency)
        cycle_state[requirement_id] = 2

    for requirement_id in ids:
        if isinstance(requirement_id, str):
            visit(requirement_id)

    status_summary = {
        field: {
            status: sum(1 for row in requirements if row.get(field) == status)
            for status in sorted(STATUS_VALUES)
        }
        for field in ("design_status", "implementation_status", "test_status")
    }
    return {
        "passed": not errors,
        "requirement_count": len(requirements),
        "acceptance_scenario_count": len(scenarios),
        "status_summary": status_summary,
        "errors": errors,
    }


def main() -> int:
    report = verify_plan()
    print(json.dumps(report, indent=2, ensure_ascii=False))
    return 0 if report["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
