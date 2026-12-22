"""Validate WRP v1.2 design traceability. Structural checks never certify runtime behavior."""
from __future__ import annotations

import argparse
from collections import Counter
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path, PureWindowsPath
import re
import sys

ROOT = Path(__file__).resolve().parents[1]
MANIFEST = "specs/architecture/v1.2.json"
# This catalog fixes the declared candidate scope. Shrinking it requires a new design version.
CATALOG = {"components": ("C", 16), "interfaces": ("I", 16),
           "decisions": ("ADR", 16), "milestones": ("M", 7),
           "scenarios": ("A", 24), "requirements": ("R", 40)}
LEVELS = {"L0", "L1", "L2", "L3", "L4", "L5"}


def validate(manifest, root=ROOT):
    """Return diagnostics without modifying the manifest, files or invoking the network."""
    errors = []
    root = Path(root).resolve()

    def error(where, reason):
        errors.append(f"{where}: {reason}")

    def nonempty(value):
        return isinstance(value, str) and bool(value.strip())

    def strings(value, where):
        if not isinstance(value, list) or not value or not all(nonempty(x) for x in value):
            error(where, "expected nonempty string list")
            return []
        if len(set(value)) != len(value):
            error(where, "duplicate entries")
        return value

    def local_path(value, where):
        if not nonempty(value):
            error(where, "missing relative path")
            return None
        if "\\" in value or PureWindowsPath(value).drive or Path(value).is_absolute() or ".." in Path(value).parts:
            error(where, "path must stay inside repository using canonical relative spelling")
            return None
        path = (root / value).resolve()
        try:
            path.relative_to(root)
        except ValueError:
            error(where, "path escapes repository")
            return None
        if not path.is_file():
            error(where, "file does not exist")
            return None
        return path

    if not isinstance(manifest, dict):
        return ["manifest: expected object"]
    for field, expected in (("schema", "wrp-architecture-plan/1"),
                            ("design_version", "1.2-candidate"), ("design_status", "candidate")):
        if manifest.get(field) != expected:
            error(field, f"expected {expected}")
    for field in ("scope_statement", "dependency_semantics", "evidence_policy"):
        if not nonempty(manifest.get(field)):
            error(field, "missing explanation")
    documents = strings(manifest.get("documents"), "documents")
    for doc in documents:
        local_path(doc, "documents")
        if not doc.endswith(".md"):
            error(doc, "design document must be Markdown")
    schemas = manifest.get("schemas")
    schemas = strings(schemas, "schemas")
    for schema_path in schemas:
        local_path(schema_path, "schemas")
    if "specs/architecture/call-observation-1.schema.json" not in schemas:
        error("schemas", "call observation schema must be indexed")
    if "specs/architecture/call-observation-1.json" not in schemas:
        error("schemas", "call observation vectors must be indexed")
    indexes = {}
    for group, (prefix, count) in CATALOG.items():
        rows = manifest.get(group)
        if not isinstance(rows, list):
            error(group, "expected list")
            rows = []
        ids = [row.get("id") for row in rows if isinstance(row, dict)]
        valid_ids = [x for x in ids if isinstance(x, str)]
        if len(valid_ids) != len(rows):
            error(group, "each row needs a string id and object value")
        for value, occurrences in Counter(valid_ids).items():
            if occurrences != 1:
                error(group, f"duplicate id {value}")
        expected = {f"{prefix}{i:02}" for i in range(1, count + 1)}
        if set(valid_ids) != expected:
            error(group, f"candidate catalog differs, missing={sorted(expected-set(valid_ids))}, extra={sorted(set(valid_ids)-expected)}")
        indexes[group] = {row["id"]: row for row in rows if isinstance(row, dict) and isinstance(row.get("id"), str)}
        for row in indexes[group].values():
            loc = row["id"]
            if group != "decisions" and not nonempty(row.get("title")):
                error(loc, "missing title")
            doc = row.get("document")
            local_path(doc, loc + ".document")
            if doc not in documents:
                error(loc, "document is outside design index")

    def refs(row, field, group):
        values = strings(row.get(field), row["id"] + "." + field)
        for value in values:
            if value not in indexes[group]:
                error(row["id"], f"unresolved {field} reference {value}")
        return values

    def dag(group):
        graph = indexes[group]
        for key, row in graph.items():
            deps = row.get("dependencies")
            if not isinstance(deps, list) or not all(isinstance(x, str) for x in deps):
                error(key, "dependencies must be a string list")
                continue
            if len(set(deps)) != len(deps):
                error(key, "duplicate dependency")
            for dep in deps:
                if dep not in graph:
                    error(key, f"unknown dependency {dep}")
        visiting, done = set(), set()
        def visit(key):
            if key in visiting:
                error(key, "dependency cycle")
                return
            if key in done:
                return
            visiting.add(key)
            deps = graph[key].get("dependencies", [])
            for dep in deps if isinstance(deps, list) else []:
                if isinstance(dep, str) and dep in graph:
                    visit(dep)
            visiting.remove(key)
            done.add(key)
        for key in graph:
            visit(key)

    dag("components")
    dag("milestones")
    for row in indexes["decisions"].values():
        refs(row, "scenarios", "scenarios")
    for row in indexes["scenarios"].values():
        for field in ("preconditions", "steps", "pass_criteria", "failure_criteria"):
            strings(row.get(field), row["id"] + "." + field)
        old = strings(row.get("legacy_acceptance"), row["id"] + ".legacy_acceptance")
        if any(not re.fullmatch(r"D(0[1-9]|1[0-2])", x) for x in old):
            error(row["id"], "invalid legacy acceptance id")
        if not isinstance(row.get("required_evidence_level"), str) or row["required_evidence_level"] not in LEVELS:
            error(row["id"], "unknown evidence level")
        if row.get("status") != "planned":
            error(row["id"], "this candidate catalog only admits planned scenarios, attach execution evidence in a separate result manifest")
    used = {group: set() for group in ("components", "interfaces", "scenarios", "milestones")}
    for row in indexes["requirements"].values():
        for group in ("components", "interfaces", "scenarios"):
            used[group].update(refs(row, group, group))
        if not isinstance(row.get("components"), list) or row.get("owner") not in row["components"]:
            error(row["id"], "owner must be a responsible component")
        ms = row.get("milestone")
        if not isinstance(ms, str) or ms not in indexes["milestones"]:
            error(row["id"], "unknown milestone")
        else:
            used["milestones"].add(ms)
        status = row.get("status")
        if not isinstance(status, str) or status not in {"design_candidate", "partial"}:
            error(row["id"], "candidate requirements cannot claim accepted implementation")
        evidence = row.get("current_evidence")
        if not isinstance(evidence, list):
            error(row["id"], "evidence must be a list")
            evidence = []
        if status == "partial" and not evidence:
            error(row["id"], "partial status needs scoped existing evidence")
        if status == "design_candidate" and evidence:
            error(row["id"], "existing evidence requires partial status and scoped limitations")
        for item in evidence:
            if not isinstance(item, dict):
                error(row["id"], "evidence entry must be object")
                continue
            local_path(item.get("path"), row["id"] + ".evidence")
            if not isinstance(item.get("kind"), str) or item["kind"] not in {"existing_test", "existing_contract", "archived_run"}:
                error(row["id"], "unknown evidence kind")
            if not nonempty(item.get("scope")):
                error(row["id"], "evidence requires explicit scope and limitations")
            if item.get("proves_full_requirement") is not False:
                error(row["id"], "partial references cannot prove entire candidate requirement")
    for group, seen in used.items():
        missing = set(indexes[group]) - seen
        if missing:
            error(group, f"orphaned catalog entries {sorted(missing)}")
    # Check that the prose retains the exact catalog anchors used by machine references.
    for group, filename in (("components", "system.md"), ("interfaces", "protocol.md"),
                            ("decisions", "decisions.md"), ("milestones", "delivery.md")):
        p = root / "docs/project/architecture" / filename
        if p.is_file():
            prose = p.read_text(encoding="utf-8")
            for key in indexes[group]:
                if not re.search(r"\b" + re.escape(key) + r"\b", prose):
                    error(key, f"missing prose anchor in {filename}")
    if errors:
        return errors
    decision_path = root / "docs/project/architecture/decisions.md"
    if decision_path.is_file():
        decision_prose = decision_path.read_text(encoding="utf-8")
        for row in indexes["decisions"].values():
            matching = [line for line in decision_prose.splitlines() if line.startswith("| " + row["id"] + " |")]
            if len(matching) != 1 or set(re.findall(r"A[0-9]{2}", matching[0])) != set(row.get("scenarios", [])):
                error(row["id"], "decision acceptance references differ from manifest")
    if errors:
        return errors
    coverage = root / "docs/project/architecture/coverage.md"
    scenarios = root / "docs/project/architecture/scenarios.md"
    if coverage.is_file():
        prose = coverage.read_text(encoding="utf-8")
        for row in indexes["requirements"].values():
            expected = "| " + " | ".join([row["id"] + " " + row.get("title", ""),
                ", ".join(row.get("components", [])), ", ".join(row.get("interfaces", [])),
                ", ".join(row.get("scenarios", [])), row.get("milestone", ""),
                row.get("status", ""), "[" + Path(row.get("document", "")).stem + "](" + Path(row.get("document", "")).name + ")"]) + " |"
            if expected not in prose:
                error(row["id"], "human-readable coverage differs from manifest")
    if scenarios.is_file():
        prose = scenarios.read_text(encoding="utf-8")
        for row in indexes["scenarios"].values():
            heading = "## " + row["id"] + " " + row.get("title", "")
            if heading not in prose:
                error(row["id"], "missing human-readable scenario")
            for field in ("preconditions", "steps", "pass_criteria", "failure_criteria"):
                values = row.get(field, [])
                for value in values if isinstance(values, list) else []:
                    if isinstance(value, str) and value not in prose:
                        error(row["id"], "human-readable scenario differs from manifest")
    return errors


def source_inventory(manifest, root=ROOT):
    paths = set(manifest["documents"]) | {MANIFEST, "tools/verify_architecture.py", "conformance/review/check_architecture.py", "wrp_runtime/call_contract.py", "conformance/models/check_call_contract.py", "conformance/models/check_read_permit_model.py", "wrp_runtime/read_permit.py", "conformance/models/check_read_permit_contract.py", "wrp_runtime/read_permit_store.py", "conformance/models/check_read_permit_store.py", "wrp_runtime/read_permit_replica.py", "conformance/models/check_read_permit_replica.py", "tools/record_verification.py", "conformance/review/check_verification_evidence.py", "docs/project/runtime/response-proof-recovery.md"}
    paths.update(manifest.get("schemas", []))
    for row in manifest["requirements"]:
        paths.update(item["path"] for item in row["current_evidence"])
    return {name: hashlib.sha256((Path(root) / name).read_bytes()).hexdigest() for name in sorted(paths)}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--report", type=Path, help="write a new report, never overwrite existing evidence")
    args = parser.parse_args()
    try:
        manifest = json.loads((ROOT / MANIFEST).read_text(encoding="utf-8"))
        errors = validate(manifest)
        report = {"schema": "wrp-architecture-check/1", "created_utc": datetime.now(timezone.utc).isoformat(),
                  "result": "fail" if errors else "pass", "scope": "structural design traceability only",
                  "counts": {key: len(manifest.get(key, [])) for key in CATALOG}, "errors": errors,
                  "source_sha256": source_inventory(manifest) if not errors else {}}
        if args.report:
            args.report.parent.mkdir(parents=True, exist_ok=True)
            with args.report.open("x", encoding="utf-8") as stream:
                json.dump(report, stream, ensure_ascii=False, indent=2)
                stream.write("\n")
        print(json.dumps({k: v for k, v in report.items() if k != "source_sha256"}, ensure_ascii=False, indent=2))
        return 1 if errors else 0
    except (OSError, ValueError, TypeError) as exc:
        print(f"FAIL architecture validation: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
