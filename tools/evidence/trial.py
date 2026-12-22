"""Validate local reports in memory and show grouped, anonymous trial counts.

Reports are optional, self-reported and unsigned. This tool has no network
client and does not infer numbers of unique machines, operators or people.
"""
import argparse
from collections import Counter, defaultdict
import json
from pathlib import Path
import re

from jsonschema import Draft202012Validator

ROOT = Path(__file__).resolve().parents[2]
SCHEMA = json.loads((ROOT / "specs/validation/trial-report-v1.json").read_text(encoding="utf-8"))
Draft202012Validator.check_schema(SCHEMA)
VALIDATOR = Draft202012Validator(SCHEMA)
STEPS = tuple(row["const"] for row in SCHEMA["properties"]["checks"]["prefixItems"])
LIMIT = 8192


def unique(pairs):
    result = {}
    for k, v in pairs:
        if k in result:
            raise ValueError("duplicate field")
        result[k] = v
    return result


def read_report(data):
    if not 0 < len(data) <= LIMIT:
        raise ValueError("unexpected report size")
    value = json.loads(data.decode("utf-8"), object_pairs_hook=unique)
    if not VALIDATOR.is_valid(value):
        raise ValueError("unrecognized report")
    if any(type(value[k]) is not int for k in ("duration_ms", "physical_hosts", "operators", "voters")):
        raise ValueError("invalid counter")
    revision = value["source_revision"]
    if revision is not None and not re.fullmatch("[0-9a-f]{40}", revision):
        raise ValueError("invalid revision")
    if not re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+(?:-[0-9a-z.-]+)?", value["runtime_version"]):
        raise ValueError("invalid version")
    count = len(value["checks"])
    if value["family"] == "unavailable":
        if count or value["cleaned"] or value["stopped_at"] != "loopback_unavailable":
            raise ValueError("inconsistent loopback result")
    elif not value["passed"]:
        expected = STEPS[count] if count < len(STEPS) else "shutdown"
        if value["stopped_at"] != expected or (count == len(STEPS) and value["cleaned"]):
            raise ValueError("inconsistent last step")
    return value


def summarize(paths):
    fields = ("source_revision", "runtime_version", "os", "arch", "family")
    groups = defaultdict(list)
    seen = set()
    duplicates = 0
    for path in paths:
        if path.is_symlink() or not path.is_file():
            raise ValueError("not a regular file")
        with path.open("rb") as stream:
            row = read_report(stream.read(LIMIT + 1))
        key = json.dumps(row, sort_keys=True, separators=(",", ":"))
        if key in seen:
            duplicates += 1
            continue
        seen.add(key)
        groups[tuple(row[k] for k in fields)].append(row)
    summaries = []
    for key, rows in sorted(groups.items(), key=lambda pair: str(pair[0])):
        successes = [r for r in rows if r["passed"]]
        times = sorted(r["duration_ms"] for r in successes)
        summaries.append({
            **dict(zip(fields, key)),
            "reports": len(rows), "passed": len(successes),
            "stopped_at": dict(Counter(r["stopped_at"] for r in rows if not r["passed"])),
            "cleanup_unconfirmed": sum(not r["cleaned"] for r in rows),
            "pass_median_ms": (times[(len(times)-1)//2] + times[len(times)//2]) / 2 if times else None,
        })
    return {
        "schema": "wrp-trial-summary/1", "scope": "unsigned-loopback-reports",
        "distinct_reports": len(seen), "identical_content_ignored": duplicates,
        "unique_machines_known": False, "public_reachability_tested": False,
        "groups": summaries,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("reports", type=Path, nargs="+", help="New JSON reports or directories of JSON reports")
    parser.add_argument("--output", type=Path, help="Write to a new file outside the input directories")
    args = parser.parse_args()
    try:
        paths = []
        for source in args.reports:
            if source.is_symlink():
                raise ValueError("linked input")
            if source.is_dir():
                if args.output and args.output.resolve().parent == source.resolve():
                    raise ValueError("mixed report folder")
                paths.extend(sorted(source.glob("*.json")))
            else:
                paths.append(source)
        if not 1 <= len(paths) <= 4096:
            raise ValueError("unexpected report count")
        report = json.dumps(summarize(paths), indent=2, sort_keys=True)
        if args.output:
            with args.output.open("x", encoding="utf-8", newline="\n") as target:
                target.write(report + "\n")
    except (OSError, ValueError, RecursionError, OverflowError):
        parser.error("Expected 1–4096 valid reports and a new, separate output path. No input content is echoed.")
    print(report)


if __name__ == "__main__":
    main()
