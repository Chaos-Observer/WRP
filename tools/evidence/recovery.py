"""Compare device authorization before enrollment and after restart on the same release."""

import argparse
from collections import Counter
import json
from pathlib import Path
import sys

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from evidence.distributed import checked_names, integer, leaders, placements, remote_hashes, time_range
from evidence.replica import SHA256, fingerprint
from release.check_preview import decode, require, sha, valid_revision
from verify_distributed_preview import inputs, WINDOWS

CHECKS = (58, "721a8c04c214fc9a4c0736126ff52666975c8b2643c5f1ad4f930fcbecae9fba")


def validate(report, local, programs):
    placements(report, local)
    time_range(report)
    require(report["schema"] == "wrp-account-recovery-audit/1" and report["passed"] is True
            and report["public_network"] is False and report["independent_operators"] is False
            and report["services"] == ["account"] and not report["changed_inputs"]
            and not report["remote_builds"] and report["source_archive_uploaded"] is False
            and report["source_before"] == report["source_after"] and "error" not in report,
            "incomplete recovery trial")
    for path in ["tools/multihost/account.py", "tools/multihost/cluster.py",
                 "tools/verify_rust_replica_multihost.py", "crates/wrp-replication/src/account_region.rs"]:
        require(SHA256.fullmatch(report["source_before"][path]), "missing controller input")
    cleanup = [] if local else [dict(architecture=a, removed_temporary_directory=True)
                                for a in ("aarch64", "x86_64")]
    cleanup.append(dict(member=1, removed_temporary_directory=True))
    require(report["cleanup"] == cleanup, "missing cleanup")
    binaries = ("wrp-account-client.exe", "wrp-account-replica.exe")
    require(report["local_binaries"] == {k: programs[WINDOWS][k] for k in binaries}, "program mismatch")
    remote_hashes(report.get("remote_prebuilt", []), local, programs, "account")
    require(all(row["service"] == "account" and ("physical" if local else "local-process") not in row["name"]
                for row in report["checks"]), "wrong trial")
    checked_names(report["checks"], CHECKS, local)
    account = report["account"]
    elections = leaders(account, "account", local)
    require(account["election"] == elections[:2], "leader mismatch")
    expected = ([{"phase": "before", "result": "Denied", "device_read": "Denied"}] * 8
                + [{"phase": "restart", "result": "Denied", "retained": True}] * 8)
    require(account["controller_decisions"] == expected
            and all(item.get("retained", True) is True for item in account["controller_decisions"]),
            "device authorization observations differ")
    trace = account["response_classes"]
    require(all(row["kind"] in {"submit", "read", "control"} and integer(row["duration_ms"])
                and row["result"] in {"Invalid", "Denied", "Controlled", "Applied", "Rejected", "Snapshot"}
                for row in trace), "unexpected account response")
    require(Counter((row["kind"], row["result"]) for row in trace) == {
        ("control", "Denied"): 16, ("control", "Controlled"): 7, ("control", "Invalid"): 1,
        ("read", "Snapshot"): 12, ("read", "Denied"): 11,
        ("submit", "Applied"): 4, ("submit", "Denied"): 3, ("submit", "Rejected"): 1,
    }, "missing or unexpected response classifications")
    return {"hosts": report["physical_hosts"], "checks_passed": len(report["checks"]),
            "started_utc": report["started_utc"], "finished_utc": report["finished_utc"],
            "leaders": elections, "blocked_before_enrollment": 8, "blocked_after_restart": 8,
            "first_enrollment_fresh": True, "retry_replayed": True, "directories_removed": len(cleanup)}


def compare(root, revision, first, second):
    require(valid_revision(revision), "invalid runtime commit")
    inventory = inputs(root.resolve(), revision, False)
    left, right = decode(first), decode(second)
    require(left["source_before"] == right["source_before"] and left["local_binaries"] == right["local_binaries"],
            "different trial inputs")
    programs = inventory["programs"]
    return {"schema": "wrp-account-recovery-comparison/1", "revision": revision,
            "scope": "Two topologies, fixed membership and synthetic identities under one operator. "
                     "Separate repeat trials cannot classify an earlier unrecorded response.",
            "public_network": False, "independent_operators": False, "checks_sha256": CHECKS[1],
            "manifest_sha256": inventory["manifests"], "source_inventory_sha256": fingerprint(left["source_before"]),
            "local": dict(validate(left, True, programs), report_sha256=sha(first)),
            "physical": dict(validate(right, False, programs), report_sha256=sha(second))}


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--revision", required=True)
    for name in ("local", "physical", "root", "output"):
        cli.add_argument("--" + name, type=Path, required=True)
    args = cli.parse_args()
    verdict = compare(args.root, args.revision, args.local.read_bytes(), args.physical.read_bytes())
    with args.output.open("x", encoding="utf-8", newline="\n") as out:
        json.dump(verdict, out, sort_keys=True, indent=2)
        out.write("\n")
    print("PASS 58 checks per topology, including 16 denials and independent state reads")
