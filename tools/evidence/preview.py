"""Compare sequential and unchanged-config cutover trials against reviewed native packages.

Run from a trusted WRP Git checkout. Only public, bounded observations are written.
The trial controller is trusted. Check the origin of the native ZIPs separately.
"""
import argparse
import json
from pathlib import Path
import sys

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from evidence.distributed import PROTOCOLS, cutover, leaders, placements, time_range
from evidence.replica import TARGETS, check_placement, git_source
from evidence.replication_run import CONTRACT, quorum_record
from multihost.window import SERVICES
from release.check_preview import decode, require, sha, valid_revision
from verify_distributed_preview import inputs, WINDOWS

KEYS = ("local", "physical", "local_auto", "physical_auto")


def check_run(report, local):
    placements(report, local)
    time_range(report)
    mode = "local-processes" if local else "prebuilt-no-remote-tests"
    expected = [] if local else [dict(architecture=arch, removed_temporary_directory=True)
                                 for arch in ("aarch64", "x86_64")]
    expected.append(dict(member=1, removed_temporary_directory=True))
    require(type(report["physical_hosts"]) is int and all(type(n) is int for n in report["voter_hosts"])
            and report["execution_mode"] == mode and report["passed"] is True and "error" not in report
            and report["cleanup"] == expected and not report["changed_inputs"]
            and report["source_before"] == report["source_after"] and report["source_before"]
            and report["remote_builds"] == [] and report["source_archive_uploaded"] is False
            and report["prebuilt_linux_abi"] == (None if local else "musl"),
            "incomplete trial, changed input, or unverified deployment")


def sequential(report, local, programs):
    check_run(report, local)
    schema = "wrp-rust-process-replication/1" if local else "wrp-rust-physical-replication/1"
    require(report["schema"] == schema and report["services"] == list(SERVICES)
            and not report.get("distributed_account_clients") and "account_relay_host" not in report,
            "wrong sequential topology")
    expected = {f"wrp-{service}-{role}.exe" for service in SERVICES for role in ("replica", "client")}
    require(report["local_binaries"] == {p: programs[WINDOWS][p] for p in expected},
            "different Windows executables")
    remote = report.get("remote_prebuilt", [])
    require([r["target"] for r in remote] == ([] if local else list(TARGETS)), "wrong Linux targets")
    for row in remote:
        names = [f"wrp-{s}-replica" for s in SERVICES]
        require(row["ssh_pin_matches_prior_evidence"] is True
                and row["verified_sha256"] == {k: programs[row["target"]][k] for k in names},
                "unconfirmed Linux deployment")
    catalog = decode(CONTRACT.read_bytes())
    require(catalog["schema"] == "wrp-replica-scenarios/1"
            and [r["service"] for r in catalog["services"]] == list(SERVICES), "unexpected catalog")
    ordered = []
    elections, counts = {}, {}
    for spec in catalog["services"]:
        service = spec["service"]
        info = report if service == "world" else report[service]
        require(spec["replica_profile"] == PROTOCOLS[service], "unexpected replica profile")
        elections[service] = leaders(info, service, local)
        if service == "account-assets":
            check_placement(info["client_placement"], True)  # all clients are on the controller
        observations = [quorum_record(item, set(spec["checks"])) for item in info["quorum_observations"]]
        require(len(observations) >= 3 and all(row["outcome"] == "quorum-readable" for row in observations)
                and observations[-1]["member"] == elections[service][-1]
                and all(leader in {row["member"] for row in observations} for leader in elections[service]),
                "missing or inconsistent quorum samples")
        counts[service] = len(spec["checks"])
        ordered.extend((service, name) for name in spec["checks"])
    observed = []
    for row in report["checks"]:
        name = row["name"]
        require(row["passed"] is True and ("physical" if local else "local-process") not in name,
                "failed or misplaced scenario")
        observed.append((row["service"], name.replace("local-process", "physical") if local else name))
    require(ordered == observed and len(ordered) == 254, "unexpected scenario coverage or order")
    return {"passed": len(ordered), "services": counts, "elections": elections,
            "directories_removed": len(report["cleanup"])}


def review(root, revision, sources):
    require(valid_revision(revision) and set(sources) == set(KEYS), "expected version and four trials")
    inventory = inputs(root.resolve(), revision, False)
    reports = {key: decode(raw) for key, raw in sources.items()}
    source = reports["local"]["source_before"]
    require(all(r["source_before"] == source for r in reports.values()), "different trial inputs")
    git = git_source(revision, observed=source)
    summary = {"schema": "wrp-preview-recovery/1", "revision": revision,
               "scope": "One controller. Synthetic accounts. Seven groups run sequentially. "
                        "A separate device keeps its relay configuration through election. "
                        "After restart the temporary endpoints are registered again.",
               "independent_operators": False, "public_network": False, "release_acceptance": False,
               "report_sha256": {k: sha(raw) for k, raw in sources.items()},
               "manifest_sha256": inventory["manifests"], "git_inventory_sha256": git["git_inventory_sha256"],
               "tested_inventory_sha256": git["tested_inventory_sha256"]}
    for key, report in reports.items():
        local = key.startswith("local")
        if key.endswith("_auto"):
            check_run(report, local)
            value = cutover(report, local, inventory["programs"], automatic=True)
        else:
            value = sequential(report, local, inventory["programs"])
        summary[key] = value
    return summary


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--revision", required=True)
    for name in (*KEYS, "root", "output"):
        parser.add_argument("--" + name.replace("_", "-"), type=Path, required=True)
    args = parser.parse_args()
    result = review(args.root, args.revision, {k: getattr(args, k).read_bytes() for k in KEYS})
    with args.output.open("x", encoding="utf-8", newline="\n") as out:
        json.dump(result, out, sort_keys=True, indent=2)
        out.write("\n")
    print("PASS paired 254 sequential checks and 44 automatic cutover checks")


if __name__ == "__main__":
    main()
