"""Distill matched overlap, two-relay and private discovery runs into a public summary.

Verify the authenticated package digests separately. These comparisons can
detect incomplete or inconsistent reports. The lab operator is still trusted.
"""

import argparse
from datetime import datetime
import json
from pathlib import Path
import sys

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from evidence.replica import ACCOUNT_PROFILES, PROFILES, TARGETS, check_paths, check_placement, fingerprint
from multihost.window import SERVICES, inventories
from release.check_preview import decode, require, sha, valid_revision
from verify_distributed_preview import WINDOWS, inputs


NETWORK = (21, "942817ae69addda947bccc20985b0eeddba334d3d96ba55246d5aab3da10e8d9")
AUTOMATIC = (44, "7cfe9ebad3eac1c9bd94dec43740673bfc4290a53edc55361f59b1be228e7e7a")
CUTOVER = (31, "7c6490f0e45b131b340fdae4ca4d1ee2f502cc2b77289e2c95ad1cc7c93c2bb0")
PROTOCOLS = {**PROFILES, **ACCOUNT_PROFILES}
SCOPE = {
    "controllers": 1, "independent_operators": False, "public_network": False,
    "reachability": "loopback control and private IPv4, mutual TLS over QUIC, prior SSH pins",
    "groups": "seven independent fixed-membership groups with three voters each",
    "window": "two liveness barriers enclosing seven overlapping quorum-read calls",
    "cutover": "explicit route change, separate relays, discarded CLI output after journal commit",
    "excluded": ["WAN", "throughput", "Byzantine faults", "power loss", "production credentials"],
}


def integer(value, minimum=0):
    return type(value) is int and value >= minimum


def time_range(report):
    start, end = [datetime.fromisoformat(report[key]) for key in ("started_utc", "finished_utc")]
    require(start.utcoffset() is not None and end.utcoffset() is not None and start < end, "invalid interval")
    return start, end


def overlap(window, report):
    start, end = time_range(report)
    a, b = time_range(window)
    require(start <= a < b <= end, "overlap outside run")
    delta = window["duration_ns"]
    require(integer(delta, 1) and window["live_voters_at_both_barriers"] == 21, "wrong voter count")
    probes = window["quorum_reads"]
    require(set(probes) == set(SERVICES), "missing quorum reads")
    read_ns = {}
    for service, probe in probes.items():
        begin, finish, leader = [probe[k] for k in ("start_ns", "end_ns", "leader")]
        require(integer(begin) and integer(finish) and begin < finish <= delta
                and integer(leader, 1) and leader <= 3, "invalid probe")
        read_ns[service] = [begin, finish, leader]
    first = max(v[0] for v in read_ns.values())
    last = min(v[1] for v in read_ns.values())
    require(last > first, "sequential reads cannot establish concurrent calls")
    return {"voters": 21, "window_ns": delta, "common_read_interval_ns": last - first,
            "read_start_end_leader": read_ns}


def placements(row, local):
    hosts = [1, 1, 1] if local else [1, 2, 3]
    require(row["physical_hosts"] == len(set(hosts)) and row["voter_hosts"] == hosts,
            "wrong voter placement")


def leaders(group, service, local):
    hosts = [1, 1, 1] if local else [1, 2, 3]
    platforms = ["Windows x86_64"] * 3 if local else ["Windows x86_64", "aarch64", "x86_64"]
    placement = [{"member": i, "host": host, "platform": systems}
                 for i, (host, systems) in enumerate(zip(hosts, platforms), 1)]
    require(group["local_voters" if local else "physical_voters"] == placement and
            group["replica_profile"] == PROTOCOLS[service] and
            group["client_routing"]["public_ipv6_acceptance"] is False, "unexpected group")
    values = [group[k + "_leader"] for k in ("initial", "replacement", "restored")]
    require(all(integer(x, 1) and x <= 3 for x in values) and values[0] != values[1], "bad leader history")
    return values


def remote_hashes(rows, local, programs, service, standby=False):
    require([r["target"] for r in rows] == ([] if local else list(TARGETS)), "missing target")
    for row in rows:
        target = row["target"]
        required = [f"wrp-{service}-replica"]
        if service == "account-assets":
            required.append("wrp-account-assets-client")
            if standby or target == TARGETS[1]:
                required.append("wrp-zeroconf")
        require(row["ssh_pin_matches_prior_evidence"] is True and
                row["verified_sha256"] == {k: programs[target][k] for k in required},
                "wrong remote programs")


def concurrency(report, local, inputs_used):
    require(report["schema"] == "wrp-distributed-preview/1" and report["passed"] is True
            and report["mode"] == ("loopback" if local else "private-ipv4")
            and report["physical_hosts"] == (1 if local else 3)
            and report["unchanged"] is True and report["inputs"] == inputs_used
            and report["portal_required"] is False and "error" not in report, "inconsistent trial")
    stats = inventories(report["groups"], local)
    require(report["inventories"] == stats, "wrong check inventory")
    window = overlap(report["window"], report)
    elections = {}
    for service, group in report["groups"].items():
        placements(group, local)
        require(group["completed"] is True and group["local_removed"] is True
                and "error" not in group and "cleanup_errors" not in group
                and group["remote_removed"] == ([] if local else [True, True])
                and group["distributed_account_clients"] is (not local and service == "account-assets"),
                "failed or incomplete service")
        remote_hashes(group["installed"], local, inputs_used["programs"], service)
        info = group if service == "world" else group[service]
        elections[service] = leaders(info, service, local)
        if service == "account-assets":
            check_placement(info["client_placement"], local)
    return {**window, "elections": elections, "checks": stats, "directories_removed": 7 if local else 21}


def checked_names(checks, expected, local=False, account=False):
    names = []
    for row in checks:
        name = row["name"]
        require(row["passed"] is True and isinstance(name, str), "failed trial check")
        if account:
            require(row["service"] == "account-assets"
                    and ("physical" if local else "local-process") not in name, "invalid check placement")
        names.append(name.replace("local-process", "physical") if local else name)
    require((len(names), fingerprint(names)) == expected, "scenario order or coverage mismatch")
    return names


def probes(rows, adapter, length):
    require(len(rows) == length and all(p["index"] == index and p["adapter"] == adapter
            and p["family"] == "ipv4" and p["status"] in
            {"quorum_read", "unavailable", "handshake_timeout", "handshake", "read", "read_timeout"}
            for index, p in enumerate(rows)), "bad route observation")
    return [p["status"] for p in rows]


def automatic_observations(info, history):
    """Require the unchanged route set through election. Reboot may change the bound ports."""
    require(history[0] == 1 and history[1] in (2, 3) and history[2] in (2, 3),
            "unconfirmed automatic cutover")
    expected = {
        "paired": (2, ["quorum_read", "quorum_read", "unavailable", "unavailable"]),
        "standby": (1, ["quorum_read", "unavailable", "unavailable"]),
        "isolated": (0, ["unavailable", "unavailable"]),
        "direct": (0, ["quorum_read" if i == history[1] else "unavailable" for i in (2, 3)]),
    }
    observed = {}
    for key, (tunnels, statuses) in expected.items():
        rows = info[key]
        require(isinstance(rows, list) and len(rows) == len(statuses), "missing route observations")
        for i, row in enumerate(rows):
            require(isinstance(row, dict) and type(row.get("index")) is int and row == {
                "index": i, "family": "ipv4", "adapter": "tunnel" if i < tunnels else "direct",
                "status": statuses[i]}, "wrong route availability or order")
        observed[key] = statuses
    return observed


def cutover(report, local, programs, *, automatic=False):
    placements(report, local)
    time_range(report)
    schema = "wrp-account-asset-auto-cutover/1" if automatic else "wrp-account-asset-cutover/2"
    require(report["schema"] == schema and report["passed"] is True
            and report["services"] == ["account-assets"] and not report["changed_inputs"]
            and report["source_before"] == report["source_after"] and report["source_before"]
            and report["account_relay_host"] == (1 if local else 3)
            and report["standby_relay_host"] == (1 if local else 2)
            and report.get("distributed_account_clients", False) is (not local)
            and report["public_network"] is False and report["independent_operators"] is False
            and "error" not in report, "incomplete cutover")
    checks = checked_names(report["checks"], AUTOMATIC if automatic else CUTOVER, local, True)
    expected = [] if local else [{"architecture": arch, "removed_temporary_directory": True}
                                 for arch in ("aarch64", "x86_64")]
    expected.append({"member": 1, "removed_temporary_directory": True})
    require(report["cleanup"] == expected, "incomplete cleanup")
    names = ("wrp-account-assets-client.exe", "wrp-account-assets-replica.exe", "wrp-zeroconf.exe")
    require(report["local_binaries"] == {name: programs[WINDOWS][name] for name in names},
            "local program mismatch")
    remote_hashes(report.get("remote_prebuilt", []), local, programs, "account-assets", standby=True)
    info = report["account-assets"]
    check_placement(info["client_placement"], local)
    history = leaders(info, "account-assets", local)
    if automatic:
        check_paths(info["paths"], local)
        return {"passed": len(checks), "sha256": AUTOMATIC[1], "elections": history,
                "routes": automatic_observations(info, history), "directories_removed": len(expected)}
    before = probes(info["before_election"], "direct", 3)
    after = probes(info["direct_only"], "direct", 3)
    require(history[0] == 1 and history[2] != 1 and after[history[1] - 1] == "quorum_read"
            and info["closed_route"] in {"port-unreachable", "no-control-reply"}
            and all(probes(info[key], "tunnel", 1) == ["quorum_read"]
                    for key in ("relay_only", "standby_only")), "missing route transitions")
    return {"passed": len(checks), "sha256": CUTOVER[1], "elections": history,
            "direct_before_election": before, "direct_after_election": after,
            "closed_route": info["closed_route"], "directories_removed": len(expected)}


def network(report, programs):
    require(report["schema"] == "wrp-private-routes/1" and report["passed"] is True
            and report["public_network"] is False and report["independent_operators"] is False
            and report["physical_hosts"] == 3 and report["cleanup"] == [True, True]
            and "error" not in report, "incomplete private route trial")
    time_range(report)
    checks = checked_names(report["checks"], NETWORK)
    require(report["programs"] == {
        "windows": {"wrp-world-client.exe": programs[WINDOWS]["wrp-world-client.exe"]},
        "aarch64": {k: programs[TARGETS[0]][k] for k in ("wrp-world-host", "wrp-zeroconf")},
        "x86_64": {"wrp-zeroconf": programs[TARGETS[1]]["wrp-zeroconf"]},
    }, "wrong route binaries")
    return {"passed": len(checks), "sha256": NETWORK[1], "remote_directories_removed": 2}


def review(root, revision, sources):
    require(valid_revision(revision), "invalid revision")
    local = inputs(root.resolve(), revision, True)
    hosts = inputs(root.resolve(), revision, False)
    reports = {key: decode(raw) for key, raw in sources.items()}
    for key in ("local", "physical", "network"):
        require(reports[key]["revision"] == revision, "mixed revisions")
    require(reports["local_cut"]["source_before"] == reports["physical_cut"]["source_before"],
            "cutover controllers differ")
    return {
        "schema": "wrp-distributed-comparison/1", "revision": revision, "scope": SCOPE,
        "report_sha256": {key: sha(raw) for key, raw in sources.items()},
        "manifest_sha256": hosts["manifests"], "controller_sha256": hosts["controller_sha256"],
        "local": concurrency(reports["local"], True, local),
        "physical": concurrency(reports["physical"], False, hosts),
        "local_cut": cutover(reports["local_cut"], True, local["programs"]),
        "physical_cut": cutover(reports["physical_cut"], False, hosts["programs"]),
        "network": network(reports["network"], hosts["programs"]),
    }


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--root", required=True, type=Path, help="Verified extracted preview root")
    cli.add_argument("--revision", required=True)
    cli.add_argument("--output", required=True, type=Path)
    keys = ("local", "physical", "local_cut", "physical_cut", "network")
    for key in keys:
        cli.add_argument("--" + key.replace("_", "-"), required=True, type=Path)
    args = cli.parse_args()
    result = review(args.root, args.revision, {k: getattr(args, k).read_bytes() for k in keys})
    with args.output.open("x", encoding="utf8", newline="\n") as stream:
        json.dump(result, stream, sort_keys=True, indent=2)
        stream.write("\n")
    print("PASS 21 simultaneous voters, paired 258 and 31 checks, 21 private network checks")


if __name__ == "__main__":
    main()
