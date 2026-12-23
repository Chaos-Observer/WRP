"""Create a bounded public summary of one successful or failed replica trial.

Reads known test fields and fixed result classes only. Original reports and build
logs remain private. Summaries are unsigned observations by the trial controller.
They preserve failures and never qualify as independent-operator attestation.
"""

import argparse
from datetime import datetime
import hashlib
import json
from pathlib import Path, PurePosixPath
import re

ROOT = Path(__file__).resolve().parents[2]
CONTRACT = ROOT / "specs/validation/replica-scenarios-v1.json"
SHA = re.compile(r"[0-9a-f]{64}")
PROFILE = "wrp-replication-run/1"
ERRORS = frozenset({
    "RuntimeError", "ClientFailure", "ElectionFailure", "TimeoutExpired", "ValueError",
    "JSONDecodeError", "OSError", "ConnectionError", "SSHException", "AuthenticationException",
})
REASONS = frozenset({
    "client-deadline", "client-exit", "quorum-read-unavailable", "relay-unavailable",
    "request-deadline", "invalid-target", "relay-quota", "submission-uncertain",
    "client-rejected", "invalid-response", "process-exited", "request-timeout", "no-quorum",
    "quorum-readable", "unexpected-response", "unobserved",
})
KINDS = frozenset({"client-failure", "leader-election-timeout", "subprocess-timeout",
                   "runtime-error", "unexpected-error"})
CODES = frozenset({"leader-election-timeout", "replication-check-failed", "remote-workspace-test-failed",
                   "remote-binary-build-failed", "local-binaries-changed-before-run",
                   "local-binaries-changed-during-run", "runtime-error"})


def require(condition, message):
    if not condition:
        raise ValueError(message)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def decode(raw):
    def unique(pairs):
        value = dict(pairs)
        require(len(value) == len(pairs), "duplicate JSON field")
        return value
    require(0 < len(raw) <= 4 * 1024**2, "unexpected report size")
    return json.loads(raw.decode("utf-8"), object_pairs_hook=unique)


def fingerprint(value):
    return sha(json.dumps(value, sort_keys=True, separators=(",", ":")).encode("ascii"))


def counter(value, maximum=2**53 - 1):
    return type(value) is int and 0 <= value <= maximum


def timestamp(value):
    require(isinstance(value, str) and len(value) <= 40, "invalid UTC time")
    parsed = datetime.fromisoformat(value)
    require(parsed.utcoffset() is not None and parsed.utcoffset().total_seconds() == 0,
            "expected UTC time")
    return parsed


def manifest(value):
    require(isinstance(value, dict) and 1 <= len(value) <= 20000, "invalid input inventory")
    for name, digest in value.items():
        require(isinstance(name, str), "invalid inventory path")
        path = PurePosixPath(name)
        require(isinstance(name, str) and 0 < len(name) <= 240 and name == path.as_posix()
                and not path.is_absolute() and ".." not in path.parts
                and re.fullmatch(r"[A-Za-z0-9_./-]+", name)
                and isinstance(digest, str) and SHA.fullmatch(digest), "invalid input entry")
    return {"files": len(value), "sha256": fingerprint(value)}


def context(value):
    if not isinstance(value, dict) or value.get("kind") not in KINDS:
        return {"kind": "unclassified"}
    result = {"kind": value["kind"]}
    if value["kind"] == "client-failure":
        if value.get("phase") in {"direct", "group", "journal"}:
            result["phase"] = value["phase"]
        if value.get("reason") in REASONS:
            result["reason"] = value["reason"]
    elif value["kind"] == "runtime-error" and value.get("code") in CODES:
        result["code"] = value["code"]
    elif value["kind"] == "leader-election-timeout":
        members = value.get("members")
        if isinstance(members, list):
            result["members"] = [
                {"member": row["member"], "state": row["state"]}
                for row in members if isinstance(row, dict) and type(row.get("member")) is int
                and row["member"] in (1, 2, 3) and row.get("state") in REASONS
            ][:3]
    return result


def quorum_record(row, checks):
    require(isinstance(row, dict) and row.get("outcome") in {"quorum-readable", "deadline"}
            and all(counter(row.get(k)) for k in ("elapsed_ms", "budget_ms", "probes"))
            and row["budget_ms"] > 0 and (row.get("after_check") is None
            or row["after_check"].replace("local-process", "physical") in checks),
            "invalid quorum observation")
    result = {key: row[key] for key in ("outcome", "elapsed_ms", "budget_ms", "probes")}
    result["after_check"] = (row["after_check"].replace("local-process", "physical")
                             if row.get("after_check") else None)
    if row["outcome"] == "quorum-readable":
        require(type(row.get("member")) is int and row["member"] in (1, 2, 3)
                and row["elapsed_ms"] <= row["budget_ms"], "invalid successful quorum observation")
        result["member"] = row["member"]
    members = row.get("members")
    require(isinstance(members, list) and 1 <= len(members) <= 3, "missing quorum members")
    result["members"] = []
    seen = set()
    for member in members:
        require(isinstance(member, dict) and type(member.get("member")) is int
                and member["member"] in (1, 2, 3) and member["member"] not in seen
                and member.get("state") in REASONS
                and counter(member.get("probes")) and counter(member.get("last_duration_ms")),
                "invalid member observation")
        seen.add(member["member"])
        result["members"].append({k: member[k] for k in ("member", "state", "probes", "last_duration_ms")})
    require(sum(m["probes"] for m in result["members"]) == result["probes"], "inconsistent probe count")
    return result


def summarize(raw, read_log=None, contract=None):
    report = decode(raw)
    contract = contract or decode(CONTRACT.read_bytes())
    require(contract.get("schema") == "wrp-replica-scenarios/1", "wrong scenario contract")
    catalog = {row["service"]: row for row in contract["services"]}
    require(not report.get("distributed_account_clients", False) and not report.get("account_relay_host")
            and not report.get("remote_prebuilt"), "unsupported distributed-client or prebuilt evidence")
    services = report.get("services")
    require(isinstance(services, list) and services and len(services) == len(set(services))
            and set(services) <= catalog.keys(), "unknown service selection")
    count = report.get("physical_hosts")
    require(type(count) is int and count in (1, 3), "unsupported topology")
    local = count == 1
    require(report.get("schema") == ("wrp-rust-process-replication/1" if local
            else "wrp-rust-physical-replication/1")
            and report.get("voter_hosts") == ([1, 1, 1] if local else [1, 2, 3]), "wrong voter placement")
    mode = report.get("execution_mode")
    require(mode in ({"local-processes"} if local else {"remote-workspace"}),
            "unsupported execution mode")
    require(type(report.get("passed")) is bool, "missing verdict")
    before, after = manifest(report["source_before"]), manifest(report["source_after"])
    changed = sorted(k for k in set(report["source_before"]) | set(report["source_after"])
                     if report["source_before"].get(k) != report["source_after"].get(k))
    require(report.get("changed_inputs") == changed, "inconsistent source changes")
    require(timestamp(report["started_utc"]) <= timestamp(report["finished_utc"]), "negative duration")
    require(isinstance(report.get("archive_sha256"), str) and SHA.fullmatch(report["archive_sha256"]),
            "missing archive hash")
    expected = [(service, name) for service in services for name in catalog[service]["checks"]]
    checks = report.get("checks")
    require(isinstance(checks, list) and len(checks) <= len(expected), "invalid check inventory")
    observed = []
    for row in checks:
        require(isinstance(row, dict) and row.get("passed") is True
                and isinstance(row.get("name"), str), "invalid completed check")
        observed.append((row.get("service"), row["name"].replace("local-process", "physical") if local else row["name"]))
    require(observed == expected[:len(observed)], "completed checks are not the declared ordered prefix")
    all_checks = len(checks) == len(expected)
    cleanup = report.get("cleanup")
    expected_cleanup = ([] if local else [dict(architecture=arch, removed_temporary_directory=True)
                        for arch in ("aarch64", "x86_64")]) + [dict(member=1, removed_temporary_directory=True)]
    clean = cleanup == expected_cleanup
    binaries = report.get("local_binaries")
    names = {f"wrp-{service}-{role}.exe" for service in services for role in ("client", "replica")}
    require(isinstance(binaries, dict) and set(binaries) == names
            and all(isinstance(v, str) and SHA.fullmatch(v) for v in binaries.values()), "wrong native programs")
    builds = []
    require(isinstance(report.get("remote_builds"), list), "invalid remote build inventory")
    for row in report.get("remote_builds", []):
        arch = row.get("architecture")
        require(arch in {"aarch64", "x86_64"} and type(row.get("exit_code")) is int
                and isinstance(row.get("log_sha256"), str) and SHA.fullmatch(row["log_sha256"]), "invalid remote build")
        filename = row.get("log_file")
        phase = "workspace" if filename == f"rust-{arch}.log" else "binaries"
        require(filename == f"{'rust' if phase == 'workspace' else 'bins'}-{arch}.log", "unknown build log")
        build = {"architecture": arch, "phase": phase, "exit_code": row["exit_code"], "log_sha256": row["log_sha256"]}
        if read_log is not None:
            log = read_log(filename)
            require(sha(log) == row["log_sha256"], "build log hash differs")
            if phase == "binaries" and row["exit_code"] == 0:
                matches = re.findall(rb"(?m)^([0-9a-f]{64})  target/debug/(wrp-[a-z-]+-replica)\r?$", log)
                programs = {name.decode(): digest.decode() for digest, name in matches}
                require(set(programs) == {f"wrp-{service}-replica" for service in services}, "incomplete remote programs")
                build["programs"] = programs
        builds.append(build)
    complete_builds = (not builds if local or mode == "prebuilt-no-remote-tests" else
                      len(builds) == 4 and {(r["architecture"], r["phase"]) for r in builds}
                      == {(arch, phase) for arch in ("aarch64", "x86_64") for phase in ("workspace", "binaries")}
                      and all(r["exit_code"] == 0 for r in builds))
    if report["passed"]:
        require(all_checks and clean and not changed and "error" not in report and complete_builds,
                "success contradicts incomplete trial")
    groups = []
    for service in services:
        info = report if service == "world" else report.get(service, {})
        require(isinstance(info, dict), "invalid group observation")
        group = {"service": service, "checks_passed": sum(s == service for s, _ in observed),
                 "checks_expected": len(catalog[service]["checks"])}
        if "replica_profile" in info:
            require(info["replica_profile"] == catalog[service]["replica_profile"], "wrong replica profile")
            group["replica_profile"] = info["replica_profile"]
        if all(k in info for k in ("initial_leader", "replacement_leader", "restored_leader")):
            history = [info[k] for k in ("initial_leader", "replacement_leader", "restored_leader")]
            require(all(type(i) is int and i in (1, 2, 3) for i in history) and history[0] != history[1],
                    "invalid completed leader history")
            group["leaders"] = history
        observations = info.get("quorum_observations", [])
        require(isinstance(observations, list) and len(observations) <= 64, "too many quorum observations")
        group["quorum_observations"] = [quorum_record(row, catalog[service]["checks"]) for row in observations]
        journal = info.get("journal_observations", [])
        require(isinstance(journal, list) and len(journal) <= 128, "too many journal observations")
        group["journal_observations"] = []
        for row in journal:
            require(isinstance(row, dict) and row.get("command") in {"Submit", "Recover", "RecoverFile", "Resend", "Invalid"}
                    and type(row.get("read_only")) is bool and counter(row.get("attempts"), 3)
                    and row["attempts"] > 0 and row.get("outcome") in {
                        "failed", "success", "expected-unavailable", "expected-rejection"}, "invalid journal observation")
            item = {k: row[k] for k in ("command", "read_only", "attempts", "outcome")}
            if row.get("reason") in REASONS:
                item["reason"] = row["reason"]
            require(item["read_only"] or item["attempts"] == 1, "write was automatically retried")
            group["journal_observations"].append(item)
        groups.append(group)
    result = {
        "schema": PROFILE, "passed": report["passed"],
        "scope": {"physical_hosts": count, "voter_hosts": report["voter_hosts"],
                  "clients": "native Windows controller", "groups": "sequential independent fixed-member CFT groups",
                  "network": "loopback IPv4 QUIC" if local else "private IPv4 QUIC",
                  "mutual_tls_and_pins": True, "single_controller": True,
                  "public_network": False, "independent_operators": False, "power_loss": False,
                  "malicious_voters": False, "release_acceptance": False,
                  "ssh_first_use_independently_verified": False},
        "started_utc": report["started_utc"], "finished_utc": report["finished_utc"],
        "raw_report_sha256": sha(raw), "scenario_contract_sha256": fingerprint(contract),
        "hash_representation": "exact file bytes; input inventories use sorted compact JSON encoded as ASCII",
        "input_before": before, "input_after": after, "changed_input_count": len(changed),
        "archive_sha256": report["archive_sha256"], "execution_mode": mode,
        "checks_passed": len(checks), "checks_expected": len(expected),
        "completed_checks_sha256": fingerprint(observed),
        "last_completed": list(observed[-1]) if observed else None,
        "next_uncompleted": list(expected[len(observed)]) if not all_checks else None,
        "temporary_directories_removed": len(expected_cleanup) if clean else None,
        "cleanup_confirmed": clean, "local_programs": binaries, "remote_builds": builds, "groups": groups,
        "attestation": "Unsigned controller observation. Hashes identify inputs and logs, without proving build origin or independent review.",
    }
    if not report["passed"]:
        error = report.get("error")
        result["failure"] = {"exception": error if error in ERRORS else "unclassified",
                             "context": context(report.get("error_context"))}
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("report", type=Path)
    parser.add_argument("--output", required=True, type=Path)
    args = parser.parse_args()
    try:
        summary = summarize(args.report.read_bytes(), lambda name: (args.report.parent / name).read_bytes())
        with args.output.open("x", encoding="utf-8", newline="\n") as stream:
            json.dump(summary, stream, indent=2, sort_keys=True)
            stream.write("\n")
    except (OSError, ValueError, TypeError, KeyError, RecursionError):
        parser.error("Expected a complete known replica report, matching build logs and a new output file. Private input is not echoed.")
    print("PASS public summary", "trial passed" if summary["passed"] else "trial failed",
          summary["checks_passed"], "of", summary["checks_expected"], "checks")


if __name__ == "__main__":
    main()
