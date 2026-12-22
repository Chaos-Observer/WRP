"""Compare six-service local and physical trials without publishing deployed identities.

The offline check validates the shape and scope of the public summary. The
optional Git check compares the exact input manifest to a historical revision,
including the recorded CRLF checkouts. Neither authenticates the test operator.
"""

import argparse
from datetime import datetime, timedelta
import hashlib
import io
import json
from pathlib import Path
import re
import subprocess

ROOT = Path(__file__).resolve().parents[2]
PROFILES = {
    "world": "wrp-raft-quic-alpha/2",
    "social": "wrp-social-raft-quic-alpha/1",
    "alpine": "wrp-alpine-raft-quic-alpha/1",
    "asset": "wrp-assets-raft-quic-alpha/1",
    "account": "wrp-account-pelagos-raft-quic-alpha/1",
    "workshop": "wrp-workshop-raft-quic-alpha/1",
}
TARGETS = ("aarch64-unknown-linux-musl", "x86_64-unknown-linux-musl")
SCHEMA = "wrp-replica-comparison/1"
SHA256 = re.compile("[0-9a-f]{64}")
REVISION = re.compile("[0-9a-f]{40}")
TEST_ID = re.compile("[A-Za-z0-9-]{1,120}")
SCOPE = {
    "groups": "sequential, independent static CFT groups, three voters each",
    "clients": "Windows x86_64, native CLI only",
    "transport": "QUIC with mutual TLS and fixed certificate pins",
    "preferred_ipv6": "held local IPv6 UDP socket with no QUIC service",
    "prior_ssh_pins": "matched previously recorded keys without independent first-use verification",
    "remote_workspace_tests": False,
    "power_loss": False,
    "public_ipv6": False,
    "independent_operators": False,
    "release_acceptance": False,
}


def require(condition, message):
    if not condition:
        raise ValueError(message)


def distinct(pairs):
    obj = {}
    for key, value in pairs:
        require(key not in obj, "duplicate JSON key")
        obj[key] = value
    return obj


def digest(data):
    return hashlib.sha256(data).hexdigest()


def fingerprint(mapping):
    return digest(json.dumps(mapping, sort_keys=True, separators=(",", ":")).encode("ascii"))


def git_source(revision, crlf=None, observed=None):
    """Read regular blobs with no checkout filters, no user-supplied paths."""
    require(REVISION.fullmatch(revision), "full revision required")

    def git(*args, data=None):
        return subprocess.check_output(["git", *args], input=data, cwd=ROOT)

    names = (
        git(
            "ls-tree",
            "-r",
            "--name-only",
            "-z",
            revision,
            "--",
            "Cargo.toml",
            "Cargo.lock",
            "crates",
            "specs",
            "tools",
        )
        .decode()
        .rstrip("\0")
        .split("\0")
    )
    files = [
        name
        for name in names
        if name
        in {
            "Cargo.toml",
            "Cargo.lock",
            "tools/verify_rust_multihost.py",
            "tools/verify_rust_replica_multihost.py",
        }
        or (name.startswith("tools/multihost/") and name.endswith(".py"))
        or (name.startswith("crates/") and name.endswith((".rs", ".toml", ".md")))
        or (name.startswith("specs/") and name.endswith((".json", ".md")))
    ]
    require(files and all("\n" not in f and "\r" not in f for f in files), "invalid source inventory")
    if observed is not None:
        require(set(observed) == set(files), "trial and revision have different source files")
    batch = "".join(f"{revision}:{name}\n" for name in files).encode("utf8")
    stream = io.BytesIO(git("cat-file", "--batch", data=batch))
    canonical, actual = {}, {}
    converted = set(crlf or [])
    for name in files:
        header = stream.readline().split()
        require(len(header) == 3 and header[1] == b"blob", "invalid Git input")
        raw = stream.read(int(header[2]))
        require(stream.read(1) == b"\n", "incomplete Git input")
        canonical[name] = digest(raw)
        if observed is not None and observed[name] != canonical[name]:
            converted.add(name)
        if name in converted:
            require(b"\r" not in raw and b"\n" in raw, "not a uniform LF source")
            raw = raw.replace(b"\n", b"\r\n")
        actual[name] = digest(raw)
    require(converted <= actual.keys(), "unknown CRLF file")
    require(observed is None or actual == observed, "trial input differs from corresponding Git blob")
    return {
        "revision": revision,
        "files": len(files),
        "git_inventory_sha256": fingerprint(canonical),
        "tested_inventory_sha256": fingerprint(actual),
        "crlf_checkout": sorted(converted),
    }


def binary_set(binaries, local):
    names = {
        f"wrp-{name}-{role}{'.exe' if local else ''}"
        for name in PROFILES
        for role in (("replica", "client") if local else ("replica",))
    }
    require(
        set(binaries) == names and all(SHA256.fullmatch(h) for h in binaries.values()),
        "missing or invalid executable hashes",
    )


def read_trial(path, local):
    raw = path.read_bytes()
    report = json.loads(raw, object_pairs_hook=distinct)
    layout = [1, 1, 1] if local else [1, 2, 3]
    mode = "local-processes" if local else "prebuilt-no-remote-tests"
    schema = "wrp-rust-process-replication/1" if local else "wrp-rust-physical-replication/1"
    require(
        report["passed"] is True
        and "error" not in report
        and report["schema"] == schema
        and report["execution_mode"] == mode
        and report["voter_hosts"] == layout
        and report["physical_hosts"] == len(set(layout))
        and report["services"] == list(PROFILES)
        and report["changed_inputs"] == []
        and report["source_before"] == report["source_after"]
        and report["source_archive_uploaded"] is False
        and report["remote_builds"] == [],
        "trial failed, changed, or has the wrong scope",
    )
    expected_cleanup = [{"member": 1, "removed_temporary_directory": True}]
    if not local:
        expected_cleanup = [
            {"architecture": arch, "removed_temporary_directory": True}
            for arch in ("aarch64", "x86_64")
        ] + expected_cleanup
    require(report["cleanup"] == expected_cleanup, "unexpected cleanup result")
    binaries = report["local_binaries"]
    binary_set(binaries, True)
    platforms = ["Windows x86_64"] * 3 if local else ["Windows x86_64", "aarch64", "x86_64"]
    voters = [{"member": i + 1, "platform": platforms[i], "host": layout[i]} for i in range(3)]
    remote = report.get("remote_prebuilt", [])
    require(
        [entry["target"] for entry in remote] == ([] if local else list(TARGETS)), "wrong Linux hosts"
    )
    installed = {}
    for entry in remote:
        require(entry["ssh_pin_matches_prior_evidence"] is True, "unconfirmed SSH pin")
        binary_set(entry["verified_sha256"], False)
        installed[entry["target"]] = entry["verified_sha256"]
    leaders = {}
    for service, profile in PROFILES.items():
        group = report if service == "world" else report[service]
        path_label = (
            "pinned loopback IPv4 endpoints"
            if local
            else "explicitly pinned private IPv4 endpoints on 3 physical devices"
        )
        require(
            group["local_voters" if local else "physical_voters"] == voters
            and group["replica_profile"] == profile
            and group["client_routing"]
            == {
                "preferred_ipv6": SCOPE["preferred_ipv6"],
                "fallback": path_label,
                "same_voter_multiple_addresses": True,
                "public_ipv6_acceptance": False,
            },
            "unexpected voter placement, transport or profile",
        )
        leaders[service] = [
            group[k] for k in ("initial_leader", "replacement_leader", "restored_leader")
        ]
    cases = {key: [] for key in PROFILES}
    for case in report["checks"]:
        name = case["name"]
        require(
            case["passed"] is True
            and TEST_ID.fullmatch(name)
            and case["service"] in cases
            and ("physical" if local else "local-process") not in name,
            "invalid trial check",
        )
        cases[case["service"]].append(name.replace("local-process", "physical") if local else name)
    run = {
        "report_sha256": digest(raw),
        "started_utc": report["started_utc"],
        "finished_utc": report["finished_utc"],
        "execution_mode": mode,
        "voter_hosts": layout,
        "temporary_directories_removed": len(expected_cleanup),
        "network": "loopback IPv4" if local else "private IPv4",
        "checks_passed": len(report["checks"]),
        "leaders": leaders,
    }
    return run, cases, binaries, installed, report["source_before"], report["archive_sha256"]


def validate(data, *, verify_git=False):
    """Return the exact physical checks eligible for explicit module citations."""
    require(
        set(data)
        == {
            "schema",
            "passed",
            "scope",
            "source",
            "archive_sha256",
            "profiles",
            "local_binaries",
            "verified_remote_binaries",
            "trials",
            "checks",
            "checks_sha256",
        }
        and data["schema"] == SCHEMA
        and data["passed"] is True
        and data["scope"] == SCOPE
        and data["profiles"] == PROFILES
        and SHA256.fullmatch(data["archive_sha256"]),
        "invalid comparison scope",
    )
    source = data["source"]
    crlf = source["crlf_checkout"]
    require(
        set(source)
        == {"revision", "files", "git_inventory_sha256", "tested_inventory_sha256", "crlf_checkout"}
        and REVISION.fullmatch(source["revision"])
        and type(source["files"]) is int
        and source["files"] > len(crlf)
        and SHA256.fullmatch(source["git_inventory_sha256"])
        and SHA256.fullmatch(source["tested_inventory_sha256"])
        and crlf == sorted(set(crlf))
        and all(
            re.fullmatch(r"Cargo\.(toml|lock)|(?:crates|specs|tools)/[A-Za-z0-9_./-]+", path)
            and ".." not in path
            for path in crlf
        ),
        "invalid source binding",
    )
    if verify_git:
        require(source == git_source(source["revision"], crlf=crlf), "historical source mismatch")
    binary_set(data["local_binaries"], True)
    installed = data["verified_remote_binaries"]
    require(set(installed) == set(TARGETS), "missing remote architecture")
    for binaries in installed.values():
        binary_set(binaries, False)

    cases = data["checks"]
    require(
        set(cases) == set(PROFILES) and data["checks_sha256"] == fingerprint(cases),
        "scenario inventory mismatch",
    )
    passed = set()
    for service, names in cases.items():
        require(
            isinstance(names, list)
            and len(names) == len(set(names))
            and all(
                TEST_ID.fullmatch(name)
                and not name.startswith("cohosted-")
                and "local-process" not in name
                for name in names
            )
            and "physical-voters-share-static-authorization-policy" in names
            and "ipv6-unavailable-falls-back-to-pinned-physical-ipv4-route" in names
            and any("minority" in name for name in names)
            and any(("restart" in name or "retained-" in name) for name in names),
            "missing or duplicate comparison checks",
        )
        passed.update(f"{service}/{name}" for name in names)
    trials = data["trials"]
    require(
        set(trials) == {"local", "physical"}
        and trials["local"]["report_sha256"] != trials["physical"]["report_sha256"],
        "expected distinct local and physical reports",
    )
    for label, run in trials.items():
        local = label == "local"
        start, finish = [datetime.fromisoformat(run[k]) for k in ("started_utc", "finished_utc")]
        require(
            set(run)
            == {
                "report_sha256",
                "started_utc",
                "finished_utc",
                "execution_mode",
                "voter_hosts",
                "temporary_directories_removed",
                "network",
                "checks_passed",
                "leaders",
            }
            and SHA256.fullmatch(run["report_sha256"])
            and start.utcoffset() == finish.utcoffset() == timedelta(0)
            and finish > start
            and run["checks_passed"] == len(passed)
            and run["execution_mode"] == ("local-processes" if local else "prebuilt-no-remote-tests")
            and run["network"] == ("loopback IPv4" if local else "private IPv4")
            and run["voter_hosts"] == ([1, 1, 1] if local else [1, 2, 3])
            and run["temporary_directories_removed"] == (1 if local else 3)
            and set(run["leaders"]) == set(PROFILES),
            "inconsistent trial scope",
        )
        for elected in run["leaders"].values():
            require(
                isinstance(elected, list)
                and len(elected) == 3
                and elected[0] != elected[1]
                and all(type(i) is int and i in (1, 2, 3) for i in elected),
                "invalid leader history",
            )
    return passed


def compare(local, physical, revision):
    loop, checks, clients, _, inputs, archive = read_trial(local, True)
    hosts, other, paired, remote, sources, other_archive = read_trial(physical, False)
    require(
        checks == other and clients == paired and inputs == sources and archive == other_archive,
        "different local and physical scenarios, sources or controller binaries",
    )
    result = {
        "schema": SCHEMA,
        "passed": True,
        "scope": SCOPE,
        "source": git_source(revision, observed=inputs),
        "archive_sha256": archive,
        "profiles": PROFILES,
        "local_binaries": clients,
        "verified_remote_binaries": remote,
        "trials": {"local": loop, "physical": hosts},
        "checks": checks,
        "checks_sha256": fingerprint(checks),
    }
    validate(result)
    return result


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    sub = cli.add_subparsers(required=True, dest="command")
    generate = sub.add_parser("compare", help="create a new private candidate summary")
    for flag in ("local", "physical", "output"):
        generate.add_argument("--" + flag, required=True, type=Path)
    generate.add_argument("--revision", required=True)
    verify = sub.add_parser("verify", help="check a reviewed public summary")
    verify.add_argument("summary", type=Path)
    verify.add_argument(
        "--git", action="store_true", help="also check a local clone with the recorded revision"
    )
    args = cli.parse_args()
    if args.command == "compare":
        out = args.output.resolve()
        if out.suffix != ".json" or (ROOT / "artifacts").resolve() not in out.parents:
            cli.error("write a new JSON summary under artifacts for manual disclosure review")
        report = compare(args.local, args.physical, args.revision)
        with out.open("x", encoding="utf8", newline="\n") as stream:
            json.dump(report, stream, indent=2)
            stream.write("\n")
    else:
        report = json.loads(args.summary.read_bytes(), object_pairs_hook=distinct)
    passed = validate(report, verify_git=getattr(args, "git", False))
    print(f"PASS {len(passed)} matched checks per topology across {len(PROFILES)} independent services")


if __name__ == "__main__":
    main()
