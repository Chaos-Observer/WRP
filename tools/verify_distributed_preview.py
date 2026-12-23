"""Run seven fixed-member groups together using previously authenticated preview packages.

The controller holds one designated Windows client directory. In physical mode
it also accepts two extracted Linux previews and the prior SSH enrollment.
Secrets are read only from an interactive terminal, never passed to voters.
"""

import argparse
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack
import json
import os
from pathlib import Path
import platform
import socket
import tempfile

from evidence.replica import TARGETS, check_placement, fingerprint
from multihost import cluster
from multihost.clients import ClientFailure
from multihost.enrollment import enrolled, open_connections
from multihost.hosts import install_replicas
from multihost.inputs import ROOT, digest
from multihost.relay import AccountRelay
from multihost.window import SERVICES, Window, inventories, utc
from release.check_preview import check, decode, require, valid_revision
from verify_rust_replica_multihost import failure_context, failure_locations, scenario_inputs


WINDOWS = "x86_64-pc-windows-msvc"
LINUX = ("aarch64", "x86_64")


def inputs(root, revision, local):
    tools = scenario_inputs()
    for name in ("verify_distributed_preview.py", "verify_rust_multihost.py",
                 "evidence/replica.py", "release/check_preview.py"):
        tools["tools/" + name] = digest((ROOT / "tools" / name).read_bytes())
    result = {"controller_sha256": fingerprint(tools), "manifests": {}, "programs": {}}
    for target in [WINDOWS] + ([] if local else list(TARGETS)):
        folder = root / ("windows" if target == WINDOWS else target)
        require(not folder.is_symlink() and folder.resolve() == folder, "unexpected target path")
        checked = check(folder)
        require(checked["target"] == target and checked["revision"] == revision,
                "target or revision mismatch")
        raw = (folder / "preview.json").read_bytes()
        manifest = decode(raw)
        programs = {row["path"][4:]: row["sha256"] for row in manifest["files"]
                    if row["path"].startswith("bin/")}
        suffix = ".exe" if target == WINDOWS else ""
        names = [f"wrp-{service}-replica" for service in SERVICES]
        if target == WINDOWS:
            names.extend(f"wrp-{service}-client" for service in SERVICES)
        else:
            names.append("wrp-account-assets-client")
        if target != TARGETS[0]:
            names.append("wrp-zeroconf")
        require(all(name + suffix in programs for name in names), "incomplete program set")
        result["manifests"][target] = digest(raw)
        result["programs"][target] = programs
    return result


def error_report(exc):
    result = {"error": type(exc).__name__, "error_context": failure_context(exc),
              "failure_locations": failure_locations(exc)}
    if isinstance(exc, ClientFailure):
        result.update(client_failure={"phase": exc.phase, "reason": exc.reason})
    return result


def addresses_for(records):
    if not records:
        return dict.fromkeys((1, 2, 3), "127.0.0.1")
    destinations = {member: records[arch]["address"] for member, arch in enumerate(LINUX, 2)}
    sources = set()
    for address in destinations.values():
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe:
            probe.connect((address, 22))
            sources.add(probe.getsockname()[0])
    require(len(sources) == 1 and sources.isdisjoint(destinations.values()),
            "expected one controller and two distinct voters")
    return {1: sources.pop(), **destinations}


def deploy(service, remote, root, expected):
    remote.setup(None)
    joint = service == "account-assets"
    result = install_replicas(remote, root, [service], account_client=joint,
                              relay=joint and remote.record["architecture"] == "x86_64")
    hashes = result["verified_sha256"]
    require(all(expected[result["target"]].get(name) == value for name, value in hashes.items()),
            "unexpected binary in deployment")
    return result


def exercise(service, folder, addresses, remotes, group, window):
    local = not remotes
    processes = {}
    directory = None
    success = False
    try:
        directory = tempfile.TemporaryDirectory(prefix="wrp-distributed-")
        with ExitStack() as stack:
            held = stack.enter_context(socket.socket(socket.AF_INET6, socket.SOCK_DGRAM))
            held.bind(("::1", 0))
            relay = None
            if service == "account-assets":
                relay = AccountRelay(stack, folder / "wrp-zeroconf.exe", addresses, remotes)
            cluster.run(
                service, folder / f"wrp-{service}-replica.exe", folder / f"wrp-{service}-client.exe",
                root=Path(directory.name), addresses=addresses, bind="127.0.0.1" if local else "0.0.0.0",
                remotes=remotes, processes=processes, report=group, relay=relay, ready=window.ready,
                unavailable_ipv6_address=f"[::1]:{held.getsockname()[1]}",
            )
        if service == "account-assets":
            check_placement(group[service]["client_placement"], local)
        require(not processes, "unfinished voter cleanup")
        success = True
    except Exception as exc:
        group.update(error_report(exc))
    finally:
        if not success:
            window.abort()
        for process in processes.values():
            try:
                process.stop()
            except Exception as exc:
                group.setdefault("cleanup_errors", []).append(type(exc).__name__)
        if directory:
            try:
                directory.cleanup()
                group["local_removed"] = not Path(directory.name).exists()
            except Exception as exc:
                group.setdefault("cleanup_errors", []).append(type(exc).__name__)
        group["completed"] = success and group.get("local_removed") is True and not group.get("cleanup_errors")
        print(service, len(group["checks"]), group.get("error", "complete"), flush=True)


def run(args):
    local = args.local_processes
    root = args.execute.resolve(strict=True)
    records = {} if local else enrolled(args.prior_evidence)
    addresses = addresses_for(records)
    count = 1 if local else 3
    groups = {
        name: {"physical_hosts": count, "voter_hosts": [1, 1, 1] if local else [1, 2, 3],
               "distributed_account_clients": name == "account-assets" and not local,
               "checks": [], "installed": [], "remote_removed": []}
        for name in SERVICES
    }
    report = {
        "schema": "wrp-distributed-preview/1", "revision": args.revision, "started_utc": utc(),
        "physical_hosts": count, "mode": "loopback" if local else "private-ipv4",
        "groups": groups, "passed": False, "portal_required": False,
        "scope": "Fixed membership, synthetic credentials, one controller. "
                 "Process liveness at two barriers and seven fresh quorum reads between them. "
                 "Not a public network, operator-independence, power-loss or throughput test.",
    }
    window = Window()
    remotes = {service: [] for service in SERVICES}
    try:
        before = report["inputs"] = inputs(root, args.revision, local)
        if not local:
            for arch, username in zip(LINUX, (args.arm_user, args.x64_user)):
                clients = open_connections(records[arch], username, len(SERVICES))
                for service, client in zip(SERVICES, clients):
                    remotes[service].append(client)
            with ThreadPoolExecutor(max_workers=2) as pool:
                for service in SERVICES:
                    jobs = [pool.submit(deploy, service, remote, root, before["programs"])
                            for remote in remotes[service]]
                    groups[service]["installed"] = [job.result() for job in jobs]
                    print("Verified both uploads", service, flush=True)
        require(before == inputs(root, args.revision, local), "inputs changed during setup")
        with ThreadPoolExecutor(max_workers=len(SERVICES)) as pool:
            jobs = [pool.submit(exercise, name, root / "windows" / "bin", addresses,
                                remotes[name], groups[name], window) for name in SERVICES]
            for job in jobs:
                job.result()
        require(window.evidence and all(g["completed"] for g in groups.values()), "incomplete run")
        report["inventories"] = inventories(groups, local)
        report["unchanged"] = before == inputs(root, args.revision, local)
        require(report["unchanged"], "inputs changed during run")
        report["passed"] = True
    except Exception as exc:
        report.update(error_report(exc))
    finally:
        report["window"] = window.evidence
        for service, clients in remotes.items():
            group = groups[service]
            for client in clients:
                try:
                    group["remote_removed"].append(client.cleanup())
                except Exception as exc:
                    group.setdefault("cleanup_errors", []).append(type(exc).__name__)
                finally:
                    try:
                        client.close()
                    except Exception as exc:
                        group.setdefault("cleanup_errors", []).append(type(exc).__name__)
            if group.get("cleanup_errors") or group["remote_removed"] != [True] * (count - 1):
                report["passed"] = False
        report["finished_utc"] = utc()
        with (args.output / "verification.json").open("x", encoding="utf-8") as stream:
            json.dump(report, stream, indent=2)
    print("passed", report["passed"], "hosts", count, "overlap", report["window"] is not None,
          "checks", sum(len(g["checks"]) for g in groups.values()), report.get("error", ""))
    return report["passed"]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--execute", type=Path, required=True, help="Trusted extracted preview root")
    parser.add_argument("--revision", required=True)
    parser.add_argument("--output", required=True, type=Path)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--local-processes", action="store_true")
    mode.add_argument("--prior-evidence", type=Path)
    parser.add_argument("--arm-user")
    parser.add_argument("--x64-user")
    args = parser.parse_args()
    if os.name != "nt" or platform.machine().lower() not in ("amd64", "x86_64"):
        parser.error("this controller profile requires Windows x64")
    if not valid_revision(args.revision):
        parser.error("require a full source revision")
    if args.local_processes and (args.arm_user or args.x64_user):
        parser.error("local runs have no remote accounts")
    if not args.local_processes and not (args.arm_user and args.x64_user):
        parser.error("physical runs require --arm-user and --x64-user")
    if (ROOT / "artifacts").resolve() not in args.output.resolve().parents:
        parser.error("output must be a new directory under artifacts")
    args.output.mkdir(parents=True, exist_ok=False)
    os.environ.pop("WRP_VERIFY_SSH_CREDENTIALS", None)
    os.environ.setdefault("TOKIO_WORKER_THREADS", "2")
    return 0 if run(args) else 1


if __name__ == "__main__":
    raise SystemExit(main())
