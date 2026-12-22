"""Three trusted voters with retained databases and controlled failure.

By default, one voter per physical host. The explicit two-host workshop
exercise shares a Linux host. --local-processes stays entirely on loopback.
Only the default physical topology can produce three-host evidence.

Uses authorized hosts and prior SSH pins. Credentials are process-environment
input only. Synthetic identities are temporary. No system packages, firewall
rules or service configuration are changed. Does not establish WAN acceptance.
"""

import argparse
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from contextlib import ExitStack
import json
import traceback
import os
from pathlib import Path
import shlex
import socket
import tempfile

from multihost import cluster
from multihost.clients import ClientFailure
from multihost.relay import AccountRelay
from multihost.hosts import binary_hashes, install_replicas, workshop_placement
from multihost.inputs import ROOT, bundle, digest


def scenario_inputs():
    paths = [Path(__file__).resolve(), *(ROOT / "tools" / "multihost").glob("*.py")]
    return {p.relative_to(ROOT).as_posix(): digest(p.read_bytes()) for p in sorted(paths)}


def failure_locations(error):
    """Retain the failing step without absolute paths, payloads or trace locals."""
    locations = []
    for frame in traceback.extract_tb(error.__traceback__):
        path = Path(frame.filename).resolve()
        if path in (Path(__file__).resolve(), ROOT / "tools/verify_rust_multihost.py") or (
            path.parent == ROOT / "tools/multihost" and path.suffix == ".py"
        ):
            locations.append({"file": path.relative_to(ROOT).as_posix(), "line": frame.lineno})
    return locations


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", required=True, type=Path)
    parser.add_argument("--prior-evidence", type=Path)
    parser.add_argument(
        "--local-processes",
        action="store_true",
        help="Run the same scenarios with three isolated loopback processes on this host only.",
    )
    parser.add_argument(
        "--include-account",
        action="store_true",
        help="Exercise account recovery and device replacement together with a co-ordered survey",
    )
    parser.add_argument(
        "--include-account-assets",
        action="store_true",
        help="Exercise ordered account control, inventory, and cross-device asset recovery",
    )
    parser.add_argument(
        "--include-workshop",
        action="store_true",
        help="Exercise shared agent grants, events and original client journal recovery",
    )
    parser.add_argument("--replica-binary", required=True, type=Path)
    parser.add_argument("--client-binary", required=True, type=Path)
    parser.add_argument(
        "--include-social",
        action="store_true",
        help="Also run an independent social cluster with sibling binaries",
    )
    parser.add_argument(
        "--include-alpine", action="store_true", help="Exercise the cooperative survey group"
    )
    parser.add_argument(
        "--include-assets",
        action="store_true",
        help="Exercise authenticated asset ownership and retained balances",
    )
    parser.add_argument(
        "--primary-service",
        choices=tuple(cluster.SCENARIOS),
        default="world",
        help="Profile of --replica-binary and --client-binary (default: world)",
    )
    parser.add_argument(
        "--cohost-workshop-on",
        choices=("x86_64", "aarch64"),
        help="Two-host fallback. Run voters 2 and 3 on one Linux host. Requires prebuilt workshop only.",
    )
    parser.add_argument(
        "--prebuilt-root",
        type=Path,
        help="Use extracted <arch>-unknown-linux-musl/bin or standalone debug voters. Skips all remote builds and workspace tests.",
    )
    parser.add_argument(
        "--distributed-account-clients",
        action="store_true",
        help="Place synthetic account-assets clients on all three devices. Requires a standalone prebuilt three-host trial.",
    )
    parser.add_argument(
        "--account-relay",
        action="store_true",
        help="Exercise direct and WRP-mediated client paths to the initial leader. Requires standalone local or distributed account-assets mode.",
    )
    args = parser.parse_args()
    if args.local_processes:
        if args.prior_evidence or args.prebuilt_root or args.cohost_workshop_on:
            parser.error("local processes cannot use remote hosts, prebuilt voters or prior evidence")
    elif not args.prior_evidence:
        parser.error("physical trials require --prior-evidence")
    suffix = args.replica_binary.suffix
    binaries = {args.primary_service: (args.replica_binary, args.client_binary)}
    for service, include in [
        ("social", args.include_social),
        ("alpine", args.include_alpine),
        ("asset", args.include_assets),
        ("account", args.include_account),
        ("workshop", args.include_workshop),
        ("account-assets", args.include_account_assets),
    ]:
        if include and service not in binaries:
            binaries[service] = tuple(
                args.replica_binary.with_name(f"wrp-{service}-{name}" + suffix)
                for name in ("replica", "client")
            )
    if args.cohost_workshop_on and (set(binaries) != {"workshop"} or not args.prebuilt_root):
        parser.error("cohosting requires a standalone prebuilt workshop trial")
    if args.distributed_account_clients and (
        list(binaries) != ["account-assets"]
        or not args.prebuilt_root
        or args.cohost_workshop_on
        or args.local_processes
    ):
        parser.error(
            "distributed clients require a standalone prebuilt three-host account-assets trial"
        )
    forwarder = None
    if args.account_relay:
        if list(binaries) != ["account-assets"] or not (
            args.local_processes or args.distributed_account_clients
        ):
            parser.error("private relay requires one local or distributed account-assets group")
        forwarder = args.replica_binary.with_name("wrp-zeroconf" + suffix).resolve()
        if not forwarder.is_file():
            parser.error("build the sibling wrp-zeroconf executable first")

    def local_hashes():
        values = binary_hashes(binaries)
        if forwarder:
            values[forwarder.name] = digest(forwarder.read_bytes())
        return values

    for pair in binaries.values():
        if not all(path.is_file() for path in pair):
            parser.error("build all requested binaries first")
    out = args.output.resolve()
    if (ROOT / "artifacts").resolve() not in out.parents:
        parser.error("output must be under artifacts")
    out.mkdir(parents=True, exist_ok=False)
    credentials, records = {}, []
    if not args.local_processes:
        credentials = json.loads(os.environ.pop("WRP_VERIFY_SSH_CREDENTIALS"))
        records = workshop_placement(
            json.loads(args.prior_evidence.read_text(encoding="utf-8"))["remote_hosts"],
            args.cohost_workshop_on,
        )
    else:
        os.environ.pop("WRP_VERIFY_SSH_CREDENTIALS", None)
    archive, before = bundle()
    before.update(scenario_inputs())
    report = {
        "schema": "wrp-rust-physical-replication/1",
        "started_utc": datetime.now(timezone.utc).isoformat(),
        "source_before": before,
        "archive_sha256": digest(archive),
        "source_archive_uploaded": False,
        "services": list(binaries),
        "passed": False,
        "scope": "Three trusted physical voters across Windows, Linux ARM64 and Linux x86_64. Private IPv4 QUIC with mutual TLS and certificate pins. No public IPv6, independent operator, malicious voter, browser or release acceptance.",
        "checks": [],
        "remote_builds": [],
        "cleanup": [],
        "execution_mode": "prebuilt-no-remote-tests" if args.prebuilt_root else "remote-workspace",
        "local_binaries": local_hashes(),
    }
    if args.distributed_account_clients:
        report["distributed_account_clients"] = True
        report["scope"] += (
            " Synthetic client roles and journals are placed on all three hosts. Inputs are coordinated on Windows."
        )
    report["physical_hosts"] = 2 if args.cohost_workshop_on else 3
    report["voter_hosts"] = [1, 2, 2] if args.cohost_workshop_on else [1, 2, 3]
    if args.cohost_workshop_on:
        report["schema"] = "wrp-rust-two-host-workshop/1"
        report["scope"] = (
            "Three processes on TWO physical hosts. Voter 1 on Windows, voters 2 and 3 on "
            "one Linux host in separate directories. Private IPv4 QUIC, mutual TLS and pins. "
            "Loss of the Linux host removes quorum. No three-host, public IPv6, WAN, "
            "independent operator, malicious voter, browser or release acceptance."
        )
    if args.local_processes:
        report.update(
            schema="wrp-rust-process-replication/1",
            execution_mode="local-processes",
            scope="Three isolated native processes on ONE host. Loopback QUIC, mutual TLS and static pins. No physical host separation, WAN, or independent operators.",
            physical_hosts=1,
            voter_hosts=[1, 1, 1],
        )
    if forwarder:
        report["account_relay_host"] = 1 if args.local_processes else 3
        report["scope"] += (
            " Additional pinned QUIC path through the private WRP datagram relay. No public reachability claim."
        )
    remotes, processes = [], {}
    local_temp = None
    unavailable_ipv6 = None
    try:
        if not args.local_processes and len(records) != 2:
            raise RuntimeError("expected exactly two authorized remote hosts")
        for record in records:
            from verify_rust_multihost import Remote

            remote = Remote(record, credentials[record["address"]])
            remotes.append(remote)
            remote.setup(None if args.prebuilt_root else archive)
            if not args.prebuilt_root:
                report["source_archive_uploaded"] = True
        credentials.clear()
        if args.prebuilt_root:
            report["remote_prebuilt"] = [
                install_replicas(
                    remote,
                    args.prebuilt_root,
                    binaries,
                    account_client=args.distributed_account_clients,
                    relay=bool(forwarder) and remote is remotes[1],
                )
                for remote in remotes
            ]
        elif remotes:
            with ThreadPoolExecutor(max_workers=2) as pool:
                results = [pool.submit(remote.check) for remote in remotes]
                for remote, future in zip(remotes, results):
                    code, raw = future.result()
                    name = "rust-" + remote.record["architecture"] + ".log"
                    (out / name).write_bytes(raw)
                    report["remote_builds"].append(
                        {
                            "architecture": remote.record["architecture"],
                            "exit_code": code,
                            "log_file": name,
                            "log_sha256": digest(raw),
                            "ssh_pin_matches_prior_evidence": True,
                            "trust_limit": "Original first-use SSH pins were not independently confirmed out of band.",
                        }
                    )
            if any(item["exit_code"] for item in report["remote_builds"]):
                raise RuntimeError("remote workspace test failed")
            # Reuse executable artifacts produced by integration tests. Building
            # a second profile can exhaust a small voter's disk unnecessarily.
            names = ["wrp-" + service + "-replica" for service in binaries]
            ready = " && ".join("test -x target/debug/" + name for name in names)
            flags = " ".join("--bin " + name for name in names)
            for remote in remotes:
                command = (
                    "cd "
                    + shlex.quote(remote.directory)
                    + ' && export PATH="$HOME/.cargo/bin:$PATH" CARGO_BUILD_JOBS=1 CARGO_PROFILE_DEV_DEBUG=0'
                    + " && { "
                    + ready
                    + " || timeout 600 cargo build -p wrp-node --locked "
                    + flags
                    + "; }"
                    + " && sha256sum "
                    + " ".join("target/debug/" + name for name in names)
                )
                code, raw = remote.command(command, deadline=650)
                name = "bins-" + remote.record["architecture"] + ".log"
                (out / name).write_bytes(raw)
                report["remote_builds"].append(
                    {
                        "architecture": remote.record["architecture"],
                        "exit_code": code,
                        "log_file": name,
                        "log_sha256": digest(raw),
                    }
                )
                if code:
                    raise RuntimeError("remote operator binaries failed")
        if local_hashes() != report["local_binaries"]:
            raise RuntimeError("local binaries changed during preparation")
        bind = "127.0.0.1" if args.local_processes else "0.0.0.0"
        if args.local_processes:
            addresses = dict.fromkeys((1, 2, 3), bind)
        else:
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe:
                probe.connect((records[0]["address"], 22))
                local_address = probe.getsockname()[0]
            addresses = {1: local_address, 2: records[0]["address"], 3: records[1]["address"]}
        # A held local UDP socket has no QUIC server. It models an IPv6 path
        # failure without relying on public routes or an unrelated service.
        unavailable_ipv6 = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
        unavailable_ipv6.bind(("::1", 0))
        unavailable_ipv6_address = f"[::1]:{unavailable_ipv6.getsockname()[1]}"
        local_temp = tempfile.TemporaryDirectory(prefix="wrp-physical-replicas-")
        for service, (replica_binary, client_binary) in binaries.items():
            print(f"Running {service} on {report['physical_hosts']} host(s)", flush=True)
            with ExitStack() as stack:
                relay = AccountRelay(stack, forwarder, addresses, remotes) if forwarder else None
                cluster.run(
                    service,
                    replica_binary,
                    client_binary,
                    root=Path(local_temp.name),
                    addresses=addresses,
                    bind=bind,
                    remotes=remotes,
                    processes=processes,
                    report=report,
                    unavailable_ipv6_address=unavailable_ipv6_address,
                    relay=relay,
                )
        if local_hashes() != report["local_binaries"]:
            raise RuntimeError("local binaries changed during verification")
        report["passed"] = True
    except Exception as error:
        report["error"] = type(error).__name__
        if isinstance(error, ClientFailure):
            report["client_failure"] = {"phase": error.phase, "reason": error.reason}
        report["failure_locations"] = failure_locations(error)
        report["failure_lines"] = [location["line"] for location in report["failure_locations"]]
    finally:
        credentials.clear()
        for i, p in processes.items():
            try:
                p.stop()
            except Exception as error:
                report["cleanup"].append({"member": i, "stopped": False, "error": type(error).__name__})
        for remote in remotes:
            try:
                report["cleanup"].append(
                    {
                        "architecture": remote.record["architecture"],
                        "removed_temporary_directory": remote.cleanup(),
                    }
                )
            except Exception as error:
                report["cleanup"].append(
                    {
                        "architecture": remote.record["architecture"],
                        "removed_temporary_directory": False,
                        "error": type(error).__name__,
                    }
                )
            remote.close()
        if unavailable_ipv6 is not None:
            unavailable_ipv6.close()
        if local_temp is not None:
            try:
                local_temp.cleanup()
                report["cleanup"].append({"member": 1, "removed_temporary_directory": True})
            except Exception as error:
                report["cleanup"].append(
                    {"member": 1, "removed_temporary_directory": False, "error": type(error).__name__}
                )
        _, after = bundle()
        after.update(scenario_inputs())
        report["source_after"] = after
        report["changed_inputs"] = sorted(
            p for p in set(before) | set(after) if before.get(p) != after.get(p)
        )
        report["finished_utc"] = datetime.now(timezone.utc).isoformat()
        report["passed"] = (
            report["passed"]
            and not report["changed_inputs"]
            and all(
                x.get("removed_temporary_directory", x.get("stopped", False)) for x in report["cleanup"]
            )
        )
        (out / "verification.json").write_text(
            json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
        )
    print(
        json.dumps(
            {
                k: report.get(k)
                for k in ("passed", "checks", "remote_builds", "cleanup", "changed_inputs", "error")
            },
            ensure_ascii=False,
            indent=2,
        )
    )
    return 0 if report["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
