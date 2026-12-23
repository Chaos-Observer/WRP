"""Create one isolated group, validate its enrollment and run one scenario."""

from concurrent.futures import ThreadPoolExecutor
import json
import platform
import subprocess

from .clients import ClientFailure, NativeClients
from .election import ElectionFailure, wait_for_quorum


from .relay import inspect
from .inputs import identity
from .hosts import LocalProcess, RemoteProcess, loopback_ports, free_port, remote_port
from . import (
    Trial,
    account as account_case,
    account_assets as account_assets_case,
    alpine as alpine_case,
    assets as asset_case,
    social as social_case,
    workshop as workshop_case,
    world as world_case,
)


SCENARIOS = {
    "world": world_case.run,
    "social": social_case.run,
    "alpine": alpine_case.run,
    "asset": asset_case.run,
    "account": account_case.run,
    "workshop": workshop_case.run,
    "account-assets": account_assets_case.run,
}

# Host protocol, replica RPC protocol, and native client diagnostic label.
PROFILES = {
    "world": ("helios-raft-host/2", "wrp-raft-quic-alpha/2", ""),
    "social": ("social-raft-host/1", "wrp-social-raft-quic-alpha/1", "social "),
    "alpine": ("alpine-raft-host/1", "wrp-alpine-raft-quic-alpha/1", "survey "),
    "asset": ("assets-raft-host/1", "wrp-assets-raft-quic-alpha/1", "asset "),
    "workshop": ("workshop-raft-host/1", "wrp-workshop-raft-quic-alpha/1", "workshop "),
    "account": (account_case.PROFILE, account_case.REPLICATION, "account "),
    "account-assets": (account_assets_case.PROFILE, account_assets_case.REPLICATION, "account assets "),
}


def run(
    service,
    replica_binary,
    client_binary,
    *,
    root,
    addresses,
    bind,
    remotes,
    processes,
    report,
    unavailable_ipv6_address,
    relay=None,
    scenario=None,
    ready=None,
):
    local_only = report["physical_hosts"] == 1
    cohost = report["physical_hosts"] == 2
    records = [remote.record for remote in remotes]
    social = service == "social"
    asset = service == "asset"
    workshop = service == "workshop"
    controls = service in ("account", "account-assets")
    pinned = not social and service != "world"
    if controls:
        principals = account_assets_case.ACTORS if service == "account-assets" else account_case.ACTORS
    else:
        principals = {n: n for n in range(1, 6 if workshop else 3)}
    actors = tuple(principals)
    evidence = report.setdefault(service, {}) if service != "world" else report
    policy_ids = {}
    host_profile, profile, label = PROFILES[service]
    quorum_error = f"no enrolled {label}replica provided a matching quorum read"

    def decode(raw):
        value = json.loads(raw)
        if not social:
            return value
        if value["profile"] != "social-raft-host/1":
            raise RuntimeError("unexpected social profile")
        return value["reply"]

    if local_only:
        ports = loopback_ports()
    else:
        ports = {1: free_port(), 2: remote_port(remotes[0]), 3: remote_port(remotes[1])}
    if cohost and ports[2] == ports[3]:
        raise RuntimeError("cohosted voter port allocation collided")
    certs = {
        name: identity(name)
        for name in ["voter-1", "voter-2", "voter-3", *(f"user-{a}" for a in actors)]
    }
    members = [
        {
            "id": i,
            "certificate": f"voter-{i}.cert.der",
            "address": f"{addresses[i]}:{ports[i]}",
            "server_name": "localhost",
        }
        for i in range(1, 4)
    ]
    local = root / service
    local.mkdir()
    distributed = service == "account-assets" and report.get("distributed_account_clients", False)
    placements = account_assets_case.PLACEMENTS if distributed else dict.fromkeys(actors, 1)
    native = NativeClients(client_binary, local, remotes, placements)
    key_hosts = {f"user-{actor}": host for actor, host in placements.items()}
    key_hosts.update({f"voter-{i}": 1 if local_only else i for i in (1, 2, 3)})
    for name, (cert, key) in certs.items():
        (local / (name + ".cert.der")).write_bytes(cert)
        if key_hosts[name] == 1:
            (local / (name + ".key.der")).write_bytes(key)
        for i, remote in enumerate(remotes, 2):
            remote.put(name + ".cert.der", cert)
            if key_hosts[name] == i:
                remote.put(name + ".key.der", key, private=True)
    configs = {}
    for i in range(1, 4):
        c = {
            "member": i,
            ("domain" if social else "world"): [11] * 32,
            "replica_bind": f"{bind}:{ports[i]}",
            "client_bind": bind + ":0",
            "database": f"{service}-replica-{i}.sqlite",
            "certificate": f"voter-{i}.cert.der",
            "private_key": f"voter-{i}.key.der",
            "members": members,
            "clients": [
                {"certificate": f"user-{a}.cert.der", "actor": [principals[a]] * 32} for a in actors
            ],
        }
        if pinned:
            c["host_profile"] = host_profile
        if service == "account":
            c["account_genesis"] = account_case.genesis(certs)
        if service == "account-assets":
            c["account_assets_genesis"] = account_assets_case.genesis(certs)
        if asset:
            c["asset_issuers"] = [[1] * 32]
        if workshop:
            c["workshop_genesis"] = {
                "domain": [11] * 32,
                "recipe_digest": [12] * 32,
                "accounts": [{"account": [40] * 32, "controller": [1] * 32, "recovery": [10] * 32}],
                "materials": [[7] * 32, [8] * 32],
            }
        if i == 1 or local_only:
            configs[i] = local / f"replica-{i}.json"
            configs[i].write_text(json.dumps(c), encoding="utf-8")
        else:
            remotes[i - 2].put("replica.json", json.dumps(c).encode(), private=True)

    def start(i, initialize=False):
        process = (
            LocalProcess(replica_binary.resolve(), configs[i], initialize)
            if i in configs
            else RemoteProcess(remotes[i - 2], initialize, service)
        )
        processes[i] = process  # Register cleanup before reading readiness.
        with ThreadPoolExecutor(max_workers=1) as pool:
            # Remote channels have their own timeout. Local process gets
            # an independent OS kill guardian if startup stalls.
            future = pool.submit(process.stdout.readline)
            try:
                line = future.result(timeout=20)
            except TimeoutError:
                process.stop()
                raise RuntimeError("replica listener readiness timed out")
        ready = json.loads(line)
        if ready.get("readiness") != "listeners_bound":
            raise RuntimeError("replica failed to bind listeners")
        policy = ready.get("enrollment_policy")
        if (
            ready.get("replica_profile") != profile
            or not isinstance(policy, list)
            or len(policy) != 32
            or any(type(b) is not int or not 0 <= b <= 255 for b in policy)
        ):
            raise RuntimeError("missing static authorization policy binding")
        if i in policy_ids and policy_ids[i] != policy:
            raise RuntimeError("policy changed across retained database restart")
        policy_ids[i] = policy

        port = int(ready["client_address"].rsplit(":", 1)[1])
        if i == 1 and relay:
            relay.listen(port)
        for actor in actors:
            c = {
                "actor": [principals[actor]] * 32,
                "bind": bind + ":0",
                "world": [11] * 32,
                "server_address": f"{addresses[i]}:{port}",
                "server_name": "localhost",
                "certificate": f"user-{actor}.cert.der",
                "private_key": f"user-{actor}.key.der",
                "server_certificate": f"voter-{i}.cert.der",
            }
            if pinned:
                c["replica_group"] = {
                    "host_profile": host_profile,
                    "enrollment_policy": policy,
                    "alternates": [],
                }
            (local / f"client-{i}-{actor}.json").write_text(json.dumps(c), encoding="utf-8")

    def request(i, value, actor=1, *, timeout=15):
        r = subprocess.run(
            [str(client_binary.resolve()), str(local / f"client-{i}-{actor}.json")],
            input=json.dumps(value).encode(),
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=timeout,
        )
        if r.returncode:
            failure = ClientFailure("direct", r, quorum_error)
            if pinned and r.returncode == 1 and failure.reason == "quorum-read-unavailable":
                return "Unavailable"
            raise failure
        try:
            return decode(r.stdout)
        except (ValueError, TypeError, KeyError):
            raise ClientFailure("direct", r, quorum_error) from None

    def configure_routes():
        for actor in actors:
            config = json.loads((local / f"client-1-{actor}.json").read_text(encoding="utf-8"))
            alternates = []
            for member in (2, 3):
                candidate = json.loads(
                    (local / f"client-{member}-{actor}.json").read_text(encoding="utf-8")
                )
                alternates.append(
                    {
                        key: candidate[key]
                        for key in ("server_address", "server_name", "server_certificate")
                    }
                )
            config["replica_group"] = {
                "enrollment_policy": policy_ids[1],
                "alternates": alternates,
            }
            if service != "world":
                config["replica_group"]["host_profile"] = host_profile
            if actor == 1:
                primary_ipv4 = {
                    key: config[key] for key in ("server_address", "server_name", "server_certificate")
                }
                config["bind"] = "[::1]:0"
                config["alternate_bind"] = bind + ":0"
                config["server_address"] = unavailable_ipv6_address
                config["replica_group"]["alternates"].insert(0, primary_ipv4)
            if relay and not relay.withdrawn and account_assets_case.PLACEMENTS[actor] != 1:
                relay.add_route(native, actor, config)
            native.install_route(actor, config)

    def routed_request(value, actor=1, expect_unavailable=False):
        result = native.invoke(actor, value)
        if expect_unavailable:
            if result.returncode != 1 or result.stdout:
                raise RuntimeError("minority returned data or an unexpected exit status")
            failure = ClientFailure("group", result, quorum_error)
            if failure.reason != "quorum-read-unavailable":
                raise failure
            return json.loads(result.stderr).get("outcome") == "unknown_if_sent"
        if result.returncode:
            raise ClientFailure("group", result, quorum_error)
        return decode(result.stdout)

    def snapshot(i, *, timeout=15):
        if workshop or controls:
            return request(i, "Probe", timeout=timeout)
        if asset:
            return request(i, {"operation": [200] * 16, "request": {"Balance": {"item": "alloy"}}}, timeout=timeout)
        if social:
            return request(i, lookup, timeout=timeout)
        return request(i, {"operation": [200] * 16, "request": "Snapshot"}, timeout=timeout)

    def leader():
        def select(value):
            if not isinstance(value, dict):
                return None
            if (workshop or controls) and "Leader" in value:
                return value["Leader"]
            if social and "Found" in value:
                return value
            if asset and "Balance" in value:
                return value["Balance"]
            return value.get("Snapshot")

        def observe(record):
            recent = report["checks"][-1:]
            record["after_check"] = (
                recent[0]["name"] if recent and recent[0]["service"] == service else None
            )
            evidence.setdefault("quorum_observations", []).append(record)

        return wait_for_quorum(processes, snapshot, select, observe=observe)

    def check(name, value):
        if local_only:
            name = name.replace("physical", "local-process")
        if not value:
            raise RuntimeError("failed replication check " + name)
        report["checks"].append({"service": service, "name": name, "passed": True})
        if len(report["checks"]) % 10 == 0:
            print(f"Passed {len(report['checks'])} checks, latest {service}/{name}", flush=True)

    for i in (2, 3, 1):
        start(i, i == 1)
    check(
        "cohosted-voters-share-static-authorization-policy"
        if cohost
        else "physical-voters-share-static-authorization-policy",
        len({tuple(p) for p in policy_ids.values()}) == 1,
    )
    evidence["enrollment_policy"] = policy_ids[1]
    evidence["replica_profile"] = profile
    configure_routes()
    if social:
        lookup = {
            "operation": [200] * 16,
            "request": {"Lookup": {"profile": "social-raft-host/1", "operation": [1] * 16}},
        }
    leader()
    if social:
        routing_probe = {
            "operation": [201] * 16,
            "request": {"Describe": {"profile": "social-raft-host/1"}},
        }
        description = routed_request(routing_probe)["ReplicaDescription"]
    elif controls:
        description = {"actor": routed_request("Probe")["Leader"]["account"]}
    elif workshop:
        description = routed_request("Probe")["Leader"]
    else:
        description = routed_request({"operation": [201] * 16, "request": "Describe"})["Description"]
    check(
        "ipv6-unavailable-falls-back-to-pinned-physical-ipv4-route",
        description["actor"] == [1] * 32,
    )
    evidence["client_routing"] = {
        "preferred_ipv6": "held local IPv6 UDP socket with no QUIC service",
        "fallback": "pinned loopback IPv4 endpoints"
        if local_only
        else f"explicitly pinned private IPv4 endpoints on {report['physical_hosts']} physical devices",
        "same_voter_multiple_addresses": True,
        "public_ipv6_acceptance": False,
    }

    if relay or distributed:
        observations = evidence["paths"] = {}
        for actor in (8, 7):
            paths = inspect(native, actor)
            observations[str(actor)] = paths
            print("Device", actor, [(p["adapter"], p["status"]) for p in paths], flush=True)
        for actor in (8, 7):
            paths = observations[str(actor)]
            check(
                f"device-{actor}-pinned-quorum-route", any(p["status"] == "quorum_read" for p in paths)
            )
            if relay:
                check(
                    f"device-{actor}-pinned-relay-quorum-read",
                    any(p["status"] == "quorum_read" and p["adapter"] == "tunnel" for p in paths),
                )
    trial = Trial(
        leader=leader,
        routed_request=routed_request,
        request=request,
        check=check,
        processes=processes,
        start=start,
        configure_routes=configure_routes,
        client_binary=client_binary,
        local=local,
        snapshot=snapshot,
        evidence=evidence,
        policy_ids=policy_ids,
        native=native,
    )
    if ready:
        ready(service, trial)
    if scenario:
        first, replacement, restored = scenario(trial, relay)
    else:
        first, replacement, restored = SCENARIOS[service](trial)
    if service == "account-assets":
        evidence["client_placement"] = native.summary()
        if any(record["completed_calls"] < 1 for record in native.summary()):
            raise RuntimeError("no successful native client invocation on an assigned host")
    evidence["initial_leader"] = first
    evidence["replacement_leader"] = replacement
    evidence["restored_leader"] = restored
    platforms = (
        [platform.system() + " " + platform.machine().lower().replace("amd64", "x86_64")] * 3
        if local_only
        else [
            platform.system() + " " + platform.machine().lower().replace("amd64", "x86_64"),
            records[0]["architecture"],
            records[1]["architecture"],
        ]
    )
    evidence["local_voters" if local_only else "physical_voters"] = [
        {"member": i + 1, "platform": host_platform, "host": report["voter_hosts"][i]}
        for i, host_platform in enumerate(platforms)
    ]

    for p in processes.values():
        p.stop()
    processes.clear()
