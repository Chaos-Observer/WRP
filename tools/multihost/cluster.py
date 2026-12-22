"""Create one isolated group, validate its enrollment and run one scenario."""

from concurrent.futures import ThreadPoolExecutor
import json
import platform
import subprocess
import time

from .inputs import identity
from .hosts import LocalProcess, RemoteProcess, loopback_ports, free_port, remote_port
from . import (
    Trial,
    account as account_case,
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
):
    local_only = report["physical_hosts"] == 1
    cohost = report["physical_hosts"] == 2
    records = [remote.record for remote in remotes]
    social = service == "social"
    alpine = service == "alpine"
    asset = service == "asset"
    workshop = service == "workshop"
    account = service == "account"
    actors = tuple(account_case.ACTORS) if account else (1, 2, 3, 4, 5) if workshop else (1, 2)
    principals = account_case.ACTORS if account else {n: n for n in actors}
    quorum_error = (
        "no enrolled asset replica provided a matching quorum read"
        if asset
        else "no enrolled survey replica provided a matching quorum read"
        if alpine
        else "no enrolled social replica provided a matching quorum read"
        if social
        else "no enrolled replica provided a matching quorum read"
    )
    evidence = report.setdefault(service, {}) if service != "world" else report
    policy_ids = {}
    profile = "wrp-social-raft-quic-alpha/1" if social else "wrp-raft-quic-alpha/2"

    if alpine:
        profile = "wrp-alpine-raft-quic-alpha/1"

    if asset:
        profile = "wrp-assets-raft-quic-alpha/1"

    if workshop:
        profile = "wrp-workshop-raft-quic-alpha/1"
        quorum_error = "no enrolled workshop replica provided a matching quorum read"

    if account:
        profile = account_case.REPLICATION
        quorum_error = "no enrolled account replica provided a matching quorum read"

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
    for name, (cert, key) in certs.items():
        (local / (name + ".cert.der")).write_bytes(cert)
        if local_only or name == "voter-1" or name.startswith("user-"):
            (local / (name + ".key.der")).write_bytes(key)
        for i, remote in enumerate(remotes, 2):
            remote.put(name + ".cert.der", cert)
            if name == f"voter-{i}":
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
        if account:
            c["host_profile"] = account_case.PROFILE
            c["account_genesis"] = account_case.genesis(certs)
        if alpine:
            c["host_profile"] = "alpine-raft-host/1"
        if asset:
            c["host_profile"] = "assets-raft-host/1"
            c["asset_issuers"] = [[1] * 32]
        if workshop:
            c["host_profile"] = "workshop-raft-host/1"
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
            if account:
                c["replica_group"] = {
                    "host_profile": account_case.PROFILE,
                    "enrollment_policy": policy,
                    "alternates": [],
                }
            if alpine:
                c["replica_group"] = {
                    "host_profile": "alpine-raft-host/1",
                    "enrollment_policy": policy,
                    "alternates": [],
                }
            if asset:
                c["replica_group"] = {
                    "host_profile": "assets-raft-host/1",
                    "enrollment_policy": policy,
                    "alternates": [],
                }
            if workshop:
                c["replica_group"] = {
                    "host_profile": "workshop-raft-host/1",
                    "enrollment_policy": policy,
                    "alternates": [],
                }
            (local / f"client-{i}-{actor}.json").write_text(json.dumps(c), encoding="utf-8")

    def request(i, value, actor=1):
        r = subprocess.run(
            [str(client_binary.resolve()), str(local / f"client-{i}-{actor}.json")],
            input=json.dumps(value).encode(),
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=15,
        )
        if (
            (alpine or asset or workshop or account)
            and r.returncode == 1
            and json.loads(r.stderr).get("error") == quorum_error
        ):
            return "Unavailable"
        if r.returncode:
            raise RuntimeError("cross-host user request failed " + r.stderr.decode(errors="replace"))
        return decode(r.stdout)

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
            if account:
                config["replica_group"]["host_profile"] = account_case.PROFILE
            if alpine:
                config["replica_group"]["host_profile"] = "alpine-raft-host/1"
            if social:
                config["replica_group"]["host_profile"] = "social-raft-host/1"
            if asset:
                config["replica_group"]["host_profile"] = "assets-raft-host/1"
            if workshop:
                config["replica_group"]["host_profile"] = "workshop-raft-host/1"
            if actor == 1:
                primary_ipv4 = {
                    key: config[key] for key in ("server_address", "server_name", "server_certificate")
                }
                config["bind"] = "[::1]:0"
                config["alternate_bind"] = bind + ":0"
                config["server_address"] = unavailable_ipv6_address
                config["replica_group"]["alternates"].insert(0, primary_ipv4)
            (local / f"routed-{actor}.json").write_text(json.dumps(config), encoding="utf-8")

    def routed_request(value, actor=1, expect_unavailable=False):
        result = subprocess.run(
            [str(client_binary.resolve()), str(local / f"routed-{actor}.json")],
            input=json.dumps(value).encode(),
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=20,
        )
        if expect_unavailable:
            error = json.loads(result.stderr)
            return (
                result.returncode == 1
                and error.get("outcome") == "unknown_if_sent"
                and error.get("error") == quorum_error
            )
        if result.returncode:
            raise RuntimeError(
                "enrolled replica client failed " + result.stderr.decode(errors="replace")
            )
        return decode(result.stdout)

    def snapshot(i):
        if workshop or account:
            return request(i, "Probe")
        if asset:
            return request(i, {"operation": [200] * 16, "request": {"Balance": {"item": "alloy"}}})
        if social:
            return request(i, lookup)
        return request(i, {"operation": [200] * 16, "request": "Snapshot"})

    def leader():
        deadline = time.monotonic() + 45
        while time.monotonic() < deadline:
            for i in list(processes):
                value = snapshot(i)
                if (workshop or account) and isinstance(value, dict) and "Leader" in value:
                    return i, value["Leader"]
                if social and isinstance(value, dict) and "Found" in value:
                    return i, value
                if asset and isinstance(value, dict) and "Balance" in value:
                    return i, value["Balance"]
                if "Snapshot" in value:
                    return i, value["Snapshot"]
            time.sleep(0.1)
        raise RuntimeError("no quorum-readable leader before deadline")

    def check(name, value):
        if local_only:
            name = name.replace("physical", "local-process")
        if not value:
            raise RuntimeError("failed replication check " + name)
        report["checks"].append({"service": service, "name": name, "passed": True})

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
    elif account:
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
    )
    first, replacement, restored = SCENARIOS[service](trial)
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
