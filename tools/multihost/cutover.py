"""Prove a single authenticated write using a tunnel-only path and recover over direct QUIC."""
from hashlib import sha256
import json

from .account_assets import ALL, BALANCE, READ, SPEND, by_key, confirmed, control, journal, submit
from .relay import inspect


def prepare(trial, relay):
    actor = 8
    first, _ = trial.leader()
    check, call = trial.check, trial.routed_request
    check("first-voter-is-relay-target", first == 1)
    for account, client, capabilities in ((1, 1, ALL), (1, actor, [READ, SPEND]), (2, 2, [READ])):
        key = list(sha256((trial.local / f"user-{client}.cert.der").read_bytes()).digest())
        add = {"device": [client] * 32, "key": key, "capabilities": capabilities, "expires_at_unix": 4000000000}
        enrolled = call(control(account, client, {"AddDevice": add}), account + 2)
        check(f"enrolled-device-{client}", enrolled["Controlled"]["outcome"] == "DeviceAdded")
    owner, alternate = [call("Access", device)["Access"] for device in (1, actor)]
    check("two-devices-one-account", owner["account"] == alternate["account"] and owner["grant"] != alternate["grant"])
    issue = submit(owner, 10, 0, "Issue", 10, to=1)
    check("ten-issued", confirmed(journal(trial, issue), issue, 1, False))

    relay.only_tunnel(trial.native, actor, trial.local, 0)
    denied = trial.native.invoke(actor, "Probe")
    check("zero-quota-refused", denied.returncode == 1 and not denied.stdout
          and json.loads(denied.stderr)["error"] == 'tunnel_open failed: "quota"')
    return first, alternate, submit(alternate, 12, 1, "Transfer", 4, to=2)


def run(trial, relay):
    actor = 8
    first, alternate, transfer = prepare(trial, relay)
    check, call = trial.check, trial.routed_request
    relay.only_tunnel(trial.native, actor, trial.local, 131072)
    paths = inspect(trial.native, actor)
    trial.evidence["relay_only"] = paths
    check("only-one-tunnel-can-confirm", len(paths) == 1 and paths[0]["adapter"] == "tunnel"
          and paths[0]["status"] == "quorum_read")
    # This simulates losing the result at the CLI boundary, after the journal
    # recorded it. Recovery below performs a live original-key lookup.
    journal(trial, transfer, actor, discard=True)
    standby = relay.standby()
    check("distinct-live-relays", standby.endpoint != relay.endpoint and standby.node != relay.node)
    relay.withdraw()
    check("other-device-observed-transfer", call(BALANCE)["Balance"]["available"] == "6")
    denied = trial.native.invoke(actor, "Probe")
    error = json.loads(denied.stderr)
    message = error["error"]
    reason = ("no-control-reply" if message == "timed out waiting for zero-config tunnel control reply"
              else "port-unreachable" if message.endswith(("(os error 10054)", "(os error 111)")) else None)
    trial.evidence["closed_route"] = reason
    check("stopped-relay-cannot-probe", denied.returncode == 1 and not denied.stdout
          and error["outcome"] == "unknown_if_sent" and reason is not None)
    # The initial leader may be behind an inbound filter. Do not infer direct
    # reachability from a successful outbound tunnel or from Raft heartbeats.
    trial.configure_routes()
    probes = inspect(trial.native, actor)
    trial.evidence["before_election"] = probes
    check("three-direct-probes-before-election",
          len(probes) == 3 and all(p["adapter"] == "direct" for p in probes))
    standby.only_tunnel(trial.native, actor, trial.local, 131072)
    paths = inspect(trial.native, actor)
    trial.evidence["standby_only"] = paths
    check("standby-tunnel-confirmed", len(paths) == 1 and paths[0]["adapter"] == "tunnel"
          and paths[0]["status"] == "quorum_read" and trial.leader()[0] == first)
    check("recovered-on-standby", confirmed(journal(trial, by_key("Recover", 12), actor), transfer, 2, True))
    check("standby-balance", call(BALANCE, actor)["Balance"]["available"] == "6")
    standby.withdraw()
    trial.processes.pop(first).stop()
    replacement, _ = trial.leader()
    check("leader-after-relay-loss", replacement != first)
    trial.configure_routes()
    paths = inspect(trial.native, actor)
    trial.evidence["direct_only"] = paths
    check("only-direct-paths-after-cut", len(paths) == 3 and all(p["adapter"] == "direct" for p in paths)
          and paths[replacement - 1]["status"] == "quorum_read")
    check("unchanged-account-and-grant", call("Access", actor)["Access"] == alternate)
    check("recovered-on-direct", confirmed(journal(trial, by_key("Recover", 12), actor), transfer, 2, True))
    check("exact-duplicate-returns-original", confirmed(call(transfer, actor), transfer, 2, True))
    check("recipient-sees-four", call(BALANCE, 2)["Balance"]["available"] == "4")
    check("other-host-sees-direct-leader", inspect(trial.native, 7)[replacement - 1]["status"] == "quorum_read")
    for member in list(trial.processes):
        trial.processes.pop(member).stop()
    # Elect on the reachable pair first. Reintroduce the original voter
    # without reviving either relay, then check the retained receipt again.
    for member in (2, 3):
        trial.start(member)
    pair_leader, _ = trial.leader()
    trial.start(1)
    trial.configure_routes()
    restored, _ = trial.leader()
    check("remote-pair-led-restart", restored == pair_leader and restored != first)
    check("recovered-after-full-restart", confirmed(journal(trial, by_key("Recover", 12), actor), transfer, 2, True))
    balances = [call(BALANCE, device)["Balance"] for device in (actor, 2)]
    check("same-revision-and-supply", [x["available"] for x in balances] == ["6", "4"]
          and all(x["reserved"] == "0" and x["revision"] == "2" for x in balances))
    return first, replacement, restored
