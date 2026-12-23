"""An unchanged writer configuration across two relay failures and a leader loss."""

import json

from .account_assets import BALANCE, NO_QUORUM, by_key, confirmed, journal, submit
from .cutover import prepare
from .relay import inspect


def configure(trial, actor, primary, standby):
    name = f"paired-{actor}.json"

    def tunnel(relay):
        return {"relay": relay.endpoint, "node_id": f"writer-{actor}", "peer": relay.node,
                "session": "auto", "quota_bytes": 131072}

    discovery = {"tunnel": tunnel(primary), "standby_tunnel": tunnel(standby)}
    config = json.loads((trial.local / f"client-1-{actor}.json").read_bytes())
    config["discovery_file"] = name
    for voter in (2, 3):
        candidate = json.loads((trial.local / f"client-{voter}-{actor}.json").read_bytes())
        config["replica_group"]["alternates"].append({
            k: candidate[k] for k in ("server_address", "server_name", "server_certificate")
        })
    native = trial.native
    native.install_input(actor, name, discovery)
    native.install_route(actor, config)

    def unchanged():
        # No paths, local aliases, temporary pins or inputs leave this process.
        return (native.installed(actor, name) == json.dumps(discovery).encode() and
                native.installed(actor, f"routed-{actor}.json") == json.dumps(config).encode())

    return unchanged


def run(trial, relay):
    first, alternate, transfer = prepare(trial, relay)
    check, call = trial.check, trial.routed_request
    actor = 8
    standby = relay.standby()
    check("different-relay-endpoints", standby.endpoint != relay.endpoint and standby.node != relay.node)
    unchanged = configure(trial, actor, relay, standby)
    check("two-relay-inputs-installed", unchanged())

    def paths(label, count):
        observed = inspect(trial.native, actor)
        trial.evidence[label] = observed
        check(label + "-route-set", [p["adapter"] for p in observed] == ["tunnel"] * count + ["direct"] * 2)
        check(label + "-inputs-retained", unchanged())
        return [p["status"] for p in observed]

    initial = paths("paired", 2)
    check("both-tunnels-read-quorum", initial == ["quorum_read"] * 2 + ["unavailable"] * 2)
    journal(trial, transfer, actor, discard=True)
    check("transfer-visible-independently", call(BALANCE)["Balance"]["available"] == "6")
    relay.withdraw()
    check("survivor-is-only-quorum-route",
          paths("standby", 1) == ["quorum_read", "unavailable", "unavailable"] and trial.leader()[0] == first)
    check("lookup-on-standby", confirmed(journal(trial, by_key("Recover", 12), actor), transfer, 2, True))
    # Exercise a new business write while only the second relay can reach the leader.
    move = submit(alternate, 13, 2, "Transfer", 1, to=2)
    check("second-transfer-on-standby", confirmed(journal(trial, move, actor), move, 3, False))
    check("unchanged-after-second-transfer", unchanged())
    standby.withdraw()
    check("followers-cannot-substitute-for-leader", paths("isolated", 0) == ["unavailable"] * 2)
    check("unreachable-leader-cannot-confirm",
          journal(trial, by_key("Recover", 13), actor, error=NO_QUORUM))
    check("independent-balance-is-five", call(BALANCE)["Balance"]["available"] == "5")
    trial.processes.pop(first).stop()
    replacement, _ = trial.leader()
    check("new-direct-leader", replacement in (2, 3))
    current = paths("direct", 0)
    check("direct-quorum-observed", current[replacement - 2] == "quorum_read" and current.count("quorum_read") == 1)
    check("retained-authority", call("Access", actor)["Access"] == alternate)
    for key, original, revision in ((12, transfer, 2), (13, move, 3)):
        check(f"confirmed-original-{key}",
              confirmed(journal(trial, by_key("Recover", key), actor), original, revision, True))
        check(f"duplicate-original-{key}", confirmed(call(original, actor), original, revision, True))
    check("unchanged-through-election", unchanged())
    balances = [call(BALANCE, device)["Balance"] for device in (actor, 2)]
    check("equal-balances-after-path-loss", all(b["revision"] == "3" and b["available"] == "5"
          and b["reserved"] == "0" for b in balances))

    # The replicas are about to bind new client ports. The test of unchanged
    # routing ends here. Re-enroll the endpoints explicitly after the restart.
    for member in list(trial.processes):
        trial.processes.pop(member).stop()
    for member in (2, 3):
        trial.start(member)
    trial.leader()
    trial.start(1)
    trial.configure_routes()
    restored, _ = trial.leader()
    check("leader-after-restart", restored != first)
    check("original-survives-restart", confirmed(journal(trial, by_key("Recover", 13), actor), move, 3, True))
    check("conserved-after-full-restart", all(call(BALANCE, n)["Balance"]["available"] == "5" for n in (actor, 2)))
    return first, replacement, restored
