"""Independent world scenario for the authenticated multi-host runner."""

from concurrent.futures import ThreadPoolExecutor
import time
from . import Trial


def run(trial: Trial):
    def admit(key, command):
        return {
            "operation": [key] * 16,
            "request": {"Admit": {"operation": [key] * 16, "command": command}},
        }

    for actor in (1, 2):
        trial.check(
            f"authenticated-description-{actor}",
            trial.request(1, {"operation": [90] * 16, "request": "Describe"}, actor)
            .get("Description", {})
            .get("host_profile")
            == "helios-raft-host/2",
        )
    first, _ = trial.leader()
    original = admit(1, "Join")
    trial.check(
        "physical-quorum-write",
        trial.request(first, original).get("Applied", {}).get("revision") == "1",
    )
    original_lookup = {"operation": [80] * 16, "request": {"Lookup": {"operation": [1] * 16}}}
    trial.check(
        "enrolled-client-selects-quorum-readable-replica",
        trial.routed_request(original_lookup).get("Found", {}).get("revision") == "1",
    )
    follower = next(i for i in trial.processes if i != first)
    trial.check("follower-authoritative-read-refused", trial.snapshot(follower) == "Unavailable")
    trial.processes.pop(first).stop()
    replacement, _ = trial.leader()
    trial.check(
        "enrolled-client-recovers-key-after-physical-leader-loss-with-unchanged-config",
        trial.routed_request(original_lookup).get("Found", {}).get("revision") == "1",
    )
    def replay_original_after_leader_loss():
        # This is an explicit retry of the same operation and intent after an
        # Unavailable response. The client itself never resubmits a write.
        # Bound the retry window so leadership convergence is observable.
        deadline = time.monotonic() + 15
        while time.monotonic() < deadline:
            result = trial.routed_request(original)
            if isinstance(result, dict):
                applied = result.get("Applied")
                if isinstance(applied, dict):
                    return applied.get("replayed") is True
                if "Unavailable" not in result:
                    return False
            elif result != "Unavailable":
                return False
            time.sleep(0.1)
        return False

    trial.check(
        "enrolled-client-explicit-original-command-replays-after-physical-leader-loss",
        replay_original_after_leader_loss(),
    )
    replay = trial.request(replacement, original).get("Applied", {})
    trial.check(
        "leader-process-loss-original-key-replay",
        replay.get("revision") == "1" and replay.get("replayed") is True,
    )
    trial.check(
        "majority-continues-with-second-actor",
        trial.request(replacement, admit(2, "Join"), actor=2).get("Applied", {}).get("revision") == "2",
    )
    last_move_tick = {}

    def move(actor, key, check_name):
        previous_tick = last_move_tick.get(actor)
        if previous_tick is not None:
            deadline = time.monotonic() + 5
            while time.monotonic() < deadline:
                current = trial.snapshot(replacement).get("Snapshot")
                if isinstance(current, dict) and int(current["tick"]) > previous_tick:
                    break
                time.sleep(0.02)
            else:
                raise RuntimeError("world logical tick did not advance before the next movement")
        result = trial.request(replacement, admit(key, {"Move": {"x": 1, "z": 0}}), actor=actor)
        applied = result.get("Applied", {})
        trial.check(check_name, bool(applied))
        last_move_tick[actor] = int(applied["tick"])

    for key in range(3, 9):
        move(1, key, f"ordered-world-move-{key}")
    for key in range(3, 9):
        move(2, key, f"second-actor-move-{key}")
    gather = admit(20, {"Gather": {"resource": 0}})
    with ThreadPoolExecutor(max_workers=2) as pool:
        a = pool.submit(trial.request, replacement, gather, 1)
        b = pool.submit(trial.request, replacement, gather, 2)
        results = [a.result(), b.result()]
    trial.check(
        "concurrent-actors-have-one-replicated-scarce-resource-winner",
        sum("Applied" in r for r in results) == 1
        and sum(r == {"Rejected": "ResourceGone"} for r in results) == 1,
    )
    expected = trial.snapshot(replacement)["Snapshot"]
    trial.check(
        "conserved-resource",
        expected["harvested"] == [0] and sum(p["materials"] for p in expected["players"]) == 1,
    )
    # Both participants are on the inclusive 1.5 m boundary. The authenticated
    # gather winner must authorize a revision-bound transfer to the other actor.
    holder = next(player["actor"][0] for player in expected["players"] if player["materials"] == 1)
    recipient = 3 - holder
    intent = {
        "actor": [holder] * 32,
        "operation": [21] * 16,
        "expected_revision": int(expected["revision"]),
        "command": {"TransferSamples": {"recipient": [recipient] * 32, "amount": 1}},
    }
    handoff = {"operation": intent["operation"], "request": {"Submit": {"intent": intent}}}
    trial.check(
        "sample-handoff-forged-sender-refused",
        trial.request(replacement, handoff, recipient) == {"Rejected": "ActorMismatch"},
    )
    trial.check(
        "sample-handoff-without-revision-refused",
        trial.request(replacement, admit(21, intent["command"]), holder) == {"Rejected": "InvalidTransfer"},
    )
    transfer = trial.request(replacement, handoff, holder).get("Applied", {})
    trial.check(
        "sample-handoff-by-holder",
        transfer.get("revision") == str(intent["expected_revision"] + 1) and transfer.get("replayed") is False,
    )
    stale = {**intent, "operation": [22] * 16}
    trial.check(
        "sample-handoff-second-debit-stale",
        trial.request(replacement, {"operation": stale["operation"], "request": {"Submit": {"intent": stale}}}, holder)
        == {"Rejected": "Stale"},
    )
    expected = trial.snapshot(replacement)["Snapshot"]
    trial.check(
        "sample-handoff-conserves-resource",
        expected["harvested"] == [0] and {p["actor"][0]: p["materials"] for p in expected["players"]}
        == {holder: 0, recipient: 1},
    )
    other = next(i for i in trial.processes if i != replacement)
    trial.processes.pop(other).stop()
    trial.check("minority-read-refused", trial.snapshot(replacement) == "Unavailable")
    trial.check(
        "minority-cannot-confirm-even-original-key",
        trial.request(replacement, original) == "Unavailable",
    )
    trial.check(
        "enrolled-client-refuses-physical-minority",
        trial.routed_request(original_lookup, expect_unavailable=True),
    )
    for p in trial.processes.values():
        p.stop()
    trial.processes.clear()
    for i in (1, 2, 3):
        trial.start(i)
    trial.check(
        "all-physical-voters-retain-static-policy-after-restart",
        len({tuple(p) for p in trial.policy_ids.values()}) == 1,
    )
    trial.configure_routes()  # Listener ports are newly advertised after full process restart.
    restored, state = trial.leader()
    # Exclude the intentionally advancing clock from durable content.
    state.pop("tick")
    expected.pop("tick")
    trial.check("all-physical-hosts-restart-retained-databases", state == expected)
    replayed = trial.request(restored, handoff, holder).get("Applied", {})
    trial.check(
        "recovered-handoff-is-idempotent-after-restart",
        replayed.get("replayed") is True and replayed.get("revision") == transfer["revision"]
        and trial.snapshot(restored)["Snapshot"]["players"] == expected["players"],
    )
    found = trial.request(
        restored, {"operation": [30] * 16, "request": {"Lookup": {"operation": [1] * 16}}}
    )
    trial.check("retained-original-key-lookup", found.get("Found", {}).get("revision") == "1")
    trial.check(
        "enrolled-client-resolves-retained-original-key-after-path-refresh",
        trial.routed_request(original_lookup).get("Found", {}).get("revision") == "1",
    )
    trial.check(
        "retained-original-key-replay",
        trial.request(restored, original).get("Applied", {}).get("replayed") is True,
    )
    return first, replacement, restored
