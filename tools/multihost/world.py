"""Independent world scenario for the authenticated multi-host runner."""

from concurrent.futures import ThreadPoolExecutor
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
            == "helios-raft-host/1",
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
    trial.check(
        "enrolled-client-explicit-original-command-replays-after-physical-leader-loss",
        trial.routed_request(original).get("Applied", {}).get("replayed") is True,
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
    for key in range(3, 9):
        trial.check(
            f"ordered-world-move-{key}",
            "Applied" in trial.request(replacement, admit(key, {"Move": {"x": 1, "z": 0}})),
        )
    for key in range(3, 9):
        trial.check(
            f"second-actor-move-{key}",
            "Applied" in trial.request(replacement, admit(key, {"Move": {"x": 1, "z": 0}}), actor=2),
        )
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
