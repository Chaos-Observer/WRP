"""Independent alpine scenario for the authenticated multi-host runner."""

import time
from . import Trial


def run(trial: Trial):
    first, state = trial.leader()
    trial.check("empty-survey", state["revision"] == 0 and state["players"] == [])

    def step(revision, action):
        return {
            "operation": [revision + 1] * 16,
            "request": {
                "Submit": {
                    "operation": [revision + 1] * 16,
                    "expected_revision": revision,
                    "action": action,
                }
            },
        }

    def advance(revision, action, actor=1, move_voter=None):
        cmd = step(revision, action)
        for _ in range(8):
            # Exercise route fallback on all control actions. Reuse the
            # pinned live voter for each movement instead of waiting on
            # the deliberately dead IPv6 route for all 64 steps.
            if move_voter is not None:
                reply = trial.request(move_voter, cmd, actor)
            else:
                reply = trial.routed_request(cmd, actor)
            if reply == "Unavailable":
                # The write may have reached quorum. Query the original
                # key only. Never manufacture a second movement.
                lookup = {
                    "operation": [99] * 16,
                    "request": {"Lookup": {"operation": cmd["operation"]}},
                }
                found = trial.routed_request(lookup, actor)
                if not isinstance(found, dict) or not found.get("Found"):
                    raise RuntimeError(f"survey write unconfirmed at revision {revision}")
                reply = {"Applied": found["Found"]}
                trial.evidence.setdefault("resolved_by_lookup", []).append(revision + 1)
            if reply != {"Rejected": "AlreadyMoved"}:
                break
            time.sleep(0.15)
        if not isinstance(reply, dict) or reply.get("Applied", {}).get("revision") != str(revision + 1):
            raise RuntimeError("survey step failed at revision " + str(revision))
        return revision + 1

    rev = advance(0, "Join")
    rev = advance(rev, "Join", 2)
    trial.check(
        "premature-upload-refused",
        trial.routed_request(step(rev, "Upload"), 2) == {"Rejected": "Sequence"},
    )
    current = first
    for index, (x, z, count) in enumerate([(-1, 0, 16), (0, -1, 18), (1, 0, 30)]):
        for _ in range(count):
            rev = advance(rev, {"Move": {"x": x, "z": z}}, move_voter=current)
        action = {"Calibrate": {"station": index}}
        original = step(rev, action)
        rev = advance(rev, action)
        trial.check(
            f"calibrated-{index}",
            trial.snapshot(current)["Snapshot"]["calibrated"] == [[1] * 32] * (index + 1),
        )
        if index == 0:
            trial.processes.pop(first).stop()
            current, _ = trial.leader()
            trial.check(
                "same-config-replay-after-leader-loss",
                trial.routed_request(original)["Applied"]["replayed"] is True,
            )
    trial.check(
        "field-upload-out-of-range",
        trial.routed_request(step(rev, "Upload")) == {"Rejected": "OutOfRange"},
    )
    rev = advance(rev, "Upload", 2)
    replacement = current
    expected = trial.snapshot(replacement)["Snapshot"]
    trial.check(
        "cooperative-upload",
        rev == 70 and expected["revision"] == 70 and expected["uploaded_by"] == [2] * 32,
    )
    lookup = {"operation": [99] * 16, "request": {"Lookup": {"operation": [70] * 16}}}
    trial.processes.pop(next(i for i in trial.processes if i != replacement)).stop()
    trial.check("survey-minority-fenced", trial.routed_request(lookup, 2, expect_unavailable=True))
    for process in trial.processes.values():
        process.stop()
    trial.processes.clear()
    for i in (1, 2, 3):
        trial.start(i)
    trial.configure_routes()
    restored, state = trial.leader()
    expected.pop("tick")
    state.pop("tick")
    trial.check("survey-retained-after-full-restart", state == expected)
    trial.check(
        "survey-original-upload-recovered", trial.routed_request(lookup, 2)["Found"]["revision"] == "70"
    )
    return first, replacement, restored
