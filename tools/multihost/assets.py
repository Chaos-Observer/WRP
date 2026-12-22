"""Independent assets scenario for the authenticated multi-host runner."""

from concurrent.futures import ThreadPoolExecutor
import subprocess
import json
from . import Trial


def run(trial: Trial):
    first, state = trial.leader()
    trial.check("empty-asset-balance", state["revision"] == "0" and state["available"] == "0")

    def query(kind, **fields):
        return {"operation": [200] * 16, "request": {kind: fields}}

    def submit(key, revision, action):
        return {
            "operation": [key] * 16,
            "request": {
                "Submit": {
                    "operation": [key] * 16,
                    "expected_revision": str(revision),
                    "action": action,
                }
            },
        }

    def recorded(command, actor=1, *, offline=False, recover_file=False, expected_error=None):
        args = [
            str(trial.client_binary.resolve()),
            str(trial.local / f"routed-{actor}.json"),
            "--journal",
            str(trial.local / f"journal-{actor}.sqlite"),
        ]
        if recover_file:
            args.append("--recover-file")
        result = subprocess.run(
            args, input=json.dumps(command).encode(), capture_output=True, timeout=20
        )
        if offline:
            return (
                result.returncode == 1
                and json.loads(result.stderr).get("error")
                == "no enrolled asset replica provided a matching quorum read"
            )
        if expected_error:
            return result.returncode == 1 and expected_error in json.loads(result.stderr)["error"]
        if result.returncode:
            raise RuntimeError("asset journal client failed: " + json.loads(result.stderr)["error"])
        return json.loads(result.stdout)

    def by_key(command, key):
        return {command: {"operation": [key] * 16}}

    original = submit(1, 0, {"Issue": {"item": "alloy", "to": [2] * 32, "quantity": "10"}})
    trial.check("nonissuer-refused", trial.routed_request(original, 2) == {"Rejected": "Forbidden"})
    trial.check("issuer-quorum-confirmed", recorded(original["request"])["Applied"]["revision"] == "1")
    trial.check(
        "journal-duplicate-submit-only-reads",
        recorded(original["request"])["Found"]["replayed"] is True,
    )
    changed = submit(1, 0, {"Issue": {"item": "alloy", "to": [1] * 32, "quantity": "10"}})
    trial.check(
        "journal-same-key-new-recipient-denied",
        recorded(changed["request"], expected_error="already bound"),
    )
    exact = query("LookupIntent", **changed["request"]["Submit"])
    trial.check(
        "exact-lookup-mismatch-rejected", trial.routed_request(exact) == {"Rejected": "KeyConflict"}
    )
    trial.check(
        "exact-lookup-mismatch-hidden-from-other-actor",
        trial.routed_request(exact, 2) == {"Found": None},
    )
    trial.check(
        "cross-actor-operation-hidden",
        trial.routed_request(query("Lookup", operation=[1] * 16), 2) == {"Found": None},
    )
    choices = [
        submit(k, 1, {"Transfer": {"item": "alloy", "to": [1] * 32, "quantity": "7"}}) for k in (2, 3)
    ]
    with ThreadPoolExecutor(max_workers=2) as pool:
        results = list(pool.map(lambda command: trial.routed_request(command, 2), choices))
    trial.check(
        "concurrent-transfer-single-winner",
        sum(isinstance(r, dict) and "Applied" in r for r in results) == 1
        and sum(isinstance(r, dict) and "Rejected" in r for r in results) == 1,
    )
    winner = next(cmd for cmd, result in zip(choices, results) if "Applied" in result)
    trial.check(
        "supply-conserved-after-contention",
        trial.routed_request(query("Balance", item="alloy"))["Balance"]["available"] == "7"
        and trial.routed_request(query("Balance", item="alloy"), 2)["Balance"]["available"] == "3",
    )
    reserve = submit(4, 2, {"Reserve": {"item": "alloy", "quantity": "2"}})
    trial.check("reservation-confirmed", trial.routed_request(reserve, 2)["Applied"]["revision"] == "3")
    trial.processes.pop(first).stop()
    replacement, _ = trial.leader()
    trial.check(
        "original-issuer-key-recovered-after-leader-loss",
        trial.routed_request(original)["Applied"]["replayed"] is True,
    )
    trial.check(
        "winning-transfer-key-recovered", trial.routed_request(winner, 2)["Applied"]["replayed"] is True
    )
    trial.check(
        "journal-key-only-after-leader-loss", recorded(by_key("Recover", 1))["Found"]["revision"] == "1"
    )
    recovery_file = {
        "profile": "wrp-asset-recovery/1",
        "actor": [2] * 32,
        "world": [11] * 32,
        "enrollment_policy": trial.policy_ids[1],
        "request": winner["request"],
    }
    imported = recorded(recovery_file, 2, recover_file=True)
    trial.check(
        "journal-read-only-import-after-leader-loss",
        imported["Found"]["revision"] == "2" and imported["Found"]["replayed"] is True,
    )
    trial.check(
        "journal-imported-operation-never-resubmitted",
        recorded(by_key("Resend", winner["operation"][0]), 2) == imported,
    )
    expected = [
        trial.routed_request(query("Balance", item="alloy"), actor)["Balance"] for actor in (1, 2)
    ]
    trial.check(
        "reserved-balance-preserved", expected[1]["available"] == "1" and expected[1]["reserved"] == "2"
    )
    trial.processes.pop(next(i for i in trial.processes if i != replacement)).stop()
    trial.check("minority-balance-read-fenced", trial.snapshot(replacement) == "Unavailable")
    trial.check(
        "minority-original-write-fenced", trial.request(replacement, reserve, 2) == "Unavailable"
    )
    trial.check(
        "minority-route-fenced",
        trial.routed_request(query("Lookup", operation=[4] * 16), 2, expect_unavailable=True),
    )
    release = submit(5, 3, {"Release": {"item": "alloy", "quantity": "2"}})
    trial.check("journal-cached-result-requires-quorum", recorded(by_key("Recover", 1), offline=True))
    trial.check(
        "journal-minority-prepares-without-effect", recorded(release["request"], 2, offline=True)
    )
    for process in trial.processes.values():
        process.stop()
    trial.processes.clear()
    for i in (1, 2, 3):
        trial.start(i)
    trial.configure_routes()
    restored, _ = trial.leader()
    trial.check(
        "all-balances-retained-after-full-restart",
        [trial.routed_request(query("Balance", item="alloy"), actor)["Balance"] for actor in (1, 2)]
        == expected,
    )
    trial.check(
        "reservation-key-retained", trial.routed_request(reserve, 2)["Applied"]["replayed"] is True
    )
    trial.check(
        "journal-import-retained-after-restart",
        recorded(by_key("Recover", winner["operation"][0]), 2) == imported,
    )
    trial.check(
        "journal-unconfirmed-after-restart", recorded(by_key("Recover", 5), 2) == {"Found": None}
    )
    trial.check(
        "journal-duplicate-unconfirmed-does-not-send",
        recorded(release["request"], 2) == {"Found": None},
    )
    trial.check(
        "release-after-full-restart", recorded(by_key("Resend", 5), 2)["Applied"]["revision"] == "4"
    )
    trial.check(
        "journal-confirmed-resend-only-reads",
        recorded(by_key("Resend", 5), 2)["Found"]["revision"] == "4",
    )
    final = trial.routed_request(query("Balance", item="alloy"), 2)["Balance"]
    trial.check(
        "final-supply-and-reservation",
        final["available"] == "3"
        and final["reserved"] == "0"
        and trial.routed_request(query("Balance", item="alloy"))["Balance"]["available"] == "7",
    )
    return first, replacement, restored
