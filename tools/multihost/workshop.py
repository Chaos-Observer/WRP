"""Independent workshop scenario for the authenticated multi-host runner."""

from concurrent.futures import ThreadPoolExecutor
import subprocess
import json
from . import Trial


def run(trial: Trial):
    """Single-domain shared grant trial. The native clients never depend on a portal."""
    account, device = [40] * 32, [6] * 32
    denied = {"Refused": "Unauthorized"}

    def submit(operation, action, **fields):
        return {
            "Submit": {
                "domain": [11] * 32,
                "account": account,
                "operation": [operation] * 16,
                "action": {action: fields},
            }
        }

    def enroll(key):
        return submit(key, "Enroll", device=device, epoch=0, key=[2] * 32, expires=4000000000)

    def delegate(key, enrollment):
        return submit(
            key,
            "Delegate",
            device=device,
            epoch=0,
            enrollment=[enrollment] * 16,
            agents=[[3] * 32, [4] * 32],
            uses=1,
            expires=3999999999,
        )

    def craft(key, grant, material):
        return submit(key, "Craft", grant=[grant] * 16, material=[material] * 32)

    def lookup(actor, message):
        return {"Lookup": {"original_actor": [actor] * 32, "intent": message["Submit"]}}

    def events(after):
        return {"Events": {"account": account, "after": after}}

    def recorded(command, actor=1, *, offline=False):
        result = subprocess.run(
            [
                str(trial.client_binary.resolve()),
                str(trial.local / f"routed-{actor}.json"),
                "--journal",
                str(trial.local / f"journal-{actor}.sqlite"),
            ],
            input=json.dumps(command).encode(),
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=20,
        )
        if offline:
            return (
                result.returncode == 1
                and json.loads(result.stderr).get("error")
                == "no enrolled workshop replica provided a matching quorum read"
            )
        if result.returncode:
            raise RuntimeError("recorded client failed " + result.stderr.decode(errors="replace"))
        return json.loads(result.stdout)

    def sync():
        return recorded({"Sync": {"account": account}})["Synced"]

    def by_key(command, key):
        return {command: {"account": account, "operation": [key] * 16}}

    first, _ = trial.leader()
    trial.check("stranger-enrollment-refused", trial.routed_request(enroll(1), 5) == denied)
    trial.check(
        "controller-enrolled-device",
        trial.routed_request(enroll(1))["Decision"]["outcome"] == "Enrolled",
    )
    trial.check("nondevice-delegation-refused", trial.routed_request(delegate(2, 1), 3) == denied)
    trial.check(
        "one-shared-grant",
        trial.routed_request(delegate(2, 1), 2)["Decision"]["outcome"] == "Delegated",
    )
    choices = [(3, craft(3, 2, 7)), (4, craft(4, 2, 8))]
    with ThreadPoolExecutor(max_workers=2) as pool:
        results = list(pool.map(lambda pair: recorded(pair[1], pair[0])["Online"]["Decision"], choices))
    won = [
        i for i, d in enumerate(results) if isinstance(d["outcome"], dict) and "Crafted" in d["outcome"]
    ]
    trial.check(
        "concurrent-agents-one-winner",
        len(won) == 1 and sum(d["outcome"] == "Exhausted" for d in results) == 1,
    )
    winner, other = won[0], 1 - won[0]
    actor, original = choices[winner]
    item = 7 + winner
    trial.check(
        "one-material-one-event",
        results[winner]["outcome"] == {"Crafted": {"item": [item] * 32, "event": 1}}
        and len(trial.routed_request(events(0))["Events"]["events"]) == 1,
    )
    synced = sync()
    trial.check(
        "journal-first-event-installed",
        synced["after"] == 0
        and synced["through"] == 1
        and synced["added"] == 1
        and [e["item"] for e in synced["observed"]] == [[item] * 32],
    )
    trial.check(
        "event-page-private",
        trial.routed_request(events(0), actor) == denied
        and trial.routed_request(events(0), 5) == denied,
    )
    trial.check(
        "nonparticipant-receipt-private", trial.routed_request(lookup(actor, original), 5) == denied
    )
    changed = craft(actor, 2, 15 - item)
    trial.check(
        "same-key-other-input-conflict", trial.routed_request(changed, actor) == {"Refused": "Conflict"}
    )
    trial.check(
        "no-misattributed-receipt", trial.routed_request(lookup(actor, changed)) == "Unconfirmed"
    )
    trial.processes.pop(first).stop()
    replacement, _ = trial.leader()
    trial.check("replacement-has-quorum", first != replacement)
    expected = dict(results[winner], replayed=True)
    trial.check(
        "receipt-after-leader-loss",
        trial.routed_request(lookup(actor, original), actor) == {"Decision": expected},
    )
    trial.check(
        "journal-key-only-after-leader-loss",
        recorded(by_key("Recover", actor), actor)["Online"] == {"Decision": expected},
    )
    trial.check("journal-repeated-event-not-added", sync()["added"] == 0)
    trial.check("original-key-replay", trial.routed_request(original, actor) == {"Decision": expected})
    trial.check(
        "ordered-failure-retained",
        trial.routed_request(lookup(*choices[other]))
        == {"Decision": dict(results[other], replayed=True)},
    )
    revoke = submit(5, "RevokeDevice", device=device, epoch=0)
    trial.check(
        "device-revoked", trial.routed_request(revoke)["Decision"]["outcome"] == "DeviceRevoked"
    )
    trial.check("revoked-agent-cannot-replay", trial.routed_request(original, actor) == denied)
    trial.check(
        "revoked-agent-receipt-hidden",
        trial.routed_request(lookup(actor, original), actor) == denied
        and trial.routed_request(lookup(actor, craft(99, 2, item)), actor) == denied,
    )
    trial.check(
        "journal-cached-result-cannot-bypass-revocation",
        recorded(by_key("Recover", actor), actor)["Online"] == denied,
    )
    trial.check(
        "controller-can-reconcile",
        trial.routed_request(lookup(actor, original)) == {"Decision": expected},
    )
    trial.check(
        "same-device-new-enrollment",
        trial.routed_request(enroll(6))["Decision"]["outcome"] == "Enrolled",
    )
    trial.check(
        "old-grant-stays-revoked", trial.routed_request(craft(7, 2, 15 - item), actor) == denied
    )
    trial.check(
        "new-grant", trial.routed_request(delegate(8, 6), 2)["Decision"]["outcome"] == "Delegated"
    )
    trial.check(
        "used-blank-not-reissued",
        trial.routed_request(craft(9, 8, item), actor)["Decision"]["outcome"] == "NoMaterial",
    )

    # Deliberately discard the response at the calling process. This tests
    # caller recovery, not a transport-level packet loss injection.
    last = craft(10, 8, 15 - item)
    dropped = subprocess.run(
        [
            str(trial.client_binary.resolve()),
            str(trial.local / f"routed-{actor}.json"),
            "--journal",
            str(trial.local / f"journal-{actor}.sqlite"),
        ],
        input=json.dumps(last).encode(),
        stdout=subprocess.DEVNULL,
        stderr=subprocess.PIPE,
        timeout=20,
    )
    trial.check("response-discarded-by-caller", dropped.returncode == 0)
    trial.processes.pop(next(i for i in trial.processes if i != replacement)).stop()
    trial.check("minority-read-fenced", trial.request(replacement, events(0)) == "Unavailable")
    trial.check(
        "minority-write-fenced", trial.request(replacement, craft(11, 8, item), actor) == "Unavailable"
    )
    trial.check(
        "minority-route-fenced", trial.routed_request(lookup(actor, last), expect_unavailable=True)
    )
    pending = craft(11, 8, item)
    trial.check("journal-prepared-while-quorum-unavailable", recorded(pending, actor, offline=True))
    for process in trial.processes.values():
        process.stop()
    trial.processes.clear()
    for i in (1, 2, 3):
        trial.start(i)
    trial.configure_routes()
    restored, _ = trial.leader()
    recovered = trial.routed_request(lookup(actor, last), actor)["Decision"]
    trial.check(
        "discarded-receipt-recovered-after-restart",
        recovered["replayed"] is True
        and recovered["outcome"] == {"Crafted": {"item": [15 - item] * 32, "event": 2}},
    )
    trial.check(
        "journal-key-only-after-restart",
        recorded(by_key("Recover", 10), actor)["Online"] == {"Decision": recovered},
    )
    trial.check(
        "journal-repeat-submission-queries-only", recorded(pending, actor)["Online"] == "Unconfirmed"
    )
    trial.check(
        "journal-explicit-resend-of-unconfirmed-original",
        recorded(by_key("Resend", 11), actor)["Online"]["Decision"]["replayed"] is False,
    )
    trial.check(
        "retained-shared-grant-exhaustion",
        trial.routed_request(craft(11, 8, item), actor)["Decision"]["outcome"] == "Exhausted",
    )
    synced = sync()
    trial.check(
        "journal-cursor-and-items-after-restart",
        synced["after"] == 1
        and synced["through"] == 2
        and synced["added"] == 1
        and [e["item"] for e in synced["observed"]] == [[item] * 32, [15 - item] * 32],
    )
    trial.check("journal-repeated-sync-does-not-duplicate", sync()["added"] == 0)
    trial.check("retained-original-revocation", trial.routed_request(original, actor) == denied)
    trial.check(
        "retained-controller-receipt",
        trial.routed_request(lookup(actor, original)) == {"Decision": expected},
    )
    trial.check(
        "event-cursor-recovery",
        [e["sequence"] for e in trial.routed_request(events(1))["Events"]["events"]] == [2]
        and trial.routed_request(events(2))["Events"]["events"] == [],
    )
    trial.check(
        "replay-never-reissues-item",
        trial.routed_request(last, actor) == {"Decision": recovered}
        and [e["item"] for e in trial.routed_request(events(0))["Events"]["events"]]
        == [[item] * 32, [15 - item] * 32],
    )
    return first, replacement, restored
