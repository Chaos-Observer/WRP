"""Two-device contention, quorum loss and cross-device asset recovery."""

from concurrent.futures import ThreadPoolExecutor
from copy import deepcopy
from hashlib import sha256
import json

from . import Trial
from .clients import ClientFailure
from .account import ACTORS as ACCOUNT_ACTORS

PROFILE = "account-assets-raft-host/1"
REPLICATION = "wrp-account-assets-raft-quic-alpha/1"
ACTORS = {**ACCOUNT_ACTORS, 8: 1, 9: 1}
# Primary client and controller on Windows, competing writer on ARM64,
# replacement client and second guardian on Linux x86_64.
PLACEMENTS = {1: 1, 2: 2, 3: 1, 4: 2, 5: 1, 6: 2, 7: 3, 8: 2, 9: 3}
READ = "assets.read"
SPEND = "assets.spend"
ISSUE = "assets.issue"
ALL = [READ, SPEND, ISSUE]
DENIED = {"Rejected": "Forbidden"}
CONFLICT = {"Rejected": "KeyConflict"}
WORLD = [11] * 32
BALANCE = {"Balance": {"item": "iron"}}
NO_QUORUM = "no enrolled account assets replica provided a matching quorum read"


def genesis(certificates):
    def pin(i):
        return list(sha256(certificates[f"user-{i}"][0]).digest())

    return {
        "accounts": [
            {
                "account": [1] * 32,
                "controller": pin(3),
                "recovery": {"threshold": 2, "members": sorted([pin(5), pin(9)])},
            },
            {
                "account": [2] * 32,
                "controller": pin(4),
                "recovery": {"threshold": 1, "members": [pin(6)]},
            },
        ],
        "issuers": [[1] * 32],
    }


def control(account, key, command, epoch=0):
    return {
        "Control": {
            "account": [account] * 32,
            "intent": {"operation": [key] * 16, "expected_epoch": epoch, "command": command},
        }
    }


def submit(access, key, revision, kind, amount, *, item="iron", to=None):
    action = {"item": item, "quantity": str(amount)}
    if to is not None:
        action["to"] = [to] * 32
    return {
        "Submit": {
            "world": WORLD,
            "account": access["account"],
            "grant": access["grant"],
            "operation": [key] * 16,
            "expected_revision": str(revision),
            "action": {kind: action},
        }
    }


def inventory(cursor=None):
    return {"Inventory": {"limit": 1, "cursor": cursor}}


def by_key(command, key):
    return {command: {"operation": [key] * 16}}


def confirmed(reply, request, revision, replayed):
    return (
        isinstance(reply, dict)
        and "Confirmed" in reply
        and reply["Confirmed"]["original"] == request["Submit"]
        and reply["Confirmed"]["decision"]["revision"] == str(revision)
        and reply["Confirmed"]["decision"]["replayed"] is replayed
    )


def journal(trial, command, actor=1, *options, error=None, discard=False):
    if len(options) > 1:
        raise ValueError("unexpected journal options")
    result = trial.native.invoke(actor, command, journal=True, option=options[0] if options else None)
    if error:
        if result.returncode != 1 or result.stdout:
            return False
        if error == NO_QUORUM:
            failure = ClientFailure("journal", result, NO_QUORUM)
            if failure.reason != "quorum-read-unavailable":
                raise failure
            return json.loads(result.stderr).get("outcome") == "unknown_if_sent"
        return error in json.loads(result.stderr)["error"]
    if result.returncode:
        raise ClientFailure("journal", result, "no enrolled account assets replica provided a matching quorum read")
    return None if discard else json.loads(result.stdout)


def run(trial: Trial):
    first, _ = trial.leader()
    routed, check = trial.routed_request, trial.check

    def pin(i):
        return list(sha256((trial.local / f"user-{i}.cert.der").read_bytes()).digest())

    def enroll(account, client, device, key, caps, epoch=0):
        return control(
            account,
            key,
            {
                "AddDevice": {
                    "device": [device] * 32,
                    "key": pin(client),
                    "capabilities": caps,
                    "expires_at_unix": 4000000000,
                }
            },
            epoch,
        )

    def access(client):
        return routed("Access", client)["Access"]

    def recorded(command, actor=1, *options, **kwargs):
        return journal(trial, command, actor, *options, **kwargs)

    check("static-mapping-alone-cannot-read", routed(BALANCE) == DENIED)
    check("no-cross-account-device", routed(enroll(1, 2, 1, 1, ALL), 3) == DENIED)
    check("controller-cannot-be-device", routed(enroll(1, 3, 1, 1, ALL), 3) == DENIED)
    check("guardian-cannot-be-device", routed(enroll(1, 5, 1, 1, ALL), 3) == DENIED)
    for account, client, device, key, caps in [
        (1, 1, 1, 1, ALL),
        (2, 2, 2, 1, ALL),
        (1, 8, 8, 2, [READ, SPEND]),
    ]:
        check(
            f"device-{client}-enrolled",
            routed(enroll(account, client, device, key, caps), account + 2)["Controlled"]["outcome"]
            == "DeviceAdded",
        )
    a, b, alt = map(access, (1, 2, 8))
    check(
        "account-identity-is-shared-between-distinct-keys",
        a["account"] == alt["account"] and a["grant"] != alt["grant"],
    )
    check("issuer-list-and-grant-are-both-required", a["issue"] and not b["issue"] and not alt["issue"])
    check("nonissuer-cannot-mint", routed(submit(b, 10, 0, "Issue", 10, to=2), 2) == DENIED)
    check("no-unregistered-recipient", routed(submit(a, 10, 0, "Issue", 10, to=99)) == DENIED)
    mint = submit(a, 10, 0, "Issue", 10, to=1)
    check("issuer-credited", confirmed(recorded(mint), mint, 1, False))
    check("same-request-reads-existing-receipt", confirmed(recorded(mint), mint, 1, True))
    check(
        "journal-prevents-changing-owner",
        recorded(submit(a, 10, 0, "Issue", 10, to=2), error="already bound"),
    )
    check("same-account-wrong-grant-denied", routed(mint, 8) == DENIED)
    check(
        "other-account-operation-hidden",
        routed({"Lookup": submit(b, 10, 0, "Issue", 10, to=1)["Submit"]}, 2) == "Unconfirmed",
    )

    choices = [submit(g, k, 1, "Transfer", 7, to=2) for g, k in [(a, 11), (alt, 12)]]
    with ThreadPoolExecutor(max_workers=2) as pool:
        results = list(pool.map(recorded, choices, [1, 8]))
    check(
        "two-devices-compete-one-accepted-one-stale",
        sum(confirmed(r, q, 2, False) for q, r in zip(choices, results)) == 1
        and results.count({"Rejected": {"Stale": {"expected": "1", "actual": "2"}}}) == 1,
    )
    index = next(i for i, r in enumerate(results) if "Confirmed" in r)
    winner, device = choices[index], (1, 8)[index]
    check(
        "conserved-after-contention",
        routed(BALANCE)["Balance"]["available"] == "3"
        and routed(BALANCE, 2)["Balance"]["available"] == "7",
    )
    other_item = submit(a, 13, 2, "Issue", 5, item="amber", to=1)
    check("second-item-issued", confirmed(recorded(other_item), other_item, 3, False))
    page = routed(inventory())["Inventory"]
    cursor = page["next"]
    check(
        "ordered-inventory-first-page",
        page["items"] == [{"item": "amber", "available": "5", "reserved": "0"}]
        and cursor["after"] == "amber",
    )
    check(
        "ordered-inventory-last-page",
        routed(inventory(cursor), 8)["Inventory"]["items"]
        == [{"item": "iron", "available": "3", "reserved": "0"}],
    )
    check("only-local-holdings-visible", routed(inventory(), 2)["Inventory"]["next"] is None)
    reserve = submit(a, 14, 3, "Reserve", 2)
    # Discard stdout; independent readers check the result after leader loss.
    recorded(reserve, discard=True)
    trial.processes.pop(first).stop()
    replacement, _ = trial.leader()
    check("replacement-quorum", replacement != first)
    check(
        "stale-page-fenced",
        routed(inventory(cursor), 8) == {"Rejected": {"Stale": {"expected": "3", "actual": "4"}}},
    )
    check("same-version-read-after-leader-loss", routed(BALANCE, 8)["Balance"]["reserved"] == "2")
    check(
        "exact-original-recovered-after-leader-loss",
        confirmed(recorded(by_key("Recover", 14)), reserve, 4, True),
    )
    check(
        "winner-journal-recovered",
        confirmed(recorded(by_key("Recover", 11 + index), device), winner, 2, True),
    )
    changed = deepcopy(winner["Submit"])
    changed["action"]["Transfer"]["quantity"] = "1"
    check("changed-amount-conflict", routed({"Lookup": changed}, 8) == CONFLICT)
    changed = deepcopy(winner["Submit"])
    changed["grant"] = choices[1 - index]["Submit"]["grant"]
    check("changed-original-grant-conflict", routed({"Lookup": changed}, 8) == CONFLICT)

    proposal = {
        "proposal": [7] * 16,
        "old_epoch": 0,
        "new_controllers": [pin(5)],
        "new_recovery": {"threshold": 2, "members": sorted([pin(3), pin(9)])},
    }
    for key, actor, kind, payload in [
        (3, 5, "ProposeRecovery", proposal),
        (4, 5, "ApproveRecovery", [7] * 16),
    ]:
        check(
            "first-guardian-" + kind,
            not routed(control(1, key, {kind: {"proposal": payload}}), actor)["Controlled"]["replayed"],
        )
    commit = control(1, 6, {"CommitRecovery": {"proposal": [7] * 16}})
    check("one-of-two-guardians-insufficient", routed(commit, 5) == DENIED)
    check(
        "second-guardian-approval",
        routed(control(1, 5, {"ApproveRecovery": {"proposal": [7] * 16}}), 9)["Controlled"]["outcome"]
        == "RecoveryApproved",
    )
    check("guardian-recovery-committed", routed(commit, 5)["Controlled"]["epoch"] == 1)
    check("old-controller-fenced", routed(enroll(1, 7, 1, 7, [READ], 1), 3) == DENIED)
    check("all-old-devices-fenced", routed(BALANCE) == DENIED and routed("Access", 8) == DENIED)
    check("old-device-cannot-repeat-confirmed-transfer", routed(winner, device) == DENIED)
    check("old-journal-no-authority", recorded(by_key("Recover", 14)) == DENIED)
    check(
        "replacement-read-only-enrolled",
        routed(enroll(1, 7, 1, 7, [READ], 1), 5)["Controlled"]["epoch"] == 1,
    )
    reader = access(7)
    check(
        "new-device-retains-account",
        reader["account"] == a["account"]
        and reader["read"]
        and not reader["spend"]
        and reader["grant"]["epoch"] == 1,
    )
    check("reader-cannot-spend", routed(submit(reader, 15, 4, "Release", 2), 7) == DENIED)
    check("same-balance-after-recovery", routed(BALANCE, 7)["Balance"]["available"] == "1")
    export = recorded([11 + index] * 16, device, "--export")
    check(
        "export-contains-only-policy-and-original",
        set(export) == {"profile", "enrollment_policy", "original"}
        and export["original"] == winner["Submit"],
    )
    wrong = deepcopy(export)
    wrong["enrollment_policy"] = [0] * 32
    check("import-policy-mismatch", recorded(wrong, 7, "--recover-file", error="policy mismatch"))
    check(
        "import-other-account-mismatch", recorded(export, 2, "--recover-file", error="scope mismatch")
    )
    absent = deepcopy(export)
    absent["original"]["operation"] = [99] * 16
    check("unconfirmed-import-is-read-only", recorded(absent, 7, "--recover-file") == "Unconfirmed")
    check(
        "no-retry-from-unconfirmed-file",
        recorded(by_key("Resend", 99), 7, error="no saved client request"),
    )
    recovered = recorded(export, 7, "--recover-file")
    check("cross-device-receipt-confirmed", confirmed(recovered, winner, 2, True))
    check("imported-resend-only-reads", recorded(by_key("Resend", 11 + index), 7) == recovered)
    check(
        "other-grant-lookup-authorized",
        confirmed(routed({"Lookup": reserve["Submit"]}, 7), reserve, 4, True),
    )
    check(
        "current-grant-revoked",
        routed(control(1, 8, {"RevokeDevice": {"device": [1] * 32}}, 1), 5)["Controlled"]["outcome"]
        == "DeviceRevoked",
    )
    check("revoked-reader-fenced", recorded(export, 7, "--recover-file") == DENIED)
    check(
        "same-epoch-reenrollment",
        routed(enroll(1, 7, 1, 9, [READ, SPEND], 1), 5)["Controlled"]["outcome"] == "DeviceAdded",
    )
    current = access(7)
    check("same-epoch-stale-grant-fenced", routed(submit(reader, 15, 4, "Release", 2), 7) == DENIED)
    check("earlier-epoch-grant-fenced", routed(submit(a, 15, 4, "Release", 2), 7) == DENIED)
    release = submit(current, 15, 4, "Release", 2)
    trial.processes.pop(next(i for i in trial.processes if i != replacement)).stop()
    check("minority-balance-fenced", routed(BALANCE, 7, expect_unavailable=True))
    check("minority-inventory-fenced", routed(inventory(), 7, expect_unavailable=True))
    check("minority-recovery-fenced", recorded(export, 7, "--recover-file", error=NO_QUORUM))
    check("minority-prepares-without-confirmation", recorded(release, 7, error=NO_QUORUM))
    trial.processes.pop(replacement).stop()
    check("offline-export-exact", recorded([15] * 16, 7, "--export")["original"] == release["Submit"])
    for member in (1, 2, 3):
        trial.start(member)
    trial.configure_routes()
    restored, _ = trial.leader()
    check("controller-and-device-retained-after-restart", access(7) == current)
    check("old-device-still-fenced-after-restart", routed(BALANCE) == DENIED)
    check("retained-receipt-reverified", recorded(by_key("Recover", 11 + index), 7) == recovered)
    check("minority-intent-not-committed", recorded(by_key("Recover", 15), 7) == "Unconfirmed")
    check("duplicate-unconfirmed-only-queries", recorded(release, 7) == "Unconfirmed")
    check(
        "explicit-resend-on-current-device",
        confirmed(recorded(by_key("Resend", 15), 7), release, 5, False),
    )
    check("no-double-release", confirmed(recorded(by_key("Resend", 15), 7), release, 5, True))
    balances = [routed(BALANCE, client)["Balance"] for client in (7, 2)]
    check(
        "supply-conserved-after-full-restart",
        sum(int(x["available"]) for x in balances) == 10
        and all(x["reserved"] == "0" and x["revision"] == "5" for x in balances),
    )
    return first, replacement, restored
