"""Two accounts, one co-ordered survey, controller recovery and device replacement."""

from concurrent.futures import ThreadPoolExecutor
from hashlib import sha256
from time import monotonic_ns, time_ns
from . import Trial

PROFILE = "account-pelagos-raft-host/1"
REPLICATION = "wrp-account-pelagos-raft-quic-alpha/1"
# Client numbers select certificates. Several credentials map to one account.
ACTORS = {1: 1, 2: 2, 3: 1, 4: 2, 5: 1, 6: 2, 7: 1}


def genesis(certificates):
    def key(i):
        return list(sha256(certificates[f"user-{i}"][0]).digest())

    return {
        "seed": 42,
        "accounts": [
            {
                "account": [a] * 32,
                "controller": key(a + 2),
                "recovery": {"threshold": 1, "members": [key(a + 4)]},
            }
            for a in (1, 2)
        ],
    }


def decision_class(value):
    """Report only a closed set of response variants, never the supplied body."""
    if value in ("Invalid", "Unavailable"):
        return value
    if isinstance(value, dict) and set(value) == {"Snapshot"}:
        return "Snapshot"
    if isinstance(value, dict) and set(value) == {"Decision"}:
        decision = value["Decision"]
        if decision in ("Denied", "Capacity"):
            return decision
        if isinstance(decision, dict) and len(decision) == 1:
            for tag in ("Controlled", "Applied", "Rejected"):
                if tag in decision:
                    return tag
    return "Unexpected"


def clock_offsets(remotes):
    """Estimate an interval for each remote clock offset. Do not adjust any clock."""
    offsets = []
    for remote in remotes:
        start = time_ns()
        code, raw = remote.command("python3 -B -c 'import time; print(time.time_ns())'")
        finish = time_ns()
        if code or finish < start or not raw.strip().isdigit():
            raise RuntimeError("unavailable clock measurement")
        remote_ns = int(raw)
        offsets.append({"min_ms": (remote_ns - finish) // 1_000_000,
                        "max_ms": (remote_ns - start + 999_999) // 1_000_000})
    return offsets


def recovery_audit(trial: Trial, relay):
    if relay is not None:
        raise ValueError("the account recovery audit uses pinned direct endpoints")
    return run(trial, audit=True)


def run(trial: Trial, *, audit=False):
    def pin(i):
        return list(sha256((trial.local / f"user-{i}.cert.der").read_bytes()).digest())

    def control(account, key, command, epoch=0):
        return {
            "Control": dict(
                account=[account] * 32,
                intent=dict(operation=[key] * 16, expected_epoch=epoch, command=command),
            )
        }

    def enroll(account, client, key, epoch=0):
        return control(
            account,
            key,
            {
                "AddDevice": dict(
                    device=[account] * 32,
                    key=pin(client),
                    capabilities=["pelagos.submit"],
                    expires_at_unix=4000000000,
                )
            },
            epoch,
        )

    def submit(account, key, site, revision, enrollment=1, epoch=0):
        return {
            "Submit": dict(
                account=[account] * 32,
                device=[account] * 32,
                epoch=epoch,
                enrollment=[enrollment] * 16,
                operation=[key] * 16,
                seed=42,
                site=site,
                action="Sample" if revision == 0 else "Restore",
                expected_revision=revision,
            )
        }

    first, _ = trial.leader()
    check = trial.check
    trace = trial.evidence["response_classes"] = []

    def routed(body, actor=1, **options):
        start = monotonic_ns()
        value = trial.routed_request(body, actor, **options)
        if not options:
            operation = "read" if body == "Snapshot" else "control" if "Control" in body else "submit"
            trace.append({"kind": operation, "result": decision_class(value),
                          "duration_ms": (monotonic_ns() - start) // 1_000_000})
        return value

    denied = {"Decision": "Denied"}
    check("unregistered-device-denied", routed("Snapshot") == denied)
    check("cannot-bind-another-account-key", routed(enroll(1, 2, 1), 3) == "Invalid")
    for account in (1, 2):
        enrolled = routed(enroll(account, account, 1), account + 2)
        check(
            f"device-{account}-enrolled", enrolled["Decision"]["Controlled"]["outcome"] == "DeviceAdded"
        )
    ops = [submit(1, 3, 0, 0), submit(2, 4, 1, 0)]
    with ThreadPoolExecutor(max_workers=2) as pool:
        replies = list(pool.map(routed, ops, [1, 2]))
    accepted = {"Decision": {"Applied": {"revision": 1, "replayed": False}}}
    check(
        "same-revision-single-winner",
        replies.count(accepted) == 1 and replies.count({"Decision": {"Rejected": "Stale"}}) == 1,
    )
    winner = replies.index(accepted)
    site = ops[winner]["Submit"]["site"]
    trial.processes.pop(first).stop()
    replacement, _ = trial.leader()
    trial.evidence["election"] = [first, replacement]
    check(
        "winner-replay-after-leader-loss",
        routed(ops[winner], winner + 1) == {"Decision": {"Applied": {"revision": 1, "replayed": True}}},
    )
    history = routed("Snapshot", 2)["Snapshot"]["history"]
    check(
        "shared-history-has-one-original-actor",
        len(history) == 1 and history[0]["actor"] == [winner + 1] * 32,
    )
    proposal = dict(
        proposal=[7] * 16,
        old_epoch=0,
        new_controllers=[pin(5)],
        new_recovery=dict(threshold=1, members=[pin(3)]),
    )
    for key, kind, payload in [
        (8, "ProposeRecovery", proposal),
        (9, "ApproveRecovery", [7] * 16),
        (10, "CommitRecovery", [7] * 16),
    ]:
        result = routed(control(1, key, {kind: {"proposal": payload}}), 5)
        check("guardian-" + kind, result["Decision"]["Controlled"]["replayed"] is False)
    check("old-device-snapshot-denied", routed("Snapshot", 1) == denied)
    # Retain the exact old-controller request. A successful decision for the
    # replacement after a denial must be new, not a replay of an old grant.
    audit_log = trial.evidence["controller_decisions"] = []
    registration = enroll(1, 7, 11, 1)
    for n in range(8 if audit else 1):
        response = routed(registration, 3)
        row = {"phase": "before", "result": decision_class(response)}
        audit_log.append(row)
        if audit:
            # Even an unavailable response must not be interpreted as denial.
            # Inspect the state with an independent, quorum-backed device read.
            observation = routed("Snapshot", 7)
            row["device_read"] = decision_class(observation)
            check(f"ungranted-device-cannot-read-{n + 1}", observation == denied)
        check("old-controller-denied" if n == 0 else f"same-old-controller-denied-{n + 1}", response == denied)
    receipt = routed(registration, 5)["Decision"]["Controlled"]
    check("replacement-device-enrolled", receipt["epoch"] == 1 and receipt["replayed"] is False
          and receipt["outcome"] == "DeviceAdded" and receipt["operation"] == [11] * 16)
    if audit:
        check("new-controller-same-request-replays",
              routed(registration, 5) == {"Decision": {"Controlled": {**receipt, "replayed": True}}})
    check("old-device-write-denied", routed(submit(1, 12, site, 1), 1) == denied)
    check("replacement-rejects-old-epoch", routed(submit(1, 12, site, 1), 7) == denied)
    restore = submit(1, 12, site, 1, 11, 1)
    check("replacement-device-continues", routed(restore, 7)["Decision"]["Applied"]["revision"] == 2)
    check("old-device-cannot-replay-new-decision", routed(restore, 1) == denied)
    expected = routed("Snapshot", 7)["Snapshot"]
    check(
        "new-epoch-and-two-events",
        expected["epoch"] == 1
        and expected["enrollment"] == [11] * 16
        and len(expected["history"]) == 2,
    )
    trial.processes.pop(next(i for i in trial.processes if i != replacement)).stop()
    check("minority-read-fenced", routed("Snapshot", 7, expect_unavailable=True))
    check("minority-replay-fenced", routed(restore, 7, expect_unavailable=True))
    trial.processes.pop(replacement).stop()
    for i in (1, 2, 3):
        trial.start(i)
    trial.configure_routes()
    restored, _ = trial.leader()
    check("replacement-retained-after-restart", routed("Snapshot", 7) == {"Snapshot": expected})
    check("old-device-still-denied-after-restart", routed("Snapshot", 1) == denied)
    for n in range(8 if audit else 1):
        response = routed(enroll(1, 1, 13 + n, 1), 3)
        row = {"phase": "restart", "result": decision_class(response)}
        audit_log.append(row)
        if audit:
            retained = routed("Snapshot", 7) == {"Snapshot": expected}
            row["retained"] = retained
            check(f"replacement-still-authorized-{n + 1}", retained)
        check("old-controller-still-denied-after-restart" if n == 0 else f"old-controller-rejected-{n + 1}",
              response == denied)
    check("new-device-key-retained", routed(restore, 7)["Decision"]["Applied"]["replayed"] is True)
    check(
        "other-account-shared-history-retained",
        routed("Snapshot", 2)["Snapshot"]["history"] == expected["history"],
    )
    return first, replacement, restored
