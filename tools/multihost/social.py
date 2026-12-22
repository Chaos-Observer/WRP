"""Independent social scenario for the authenticated multi-host runner."""

from . import Trial


def run(trial: Trial):
    def command(kind, key=200, **fields):
        return {"operation": [key] * 16, "request": {kind: {"profile": "social-raft-host/1", **fields}}}

    def submit(key, payload):
        return command("Submit", key, operation=[key] * 16, command=payload)

    lookup = command("Lookup", operation=[1] * 16)
    first, _ = trial.leader()
    for actor in (1, 2):
        desc = trial.routed_request(command("Describe"), actor)["ReplicaDescription"]
        trial.check(
            f"checked-social-description-{actor}",
            desc["domain"] == [11] * 32
            and desc["actor"] == [actor] * 32
            and desc["replicated"]
            and desc["enrollment_policy"] == trial.policy_ids[1]
            and not desc["end_to_end_encryption"],
        )
    accepted = {"Accepted": {"replayed": False}}
    forbidden = {"Rejected": "Forbidden"}
    original = submit(
        1, {"Direct": {"to": [2] * 32, "envelope_base64": "V1JQIHN5bnRoZXRpYyBtYWlsYm94IHRlc3QgLyAx"}}
    )
    trial.check("direct-before-consent-refused", trial.routed_request(original) == forbidden)
    trial.check(
        "consent-committed", trial.routed_request(submit(1, {"Follow": [1] * 32}), 2) == accepted
    )
    unsafe = submit(99, {"Direct": {"to": [2] * 32, "envelope_base64": "cHJpdmF0ZSBwbGFpbnRleHQ="}})
    trial.check(
        "plaintext-payload-rejected-before-replicated-admission",
        trial.routed_request(unsafe) == {"Rejected": "InvalidRequest"},
    )
    trial.check(
        "rejected-plaintext-has-no-accepted-operation",
        trial.routed_request(command("Lookup", operation=[99] * 16)) == {"Found": False},
    )
    trial.check("direct-accepted", trial.routed_request(original) == accepted)
    room = [3] * 16
    page = command("ReadMailbox", scope={"Room": room}, cursor=None)
    inbox = command("ReadMailbox", scope="Direct", cursor=None)
    trial.check("room-created", trial.routed_request(submit(2, {"CreateRoom": room})) == accepted)
    trial.check(
        "pre-admission-post",
        trial.routed_request(
            submit(
                3,
                {"Post": {"room": room, "envelope_base64": "V1JQIHN5bnRoZXRpYyBtYWlsYm94IHRlc3QgLyAx"}},
            )
        )
        == accepted,
    )
    trial.check(
        "room-invite",
        trial.routed_request(submit(4, {"Invite": {"room": room, "member": [2] * 32}})) == accepted,
    )
    trial.check("room-accepted", trial.routed_request(submit(2, {"AcceptInvite": room}), 2) == accepted)
    trial.check("pre-admission-history-hidden", trial.routed_request(page, 2)["Page"]["messages"] == [])
    trial.processes.pop(first).stop()
    replacement, _ = trial.leader()
    trial.check("same-config-recovers-original-key", trial.routed_request(lookup) == {"Found": True})
    trial.check("replay-confirmed", trial.routed_request(original) == {"Accepted": {"replayed": True}})
    messages = trial.routed_request(inbox, 2)["Page"]["messages"]
    trial.check(
        "one-direct-message",
        len(messages) == 1
        and messages[0]["envelope_base64"] == "V1JQIHN5bnRoZXRpYyBtYWlsYm94IHRlc3QgLyAx",
    )
    trial.check(
        "new-leader-post",
        trial.routed_request(
            submit(
                5,
                {
                    "Post": {
                        "room": room,
                        "envelope_base64": "V1JQIHN5bnRoZXRpYyBtYWlsYm94IHRlc3QgLyAxAA==",
                    }
                },
            )
        )
        == accepted,
    )
    trial.check(
        "authorized-room-post",
        trial.routed_request(page, 2)["Page"]["messages"][0]["envelope_base64"]
        == "V1JQIHN5bnRoZXRpYyBtYWlsYm94IHRlc3QgLyAxAA==",
    )
    trial.check(
        "remove-member",
        trial.routed_request(submit(6, {"RemoveMember": {"room": room, "member": [2] * 32}}))
        == accepted,
    )
    trial.check("room-revoked", trial.routed_request(page, 2) == forbidden)
    trial.check("block-committed", trial.routed_request(submit(3, {"Block": [1] * 32}), 2) == accepted)
    trial.check(
        "later-direct-refused",
        trial.routed_request(submit(7, original["request"]["Submit"]["command"])) == forbidden,
    )
    trial.processes.pop(next(i for i in trial.processes if i != replacement)).stop()
    trial.check("minority-mailbox-unavailable", trial.request(replacement, inbox, 2) == "Unavailable")
    trial.check("minority-write-unavailable", trial.request(replacement, original) == "Unavailable")
    trial.check("minority-route-refused", trial.routed_request(lookup, expect_unavailable=True))
    for process in trial.processes.values():
        process.stop()
    trial.processes.clear()
    for i in (1, 2, 3):
        trial.start(i)
    trial.configure_routes()
    restored, _ = trial.leader()
    trial.check("retained-original-key", trial.routed_request(lookup) == {"Found": True})
    trial.check("retained-room-revocation", trial.routed_request(page, 2) == forbidden)
    trial.check("retained-blocked-mailbox", trial.routed_request(inbox, 2)["Page"]["messages"] == [])
    return first, replacement, restored
