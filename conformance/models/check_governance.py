"""Small single-domain model. Inputs stand for verified identities, not signatures."""
from dataclasses import dataclass, replace
from itertools import permutations
import unittest


@dataclass(frozen=True)
class Proposal:
    key: str
    policy: int = 1
    base: int = 1
    action: str = "layout"
    threshold: int = 0
    start: int = 10
    end: int = 20


class Domain:
    def __init__(self):
        self.policy = self.version = 1
        self.threshold = 2
        self.members = {"a", "b", "c"}
        self.history = {}
        self.hold = None

    def pause(self, operator, action, now, until):
        if (operator != "duty" or action != "disable" or self.hold is not None
                or not now < until <= now + 5):
            return False
        self.hold = until
        return True

    def submit(self, p, approvals, now=12, consents=()):
        if p.key in self.history:
            return "REPLAY" if p == self.history[p.key] else "CONFLICT"
        if self.hold is not None:
            return "PAUSED" if now < self.hold else "REVIEW"
        if (p.policy, p.base) != (self.policy, self.version):
            return "STALE"
        if not p.start <= now < p.end:
            return "WINDOW"
        if p.action == "amend":
            if not 1 <= p.threshold <= len(self.members):
                return "INVALID"
        elif p.action not in ("layout", "send-recording") or p.threshold:
            return "INVALID"
        voters = {who for who, approved in approvals if approved == p}
        if len(voters & self.members) < self.threshold:
            return "QUORUM"
        if p.action == "send-recording" and ("owner", p) not in consents:
            return "CONSENT"
        self.history[p.key] = p
        if p.action == "amend":
            self.policy += 1
            self.threshold = p.threshold
        self.version += 1
        return "APPLIED"


def votes(p, names="ab"):
    return [(name, p) for name in names]


class Governance(unittest.TestCase):
    def test_amendment_cannot_authorize_itself(self):
        d = Domain()
        p = Proposal("change", action="amend", threshold=1)
        self.assertEqual(d.submit(p, votes(p, "aax")), "QUORUM")
        self.assertEqual(d.submit(p, votes(p)), "APPLIED")
        old = Proposal("old", base=2)
        self.assertEqual(d.submit(old, votes(old)), "STALE")
        new = Proposal("new", policy=2, base=2)
        self.assertEqual(d.submit(new, votes(new, "c")), "APPLIED")

    def test_time_and_substitution(self):
        d = Domain()
        p = Proposal("layout")
        for time in (9, 20):
            self.assertEqual(d.submit(p, votes(p), time), "WINDOW")
        self.assertEqual(d.submit(replace(p, end=21), votes(p)), "QUORUM")
        self.assertEqual(d.submit(p, votes(p), 10), "APPLIED")
        self.assertEqual(d.submit(p, votes(p), 21), "REPLAY")
        self.assertEqual(d.submit(replace(p, end=21), votes(p)), "CONFLICT")
        self.assertEqual(d.version, 2)

    def test_consent(self):
        d = Domain()
        p = Proposal("audio", action="send-recording")
        self.assertEqual(d.submit(p, votes(p, "abc")), "CONSENT")
        self.assertEqual(d.submit(p, votes(p), consents=[("owner", p)]), "APPLIED")

    def test_concurrent_candidates(self):
        for first, second in permutations([Proposal("one"), Proposal("two")]):
            d = Domain()
            self.assertEqual(d.submit(first, votes(first)), "APPLIED")
            self.assertEqual(d.submit(second, votes(second)), "STALE")

    def test_emergency(self):
        d = Domain()
        p = Proposal("layout")
        self.assertFalse(d.pause("duty", "amend", 10, 12))
        self.assertFalse(d.pause("visitor", "disable", 10, 12))
        self.assertTrue(d.pause("duty", "disable", 10, 12))
        self.assertFalse(d.pause("duty", "disable", 11, 15))
        self.assertEqual(d.submit(p, votes(p), 11), "PAUSED")
        self.assertEqual(d.submit(p, votes(p), 12), "REVIEW")


if __name__ == "__main__":
    unittest.main()
