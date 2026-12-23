"""FS1 closed-frame checkpoints with four ordered operation counters."""
from dataclasses import dataclass, replace
from .frames import Scene
from .ingress import Inbox
from .witness import require, term_number


@dataclass(frozen=True)
class FrameStream:
    inbox: Inbox = Inbox()
    counters: tuple = (0, 0, 0, 0)

    def admit(self, commands):
        updated = self.inbox.admit(commands)
        for actor, op, *_ in commands:
            require(op > self.counters[actor], 'history required')
        return FrameStream(updated, self.counters)

    def close(self, tick):
        updated, results = self.inbox.close(tick)
        counters = list(self.counters)
        for actor, op, *_ in self.inbox.pending:
            counters[actor] = max(counters[actor], op)
        # Detailed results remain derivable from the archived signed log.
        scene = replace(updated.scene, receipts=())
        return FrameStream(Inbox(scene), tuple(counters)), results

    def checkpoint(self):
        require(not self.inbox.pending, 'open frame')
        return self.inbox.scene.snapshot()[:5] + [list(self.counters)]

    @classmethod
    def restore(cls, data):
        require(type(data) is list and len(data) == 6, 'snapshot')
        tick, budget, items, alive, revoked, counters = data
        require(term_number(tick) and type(budget) is int and 0 <= budget <= 2, 'snapshot')
        require(type(items) is list and len(items) == 3 and
                all(type(i) is int and -1 <= i <= 2 for i in items) and
                budget + sum(i >= 0 for i in items) == 2, 'conservation')
        require(type(alive) is list and len(alive) == 3 and
                all(type(v) is bool for v in alive) and type(revoked) is bool, 'flags')
        require(type(counters) is list and len(counters) == 4 and
                all(type(v) is int and 0 <= v < 2**63 for v in counters), 'counters')
        require(any(counters) and revoked == bool(counters[3]) and
                all(i < 0 or counters[i] for i in items), 'counter binding')
        scene = Scene(tick, budget, tuple(items), tuple(alive), revoked)
        return cls(Inbox(scene), tuple(counters))
