"""F2 admission state. The adapter verifies signatures and the enclosing W1 proof."""
from dataclasses import dataclass
from .frames import Scene
from .witness import require, term_number


@dataclass(frozen=True)
class Inbox:
    scene: Scene = Scene()
    pending: tuple = ()

    def status(self, command):
        """Read a historical result, never permission to execute a new effect."""
        require(type(command) is list and len(command) == 5, 'command')
        actor, op, at, verb, target = command
        require(type(actor) is int and term_number(op) and term_number(at)
                and type(target) is int and type(verb) is str, 'input')
        for row in self.pending + self.scene.receipts:
            if row[:2] == (actor, op):
                require(row[:5] == tuple(command), 'operation conflict')
                return 'ADMITTED' if len(row) == 5 else row[5]
        return None

    def admit(self, commands):
        require(type(commands) is list and 1 <= len(commands) <= 8, 'batch')
        tick = self.scene.tick + 1
        pending = list(self.pending)
        for command in commands:
            require(self.status(command) is None, 'duplicate')
            actor, op, at, _, _ = command
            require(at == tick, 'window')
            require(all(row[:2] != (actor, op) for row in pending), 'duplicate')
            require(sum(row[0] == actor for row in pending) < (1 if actor == 3 else 2), 'seat capacity')
            pending.append(tuple(command))
        # Validate roles and the entire candidate batch with the same F1 rules.
        # Discard the tentative result. Later admissions may change priority.
        self.scene.step(tick, [list(row) for row in pending])
        return Inbox(self.scene, tuple(sorted(pending)))

    def close(self, tick):
        require(bool(self.pending), 'empty')
        scene, results = self.scene.step(tick, [list(row) for row in self.pending])
        return Inbox(scene), results

    def snapshot(self):
        return [self.scene.snapshot(), [list(row) for row in self.pending]]
