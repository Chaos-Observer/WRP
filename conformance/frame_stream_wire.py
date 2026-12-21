"""FS1 bounded state over W2. Segments may rotate only between closed frames."""
from core_wire import cbor, decode
from ingress_wire import authenticate, close, scope
from segment_wire import Replica, SegmentGroup, SEAL_SPACE, seal_bytes
from witness_wire import Group, array, digest
from wrp.frame_stream import FrameStream
from wrp.segments import state_hash
from wrp.witness import MAX_LOG, head, require


def binding(plan):
    return digest(b'WRP-FS1-PLAN\0' + scope(plan))


class FrameGroup(SegmentGroup):
    business_verbs = ('admit', 'close')


class FrameProjection:
    """Use the fixed application group for user signatures, segment keys for W1 votes."""

    def __init__(self, plan, group, base=None, expected=None):
        self.plan, self.group = plan, group
        self.origin = Group(decode(group.fields))
        require(decode(group.fields)[0] == binding(plan), 'plan')
        require(len(set(plan + list(group.members) + list(group.writers))) == 10, 'roles')
        self.applied = []
        self.region = self
        self.results = []
        self.state = FrameStream()
        self.pending = []
        self.sealed = False
        if group.cursor.start:
            require(state_hash(base) == expected, 'snapshot digest')
            tag, origin, position, data = array(decode(base), 4)
            require(tag == 'FS1' and origin == self.origin.config and
                    type(position) is int and position == group.cursor.start, 'snapshot scope')
            self.state = FrameStream.restore(data)
            require(self.state.inbox.scene.tick * 2 <= position, 'snapshot tick')
        else:
            require(base is None and expected is None, 'unexpected base')

    def snapshot(self, region):
        require(region is self, 'projection')
        position = self.group.cursor.start + len(self.applied) - int(self.sealed)
        return cbor(['FS1', self.origin.config, position, self.state.checkpoint()])

    seal_bytes = staticmethod(seal_bytes)

    def _preview(self, raw):
        record = decode(raw)
        require(type(record) is list and record and not self.sealed, 'sealed')
        entries = self.applied + [raw]
        head(self.group.config, entries)
        state, pending, results = self.state, self.pending, []
        if record[0] == 'seal':
            require(self.applied and raw == seal_bytes(self.group.cursor, self.applied,
                                                       self.snapshot(self)), 'seal')
            return state, pending, results, True
        if record[0] == 'admit':
            packets = array(record, 2)[1]
            require(type(packets) is list and 1 <= len(packets) <= 7
                    and all(type(p) is bytes for p in packets)
                    and packets == sorted(set(packets)), 'canonical batch')
            state = state.admit([authenticate(self.plan, self.origin, p) for p in packets])
            pending = pending + packets
            entries.append(close(state.inbox.scene.tick + 1, pending))
        else:
            _, tick, _ = array(record, 3)
            require(raw == close(tick, pending), 'incomplete set')
            state, results = state.close(tick)
            pending = []
        require(len(entries) <= 127 and sum(map(len, entries)) <= MAX_LOG - SEAL_SPACE,
                'seal required')
        require(self.group.cursor.start + len(entries) < 2**63, 'position')
        return state, pending, results, False

    def check(self, raw):
        self._preview(raw)

    def __call__(self, history):
        require(history[:len(self.applied)] == self.applied, 'preview rollback')
        for raw in history[len(self.applied):]:
            self.state, self.pending, self.results, self.sealed = self._preview(raw)
            self.applied.append(raw)
        return self.state, self.results


class FrameReplica(Replica):
    group_type = FrameGroup

    def __init__(self, root, plan, fields, secret, **options):
        require(fields[0] == binding(plan), 'plan')
        self.plan = plan
        super().__init__(root, fields, secret, **options)

    def vote(self, raw, state):
        _, _, history = self.group.inspect(raw)
        if history is not None:
            expected = state_hash(self.base) if self.base is not None else None
            trial = FrameProjection(self.plan, self.group, self.base, expected)
            trial(history)
            if trial.sealed:
                require(state == trial.snapshot(trial), 'snapshot mismatch')
        return super().vote(raw, state)
