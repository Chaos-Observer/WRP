"""Transient local FS1 world. All access is serialized by the HTTP adapter."""
import sys
from pathlib import Path
from secrets import token_bytes, token_hex
from tempfile import TemporaryDirectory
from time import perf_counter

CORE = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(CORE), str(CORE / 'conformance')]
from check_live_votes import key, public
from core_wire import cbor
from frame_control import request, receipts
from frame_fence import grant, packet
from frame_catchup import CatchupMember, catch_up
from frame_stream_wire import FrameGroup, FrameProjection, binding
from ingress_wire import admit, close, sign
from segment_wire import SegmentWriter, verifier
from witness_wire import Group
from wrp.frames import Scene
from wrp.segments import Segment, state_hash


class Refused(Exception):
    pass


def valid_index(i):
    return type(i) is int and 0 <= i < 3


class Room:
    def __init__(self, material=None, factory=None, *, remote_public=None):
        self.tmp = TemporaryDirectory(prefix='wrp-room-')
        self.root = Path(self.tmp.name)
        self.revision = token_hex(16)
        material = material or token_bytes(384)
        self.keys = keys = [key(material[i:i+32]) for i in range(0,352,32)]
        self.plan = [material[352:], *map(public, keys[:4])]
        members = [public(keys[4]), *remote_public] if remote_public else list(map(public, keys[4:7]))
        self.fields = [binding(self.plan), 'A', members,
                       list(map(public, keys[7:9]))]
        self.group = Group(self.fields)
        self.owner = keys[10]
        self.raw = grant(keys[9], self.group, 1, self.owner)
        self.online = [True] * 3
        for i in range(3):
            (self.root / str(i)).mkdir()
        self.nodes = [(factory(i, self) if factory and i else CatchupMember(self.root / str(i), self.plan, self.fields, keys[i+4],
                                    public(keys[9]), create=True)) for i in range(3)]
        self.acks = [n.accept(self.raw) for n in self.nodes]
        self.cursor = Segment.genesis(self.group.config)
        self.base = None
        self.positions = [self.cursor] * 3
        self.scene = Scene()
        self.events = []
        self.failed = False
        self.records = []
        self.headers = []

    def rpc(self, i, op, data):
        if not self.online[i]:
            raise ConnectionError('offline')
        n = self.nodes[i]
        return {'vote': n.vote, 'control': n.control, 'discover': n.discover}[op](data)

    def vote(self, i, msg, snapshot):
        return self.rpc(i, 'vote', packet(self.owner, self.raw, self.acks,
                                          self.group.members[i], msg, snapshot))

    def peers(self):
        return [i for i in range(3) if self.online[i] and self.positions[i] == self.cursor]

    def snapshot(self):
        return dict(revision=self.revision, tick=self.scene.tick, items=self.scene.items,
                    budget=self.scene.budget, revoked=self.scene.revoked, failed=self.failed,
                    online=self.online, positions=[c.start for c in self.positions],
                    head=self.cursor.start, peers=self.peers(), events=self.events[:32],
                    digest=state_hash(self.base).hex() if self.base else None)

    def apply(self, data):
        if type(data) is not dict or data.get('revision') != self.revision:
            raise Refused('stale')
        op = data.get('op')
        i = data.get('node')
        peers = self.peers()
        if self.failed:
            raise Refused('halted')
        if op == 'toggle' and valid_index(i):
            self.online[i] = not self.online[i]
            event = dict(op=op, node=i, online=self.online[i])
        elif op == 'sync' and valid_index(i):
            if not self.online[i] or i in peers or len(peers) < 2:
                raise Refused('sources')
            event = self.guarded(self.sync, i)
        elif op == 'batch':
            intents = data.get('intents')
            if (not isinstance(intents, list) or not 1 <= len(intents) <= 3
                    or not all(type(pair) is list and len(pair) == 2 and all(map(valid_index, pair))
                               for pair in intents)
                    or len({a for a,_ in intents}) != len(intents)):
                raise Refused('invalid')
            if len(peers) < 2:
                raise Refused('quorum')
            if self.scene.tick >= 20:
                raise Refused('limit')
            event = self.guarded(self.commit, [a for a,_ in intents], intents[0][1],
                                 False, peers, dict(intents))
            event['intents'] = intents
        elif op == 'claim':
            actors = data.get('actors')
            target = data.get('item')
            revoke = data.get('revoke', False)
            if not (valid_index(target) and type(actors) is list and 1 <= len(actors) <= 3
                    and all(map(valid_index, actors)) and len(set(actors)) == len(actors)
                    and type(revoke) is bool and not (revoke and self.scene.revoked)):
                raise Refused('invalid')
            if len(peers) < 2:
                raise Refused('quorum')
            if self.scene.tick >= 20:
                raise Refused('limit')
            event = self.guarded(self.commit, actors, target, revoke, peers)
        else:
            raise Refused('invalid')
        self.revision = token_hex(16)
        self.events = [dict(event, tick=self.scene.tick), *self.events[:31]]

    def guarded(self, fn, *args):
        try:
            return fn(*args)
        except Exception:
            # A partial write may already exist. Never retry on this writer.
            self.failed = True
            self.revision = token_hex(16)
            raise

    def sync(self, i):
        old = self.positions[i].start
        cursor, done = catch_up(self.fields, self.owner, self.raw, self.acks, self.rpc, i, limit=1)
        self.check(i, cursor)
        if done != (cursor == self.cursor):
            raise RuntimeError('head mismatch')
        if done and self.nodes[i].replica.base != self.base:
            raise RuntimeError("recovered snapshot mismatch")
        self.positions[i] = cursor
        return dict(op='sync', node=i, start=old, end=cursor.start)

    def check(self, i, expected):
        replica = self.nodes[i].replica
        replica.reload()
        if replica.cursor != expected:
            raise RuntimeError('installation mismatch')

    def commit(self, actors, item, revoke, peers, choices=None):
        start = perf_counter()
        tick = self.scene.tick + 1
        cursor = self.cursor
        view = FrameProjection(self.plan, FrameGroup(self.fields, cursor), self.base,
                               state_hash(self.base) if self.base else None)
        w = SegmentWriter(view.group, self.keys[7], self.root/f'writer{tick}', self.vote, view)
        if w.recover(1, peers) != 0:
            raise RuntimeError('unexpected prefix')
        commands = [sign(self.group, self.keys[i], i, tick, tick, 'take', choices[i] if choices else item) for i in actors]
        if revoke:
            commands.append(sign(self.group, self.keys[3], 3, tick, tick, 'revoke', 1))
        w.propose(admit(commands), peers)
        state, results = w.propose(close(tick, commands), peers)
        header, base = w.seal(peers)
        following, expected = verifier(self.fields)(cursor, header)
        if expected != state_hash(base):
            raise RuntimeError('checkpoint mismatch')
        point = cbor([cursor.config, cursor.start, w.commit, base])
        evidence = []
        proofs = []
        for phase in ('archive', 'install'):
            proofs = [self.rpc(i, 'control', request(self.owner, self.raw, self.acks,
                      self.group.members[i], phase, point, proofs)) for i in peers]
            evidence.append(proofs)
            if receipts(self.group, self.raw, phase, point, proofs, 2) != {self.group.members[i] for i in peers}:
                raise RuntimeError('missing receipt')
        self.headers.append(header)
        for i in peers:
            self.check(i, following)
            if self.nodes[i].replica.base != base:
                raise RuntimeError("stored snapshot mismatch")
            self.positions[i] = following
        self.records.append(cbor([point, *evidence]))
        self.cursor, self.base, self.scene = following, base, state.inbox.scene
        return dict(op='claim', item=item, results=results, peers=peers, digest=expected.hex(),
                    ms=round((perf_counter()-start)*1000))

    def export(self):
        meta = cbor(['WRP-ROOM-1', self.plan, self.fields, public(self.keys[9]),
                     self.raw, self.acks, len(self.records)])
        return cbor([meta, self.records])
