"""FS1-R9: discover a single newer archive, repair and take over an open frame."""
from pathlib import Path
from tempfile import TemporaryDirectory
import sys

from check_frame_control import worker
from check_live_votes import key, public, token_bytes, rejects
from core_wire import cbor, decode
from frame_control import request, receipts
from frame_fence import grant, packet
from frame_lineage import LineageMember, compare, query
from frame_stream_wire import FrameGroup, FrameProjection, binding
from ingress_wire import admit, close, sign
from segment_wire import SegmentWriter, verifier
from witness_wire import Group
from wrp.segments import Segment, state_hash


def scenario(root, remote=None, *, exhaust=False):
    keys = [key(token_bytes(32)) for _ in range(12)]
    plan = [token_bytes(32), *map(public, keys[:4])]
    fields = [binding(plan), 'A', list(map(public, keys[4:7])), list(map(public, keys[7:9]))]
    authority, old, new = keys[9:]
    group = Group(fields)
    peers = range(3)
    fresh = set(peers)

    def rpc(i, op, envelope):
        data = cbor([plan, fields, keys[4+i].private_bytes_raw(), public(authority),
                     i in fresh, op, envelope])
        reply = remote(i, data, False) if remote and i else worker(root/str(i), data, LineageMember)
        fresh.discard(i)
        ok, result = decode(reply)
        if not ok:
            raise ValueError(result)
        return result

    def claim(term, owner):
        raw = grant(authority, group, term, owner)
        return owner, raw, [rpc(i, 'grant', raw) for i in peers]

    def observe():
        nonce = token_bytes(32)
        reports = [rpc(i, 'discover', query(owner, raw, acks, group.members[i], nonce))
                   for i in peers]
        args = fields, public(authority), raw, nonce
        decision = compare(*args, reports)
        assert decision == compare(*args, reports[::-1])
        rejects('report member', compare, *args, reports[:1]*2)
        rejects('report binding', compare, fields, public(authority), raw, token_bytes(32), reports)
        return decision

    def call(i, phase, point, proofs):
        return rpc(i, 'control', request(owner, raw, acks, group.members[i], phase, point, proofs))

    def complete(point):
        saved = [call(i, 'archive', point, []) for i in peers]
        installed = [call(i, 'install', point, saved) for i in peers]
        retired = [call(i, 'prune', point, installed) for i in peers]
        receipts(group, raw, 'prune', point, retired, 3)

    def writer(cursor, base, term, name):
        def vote(i, message, snapshot):
            return rpc(i, 'vote', packet(owner, raw, acks, group.members[i], message, snapshot))
        view = FrameProjection(plan, FrameGroup(fields, cursor), base, state_hash(base) if base else None)
        return SegmentWriter(view.group, keys[6+term], root/name, vote, view)

    def seal(cursor, w):
        header, snapshot = w.seal(peers)
        following, _ = verifier(fields)(cursor, header)
        return following, cbor([cursor.config, cursor.start, w.commit, snapshot])

    owner, raw, acks = claim(1, old)
    genesis = Segment.genesis(group.config)
    empty = observe()
    assert empty.latest == genesis and empty.checkpoint is None and empty.repair is None
    cursor, base = genesis, None
    for tick in (1, 2):
        w = writer(cursor, base, 1, f'writer{tick}')
        assert w.recover(1, peers) == 0
        actions = [sign(group, keys[0], 0, tick, tick, 'take', tick-1 if exhaust else 0)]
        w.propose(admit(actions), peers)
        w.propose(close(tick, actions), peers)
        following, point = seal(cursor, w)
        if tick == 1:
            complete(point)
            cursor, base = following, decode(point)[3]
    call(2, 'archive', point, [])
    expected = decode(point)[3]
    del w, point
    owner, raw, acks = claim(2, new)
    pending = observe()
    assert pending.floor == cursor and pending.latest == following
    assert pending.copies == 1 and pending.checkpoint is None and pending.repair
    print('PASS: only one copy at 4, two at 2, no downgrade, repair only')
    call(1, 'archive', pending.repair, [])
    ready = observe()
    assert ready.floor == ready.latest == following and ready.copies == 2
    assert ready.checkpoint == pending.repair and ready.repair is None
    complete(ready.checkpoint)
    assert all(rpc(i, 'status', b'') == [4, 0, expected] for i in peers)
    print('PASS: two matching tips at 4, new receipts and three identical installed snapshots')
    active = writer(following, expected, 1, 'active')
    assert active.recover(1, peers) == 0
    commands = [sign(group, keys[i], i, 3, 3, 'take', 2) for i in (0, 1)]
    active.propose(admit(commands), [0, 1])
    del active
    owner, raw, acks = claim(3, old)
    observed = observe()
    restored = writer(observed.latest, decode(observed.checkpoint)[3], 2, 'restored')
    assert restored.recover(2, [1, 2]) == 1
    state, results = restored.propose(close(3, commands), [1, 2])
    assert state.inbox.scene.budget == 0
    expected_results = ['EXHAUSTED', 'EXHAUSTED'] if exhaust else ['ACQUIRED', 'TAKEN']
    assert sorted(row[-1] for row in results) == expected_results, results
    assert sum(i >= 0 for i in state.inbox.scene.items) == 2
    print('PASS: W1 open tail recovered by rotated majority', expected_results)


if __name__ == '__main__':
    if not __debug__:
        raise RuntimeError('requires assertions')
    if sys.argv[1:2] == ['worker']:
        sys.stdout.buffer.write(worker(Path(sys.argv[2]), sys.stdin.buffer.read(65537), LineageMember))
    else:
        with TemporaryDirectory() as folder:
            scenario(Path(folder), exhaust=True)
        with TemporaryDirectory() as folder:
            scenario(Path(folder))
