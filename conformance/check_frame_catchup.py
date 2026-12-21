"""FS1-R10: interrupted three-seal catch-up and majority rotation."""
from pathlib import Path
from tempfile import TemporaryDirectory
import subprocess
import sys

from check_frame_control import worker
from check_live_votes import key, public, token_bytes, rejects
from core_wire import cbor, decode
from frame_control import request, receipts
from frame_fence import grant, packet
from frame_catchup import CatchupMember, catch_up, checked, read_request
from frame_stream_wire import FrameGroup, FrameProjection, binding
from ingress_wire import admit, close, sign
from segment_wire import SegmentWriter, verifier
from witness_wire import Group
from wrp.segments import Segment, state_hash


def scenario(root, remote=None, *, after=None, member_type=CatchupMember):
    keys = [key(token_bytes(32)) for _ in range(12)]
    plan = [token_bytes(32), *map(public, keys[:4])]
    fields = [binding(plan), 'A', list(map(public, keys[4:7])), list(map(public, keys[7:9]))]
    authority, owner, successor = keys[9:]
    group = Group(fields)
    fresh = set(range(3))
    raw = grant(authority, group, 1, owner)

    def rpc(i, op, message):
        data = cbor([plan, fields, keys[4+i].private_bytes_raw(), public(authority),
                     i in fresh, op, message])
        fresh.discard(i)
        if remote and i:
            reply = remote(i, data, op == 'cut')
        elif op == 'cut':
            child = subprocess.run([sys.executable, '-B', str(Path(__file__).resolve()),
                                    'worker', str(root/str(i))], input=data, timeout=25)
            assert child.returncode == 97
            reply = None
        else:
            reply = worker(root/str(i), data, member_type)
        if op == 'cut':
            assert reply is None
            raise ConnectionError('lost install receipt')
        ok, result = decode(reply)
        if not ok:
            raise ValueError(result)
        return result

    acks = [rpc(i, 'grant', raw) for i in [0, 1]]
    cursor, base = Segment.genesis(group.config), None
    expected = []

    def vote(i, msg, snapshot):
        return rpc(i, 'vote', packet(owner, raw, acks, group.members[i], msg, snapshot))

    for tick in range(1, 5):
        peers = [0, 1] if tick <= 3 else [1, 2]
        view = FrameProjection(plan, FrameGroup(fields, cursor), base, state_hash(base) if base else None)
        w = SegmentWriter(view.group, keys[7], root/f'writer{tick}', vote, view)
        assert w.recover(1, peers) == 0
        commands = [sign(group, keys[0], 0, tick, tick, 'take', 0)]
        w.propose(admit(commands), peers)
        _, outcomes = w.propose(close(tick, commands), peers)
        assert outcomes[0][-1] == ('ACQUIRED' if tick == 1 else 'TAKEN')
        header, base = w.seal(peers)
        point = cbor([cursor.config, cursor.start, w.commit, base])
        proofs = []
        for phase in ('archive', 'install'):
            proofs = [rpc(i, 'control', request(owner, raw, acks, group.members[i],
                                                 phase, point, proofs)) for i in peers]
            receipts(group, raw, phase, point, proofs, 2)
        cursor, _ = verifier(fields)(cursor, header)
        expected.append(cursor)
        if tick != 3:
            continue
        assert 2 in fresh
        owner = successor
        raw = grant(authority, group, 2, owner)
        acks = [rpc(i, 'grant', raw) for i in range(3)]
        args = fields, owner, raw, acks, rpc
        rejects('source disagreement', catch_up, *args, 0)
        nonce = token_bytes(32)
        reply = rpc(1, 'discover', read_request(owner, raw, acks, group.members[1], nonce, None))
        rejects('page binding', checked, reply, raw, group.members[1], token_bytes(32), None)
        try:
            catch_up(*args, 2, limit=1, install_op='cut')
        except ConnectionError as exc:
            assert str(exc) == 'lost install receipt'
        else:
            raise AssertionError('missing cut')
        assert rpc(2, 'status', b'')[0] == 2
        assert catch_up(*args, 2, limit=1) == (expected[1], False)
        assert catch_up(*args, 2, limit=1) == (cursor, True)
        assert catch_up(*args, 2) == (cursor, True)
        assert rpc(2, 'status', b'') == [6, 0, base]
        print('PASS: cut 97 at 2, resumed at 4 then 6, stale reply and source mismatch refused')
    assert catch_up(*args, 0) == (cursor, True)
    assert all(rpc(i, 'status', b'')[0::2] == [8, base] for i in range(3))
    if after:
        after(root, remote, plan, fields, keys, owner, raw, acks, expected, rpc, vote, base)
    print('PASS: members 1+2 committed fourth seal, all snapshots match at 8, no duplicate grant')


if __name__ == '__main__':
    if not __debug__:
        raise RuntimeError('requires assertions')
    if sys.argv[1:2] == ['worker']:
        sys.stdout.buffer.write(worker(Path(sys.argv[2]), sys.stdin.buffer.read(65537), CatchupMember))
    else:
        with TemporaryDirectory() as folder:
            scenario(Path(folder))
