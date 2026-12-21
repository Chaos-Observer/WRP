"""R11 interrupted retirement and retained archive replay on three members."""
from contextlib import closing
from pathlib import Path
from tempfile import TemporaryDirectory
import os
import sqlite3
import subprocess
import sys

from check_frame_catchup import scenario as catchup
from check_frame_control import worker
from check_live_votes import public, rejects, token_bytes
from core_wire import cbor, decode
from frame_catchup import checked, read_request, ref
from frame_control import receipts, request
from frame_retire import RetirementMember
from frame_stream_wire import FrameGroup, FrameProjection
from ingress_wire import admit, close, sign
from segment_wire import SegmentWriter
from witness_wire import Group
from wrp.segments import Segment, state_hash


class CutMember(RetirementMember):
    def _clear(self, cursor, history):
        super()._clear(cursor, history)
        os._exit(97)


def handle(folder, data):
    plan, fields, seed, authority, create, op, raw = decode(data)
    if op == 'counts':
        counts = []
        for pos in (0, 2, 4, 6, 8):
            with closing(sqlite3.connect((folder/f'{pos}.db').resolve().as_uri()+'?mode=ro', uri=True)) as db:
                counts.append(db.execute('SELECT count(*) FROM history').fetchone()[0])
        return cbor([True, counts])
    if op == 'retire-cut':
        return worker(folder, cbor([plan, fields, seed, authority, create, 'control', raw]), CutMember)
    return worker(folder, data, RetirementMember)


def retire(root, remote, plan, fields, keys, owner, raw, acks, steps, rpc, vote, base):
    group = Group(fields)
    genesis = Segment.genesis(group.config)
    peers = range(3)
    view = FrameProjection(plan, FrameGroup(fields, steps[-1]), base, state_hash(base))
    writer = SegmentWriter(view.group, keys[7], root/'open', vote, view)
    assert writer.recover(1, peers) == 0
    commands = [sign(group, keys[0], 0, 5, 5, 'take', 1)]
    writer.propose(admit(commands), peers)

    def probe(i, op='counts', message=b''):
        data = cbor([plan, fields, keys[4+i].private_bytes_raw(), public(keys[9]), False, op, message])
        if remote and i:
            response = remote(i, data, op == 'retire-cut')
        elif op == 'retire-cut':
            child = subprocess.run([sys.executable, '-B', str(Path(__file__).resolve()),
                                    'worker', str(root/str(i))], input=data, timeout=20)
            assert child.returncode == 97
            response = None
        else:
            response = handle(root/str(i), data)
        if op == 'retire-cut':
            assert response is None
            return
        return decode(response)[1]

    def issue(i, phase, point, proofs):
        return request(owner, raw, acks, group.members[i], phase, point, proofs)

    def call(i, phase, point, proofs):
        return rpc(i, 'control', issue(i, phase, point, proofs))

    point = cbor([ref(genesis), ref(steps[2]), token_bytes(32)])
    invalid = cbor([ref(genesis), [steps[-1].config, 10], token_bytes(32)])
    rejects('range bounds', call, 0, 'confirm-range', invalid, [])
    proofs = [call(i, 'confirm-range', point, []) for i in peers]
    rejects('receipt count', call, 1, 'retire-range', point, proofs[:2])
    rejects('receipt member', call, 1, 'retire-range', point, [proofs[0]]*3)
    altered = cbor([ref(genesis), ref(steps[3]), token_bytes(32)])
    rejects('receipt binding', call, 1, 'retire-range', altered, proofs)
    before = [probe(i) for i in peers]
    assert before == [[3,3,3,0,1], [3,3,3,3,1], [0,0,0,3,1]], before
    probe(1, 'retire-cut', issue(1, 'retire-range', point, proofs))
    assert probe(1) == [0,3,3,3,1]
    print('PASS: member 1 cut after first commit, 0 3 3 3 1', flush=True)
    answers = [call(i, 'retire-range', point, proofs) for i in peers]
    receipts(group, raw, 'retire-range', point, answers, 3)
    assert call(1, 'retire-range', point, proofs) == answers[1]
    after = [probe(i) for i in peers]
    assert after == [[0,0,0,0,1], [0,0,0,3,1], [0,0,0,3,1]], after
    for i in peers:
        nonce = token_bytes(32)
        msg = read_request(owner, raw, acks, group.members[i], nonce, ref(genesis))
        page = checked(rpc(i, 'discover', msg), raw, group.members[i], nonce, ref(genesis))
        receipts(group, raw, 'archive', page[0], [page[1]], 1)
    state, outcomes = writer.propose(close(5, commands), peers)
    assert outcomes == [[0,5,'ACQUIRED']] and state.inbox.scene.budget == 0
    print('PASS: 18 historical rows retired, later rows unchanged, first archive readable')
    print('PASS: open frame committed once, missing/duplicate/wrong range proofs refused')


def scenario(root, remote=None):
    catchup(root, remote, after=retire, member_type=RetirementMember)


if __name__ == '__main__':
    if not __debug__:
        raise RuntimeError('requires assertions')
    if sys.argv[1:2] == ['worker']:
        sys.stdout.buffer.write(handle(Path(sys.argv[2]), sys.stdin.buffer.read(65537)))
    else:
        with TemporaryDirectory() as folder:
            scenario(Path(folder))
