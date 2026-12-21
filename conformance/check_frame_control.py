"""FS1-R7: interrupted install, takeover, term-specific receipts and gated cleanup."""
from contextlib import closing
from pathlib import Path
from tempfile import TemporaryDirectory
import os
import sqlite3
import subprocess
import sys

from check_live_votes import key, public, token_bytes, rejects
from core_wire import cbor, decode
from frame_control import ControlledMember, receipts, request
from frame_fence import grant, packet
from frame_stream_wire import FrameGroup, FrameProjection, binding
from ingress_wire import admit, close, sign
from segment_wire import SegmentWriter
from witness_wire import Group
from wrp.segments import Segment


def worker(folder, data, member_type=ControlledMember):
    plan, fields, seed, authority, create, op, raw = decode(data)
    folder.mkdir(exist_ok=True)
    node = member_type(folder, plan, fields, key(seed), authority, create=create)
    if op == 'status':
        with closing(sqlite3.connect((folder/'0.db').resolve().as_uri()+'?mode=ro', uri=True)) as db:
            count = db.execute('SELECT count(*) FROM history').fetchone()[0]
        return cbor([True, [node.replica.cursor.start, count, node.replica.base]])
    if op == 'cut':
        original = node.replica.install

        def crash(header, snapshot):
            original(header, snapshot)
            os._exit(97)

        node.replica.install = crash
        op = 'control'
    try:
        if op == 'discover':
            result = node.discover(raw)
        else:
            result = {'grant': node.accept, 'vote': node.vote, 'control': node.control}[op](raw)
    except ValueError as exc:
        return cbor([False, str(exc)])
    return cbor([True, result])


def scenario(root, remote=None, *, recover=None, member_type=ControlledMember):
    keys = [key(token_bytes(32)) for _ in range(12)]
    plan = [token_bytes(32), *map(public, keys[:4])]
    fields = [binding(plan), 'A', list(map(public, keys[4:7])), list(map(public, keys[7:9]))]
    authority, old, new = keys[9:]
    group = Group(fields)
    ids = range(3)
    fresh = set(ids)

    def rpc(i, op, raw=b''):
        data = cbor([plan, fields, keys[4+i].private_bytes_raw(), public(authority),
                     i in fresh, op, raw])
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
            return
        ok, result = decode(reply)
        if not ok:
            raise ValueError(result)
        return result

    def claim(term, holder):
        raw = grant(authority, group, term, holder)
        return raw, [rpc(i, 'grant', raw) for i in ids]

    first, acks = claim(1, old)
    cursor = Segment.genesis(group.config)
    g = FrameGroup(fields, cursor)

    def vote(i, raw, snapshot):
        return rpc(i, 'vote', packet(old, first, acks, group.members[i], raw, snapshot))

    writer = SegmentWriter(g, keys[7], root/'writer', vote, FrameProjection(plan, g))
    assert writer.recover(1, ids) == 0
    commands = [sign(group, keys[i], i, 1, 1, 'take', 0) for i in (0, 1)]
    writer.propose(admit(commands), ids)
    _, outcomes = writer.propose(close(1, commands), ids)
    assert sum(row[-1] == 'ACQUIRED' for row in outcomes) == 1
    header, snapshot = writer.seal(ids)
    point = cbor([cursor.config, cursor.start, writer.commit, snapshot])

    def send(i, phase, proof, cut=False):
        return rpc(i, 'cut' if cut else 'control',
                   request(owner, raw, replies, group.members[i], phase, point, proof))

    owner, raw, replies = old, first, acks
    saved = [send(i, 'archive', []) for i in ids]
    rejects('receipt count', send, 0, 'install', saved[:1])
    rejects('receipt member', send, 0, 'install', saved[:1]*2)
    previous = send(0, 'install', saved)
    send(1, 'install', saved, True)
    before = [rpc(i, 'status')[:2] for i in ids]
    assert before == [[2, 3], [2, 3], [0, 3]], before
    print('PASS: cut 97 after install before receipt, position and old log lengths', before, flush=True)
    second, new_acks = claim(2, new)
    for step, proof in [('archive', []), ('install', saved), ('prune', [previous])]:
        rejects('stale coordinator', send, 1, step, proof)
    if recover is not None:
        # The original signer and its local cache are not passed to the successor.
        del writer, point, snapshot, header, before
        point = recover(fields, public(authority), new, second, new_acks, rpc)
        snapshot = decode(point)[3]
    owner, raw, replies = new, second, new_acks
    rejects('receipt binding', send, 2, 'install', saved)
    archives = [send(i, 'archive', []) for i in ids]
    installs = [send(i, 'install', archives[:2]) for i in ids]
    rejects('receipt count', send, 1, 'prune', installs[:2])
    rejects('receipt binding', send, 1, 'prune', [previous, *installs[1:]])
    rejects('receipt binding', send, 1, 'prune', archives)
    assert [rpc(i, 'status')[:2] for i in ids] == [[2, 3]]*3
    retired = [send(i, 'prune', installs) for i in ids]
    receipts(group, second, 'prune', point, retired, 3)
    assert send(1, 'prune', installs) == retired[1]
    assert all(rpc(i, 'status') == [2, 0, snapshot] for i in ids)
    print('PASS: stale archive/install/prune, duplicate, missing, mixed-term and wrong-stage proofs rejected')
    print('PASS: 3 identical snapshots at 2, 3 logs empty after all installs, cleanup retry idempotent')


if __name__ == '__main__':
    if not __debug__:
        raise RuntimeError('requires assertions')
    if sys.argv[1:2] == ['worker']:
        sys.stdout.buffer.write(worker(Path(sys.argv[2]), sys.stdin.buffer.read(65537)))
    else:
        with TemporaryDirectory() as folder:
            scenario(Path(folder))
