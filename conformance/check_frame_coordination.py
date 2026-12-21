"""Drive real signed FS1 actions and cut recovery between durable commits."""
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
import os
from pathlib import Path
import sqlite3
import subprocess
import sys
from tempfile import TemporaryDirectory

from check_live_votes import key, public, token_bytes, rejects
from core_wire import cbor, decode
from frame_archive import FrameArchive
from frame_coordination import FrameCoordinator, CoordinatedReplica
from frame_retention import FrameRetention
from frame_stream_wire import FrameGroup, FrameProjection, binding
from ingress_wire import admit, close, sign
from segment_wire import SegmentWriter
from witness_wire import Group
from wrp.segments import state_hash


def setup(root, plan, fields, members, create=False):
    stores = [FrameArchive(root/f'a{i}.db', plan, fields, create=create) for i in range(2)]
    replicas = []
    retention = FrameRetention(stores)
    for i, member in enumerate(members):
        folder = root/str(i)
        folder.mkdir(exist_ok=True)
        replicas.append(CoordinatedReplica(folder, plan, fields, member,
                                            retention=retention, create=create))
    return FrameCoordinator(root/'handoff.db', stores, replicas, create=create)


def child(root):
    plan, fields, seeds, mode, cert, body = decode(sys.stdin.buffer.read())
    c = setup(root, plan, fields, list(map(key, seeds)))
    target, method = {91: (c.archives[0], 'publish'), 92: (c.replicas[0], 'install_only'),
                      93: (c.replicas[0], 'prune'), 94: (c.replicas[2], 'prune')}[mode]
    original = getattr(target, method)

    def cut(*args):
        result = original(*args)
        if mode not in (93, 94) or not getattr(target, 'defer_cleanup', False):
            os._exit(mode)
        return result

    setattr(target, method, cut)
    c.submit(c.journal.status()[0], cert, body)
    raise AssertionError('missing cut')


def lengths(root, cursor):
    counts = []
    for i in range(3):
        path = root/str(i)/f'{cursor.start}.db'
        with closing(sqlite3.connect(path.as_uri()+'?mode=ro', uri=True)) as db:
            counts.append(db.execute('SELECT count(*) FROM history').fetchone()[0])
    return counts


def scenario(root):
    keys = [key(token_bytes(32)) for _ in range(9)]
    plan = [token_bytes(32), *map(public, keys[:4])]
    members = keys[4:7]
    fields = [binding(plan), 'A', list(map(public, members)), list(map(public, keys[7:]))]
    group = Group(fields)
    c = setup(root, plan, fields, members, True)
    first = None
    for tick, mode in enumerate([91, 92, 93, 94, None], 1):
        cursor, pending = c.journal.status()
        assert not pending
        base = c.replicas[0].base
        view = FrameProjection(plan, FrameGroup(fields, cursor), base,
                               state_hash(base) if base else None)
        writer = SegmentWriter(view.group, keys[7], root/f'writer{tick}', c.vote, view)
        peers = [0, 1, 2]
        assert writer.recover(1, peers) == 0
        packets = [sign(group, keys[i], i, tick, tick, 'take', 0) for i in range(2)]
        writer.propose(admit(packets), peers)
        if tick == 5:
            successor = FrameProjection(plan, FrameGroup(fields, cursor), base, state_hash(base))
            takeover = SegmentWriter(successor.group, keys[8], root/'takeover', c.vote, successor)
            assert takeover.recover(2, peers) == 1
            rejects('stale', writer.propose, close(tick, packets), peers)
            assert writer.state == 'FENCED'
            writer = takeover
        writer.propose(close(tick, packets), peers)
        header, body = writer.seal(peers)
        cert = writer.commit
        following, _ = c.replicas[0].verify(cursor, header)
        if first is None:
            first = cursor, cert, body
            rejects('snapshot digest', c.submit, cursor, cert, body+b'x')
            t, entries, proof = decode(cert)
            rejects('quorum', c.submit, cursor, cbor([t, entries, proof[:1]]), body)
            assert c.journal.status() == (cursor, False)
        if mode:
            data = cbor([plan, fields, [k.private_bytes_raw() for k in members], mode, cert, body])
            r = subprocess.run([sys.executable, '-B', str(Path(__file__).resolve()), str(root)],
                               input=data, timeout=25)
            assert r.returncode == mode, r.returncode
            c = setup(root, plan, fields, members)
            assert c.journal.status() == (cursor, True)
            rejects('handoff pending', c.vote, 0, b'', None)
            rejects('handoff conflict', c.submit, cursor, cert, body+b'x')
            counts = lengths(root, cursor)
            installed = sum(r.cursor == following for r in c.replicas)
            assert installed == {91: 0, 92: 1, 93: 3, 94: 3}[mode]
            assert counts == {93: [0, 3, 3], 94: [0, 0, 0]}.get(mode, [3, 3, 3]), counts
            if mode == 92:
                with c.archives[1].transaction() as db:
                    original = db.execute('SELECT certificate FROM full_segments WHERE start=0').fetchone()[0]
                    db.execute('UPDATE full_segments SET certificate=? WHERE start=0', (b'bad',))
                rejects('archive durability', c.recover)
                assert c.journal.status() == (cursor, True) and lengths(root, cursor) == counts
                with c.archives[1].transaction() as db:
                    db.execute('UPDATE full_segments SET certificate=? WHERE start=0', (original,))
            print('cut', mode, 'installed', installed, 'old log lengths', counts)
            assert c.recover() == following
        else:
            other = setup(root, plan, fields, members)
            with ThreadPoolExecutor(2) as pool:
                jobs = [pool.submit(actor.submit, cursor, cert, body) for actor in (c, other)]
                assert all(job.result() == following for job in jobs)
        assert c.submit(cursor, cert, body) == c.recover() == following
        assert lengths(root, cursor) == [0, 0, 0]
        assert c.journal.status() == (following, False)
        c = setup(root, plan, fields, members)
        assert all(r.cursor == following and r.base == body for r in c.replicas)
        assert all(a.certificate(cursor) == cert for a in c.archives)
    rejects('stale handoff', c.submit, *first)
    print('PASS: FS1-R3 five seals, four process cuts, pending votes blocked, repair and restart')
    print('PASS: concurrent retries converge, stale submission, minority proof and wrong snapshot refused')


if __name__ == '__main__':
    if not __debug__:
        raise RuntimeError('requires assertions')
    if len(sys.argv) == 2:
        child(Path(sys.argv[1]))
    else:
        with TemporaryDirectory() as folder:
            scenario(Path(folder))
