"""FS1-R2 archive gating, restart, surviving history and local repair."""
from contextlib import closing
from hashlib import sha256
from pathlib import Path
from tempfile import TemporaryDirectory
import json
import os
import sqlite3
import subprocess
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from check_frame_stream import simulate
from check_live_votes import key
from check_witness import rejects
from core_wire import cbor, decode
from frame_archive import FrameArchive, apply, page, request
from frame_retention import FrameRetention, RetainedFrameReplica
from frame_stream_wire import FrameGroup
from wrp.retention_gate import RetentionGate
from wrp.segments import Segment


def rows(replica, segment):
    with closing(sqlite3.connect(replica.path/(str(segment.start)+'.db'))) as db:
        return db.execute('SELECT pos,entry FROM history ORDER BY pos').fetchall()


def run(root):
    stores, live, secrets = [], {}, {}
    publications, seals, cuts = 0, 0, []
    deltas = []

    def factory(folder, plan, fields, secret, **options):
        if not stores:
            stores.extend(FrameArchive(root/f'archive{i}.db', plan, fields, create=True)
                          for i in range(2))
            rejects('duplicate archive', FrameRetention, [stores[0], stores[0]])
            rejects('duplicate archive', FrameRetention,
                    [stores[0], FrameArchive(root/'archive0.db', plan, fields)])
            os.link(root/'archive0.db', root/'alias.db')
            alias = FrameArchive(root/'alias.db', plan, fields)
            rejects('duplicate archive', FrameRetention, [stores[0], alias])
        replica = RetainedFrameReplica(folder, plan, fields, secret,
                                       retention=FrameRetention(stores), **options)
        live[str(folder)] = replica
        secrets[str(folder)] = secret
        return replica

    def publish(plan, fields, segment, certificate):
        nonlocal publications, seals
        publications += 1
        deltas.append(dict(start=segment.start, length=len(certificate),
                           sha256=sha256(certificate).hexdigest(),
                           sealed=decode(decode(certificate)[1][-1])[0] == 'seal'))
        sealed = decode(decode(certificate)[1][-1])[0] == 'seal'
        if not sealed:
            for store in stores:
                store.publish(segment, certificate)
            return
        seals += 1
        target = live[str(root/'0')]
        before = rows(target, segment)
        assert before
        # No archive has the complete seal, then only the first archive has it.
        header = target.group.header(certificate)
        rejects('archive durability', target.retention.confirm, segment, header)
        stores[0].publish(segment, certificate)
        with stores[0].transaction() as db:
            _, trial = stores[0]._record(db, segment)
        trial(decode(certificate)[1])
        body = trial.snapshot(trial)
        old = target.cursor
        rejects('archive durability', target.install, header, body)
        assert target.cursor == old and rows(target, segment) == before
        stores[1].publish(segment, certificate)
        assert len(target.retention.confirm(segment, header)) == 2
        assert not stores[1].publish(segment, certificate)
        with stores[1].transaction() as db:
            retained = db.execute('SELECT certificate,base FROM full_segments WHERE start=?',
                                  (segment.start,)).fetchone()
            db.execute('UPDATE full_segments SET certificate=? WHERE start=?',
                       (b'broken certificate', segment.start))
        rejects('archive durability', target.retention.confirm, segment, header)
        with stores[1].transaction() as db:
            db.execute('UPDATE full_segments SET certificate=?,base=? WHERE start=?',
                       (retained[0], (retained[1] or b'') + b'broken snapshot', segment.start))
        rejects('archive durability', target.retention.confirm, segment, header)
        with stores[1].transaction() as db:
            db.execute('UPDATE full_segments SET base=? WHERE start=?',
                       (retained[1], segment.start))
        assert len(target.retention.confirm(segment, header)) == 2
        if seals >= 2:
            # Keep the newest seal valid while an earlier segment disappears.
            with stores[1].transaction() as db:
                genesis = db.execute('SELECT * FROM full_segments WHERE start=0').fetchone()
                db.execute('DELETE FROM full_segments WHERE start=0')
            assert stores[1].certificate(segment) == certificate
            rejects('archive durability', target.install, header, body)
            assert target.cursor == old and rows(target, segment) == before
            with stores[1].transaction() as db:
                db.execute('INSERT INTO full_segments VALUES(?,?,?)', genesis)
            assert len(target.retention.confirm(segment, header)) == 2
        if seals <= 2:
            # Kill before catalog commit, then after commit but before pruning.
            mode = 83 if seals == 1 else 84
            payload = cbor([plan, fields, secrets[str(root/'0')].private_bytes_raw(),
                            header, body, mode])
            child = subprocess.run([sys.executable, '-B', str(Path(__file__).resolve()),
                                    'cut', str(root)], input=payload, timeout=20)
            assert child.returncode == mode, child.returncode
            target = factory(root/'0', plan, fields, secrets[str(root/'0')])
            assert rows(target, segment) == before
            assert target.cursor.start == (segment.start if mode == 83 else
                                            target.verify(segment, header)[0].start)
            cuts.append(mode)
        # Loss of a retained segment must also block a direct prune call after restart.
        if seals == 2:
            with stores[1].transaction() as db:
                record = db.execute('SELECT * FROM full_segments WHERE start=?',
                                    (segment.start,)).fetchone()
                db.execute('DELETE FROM full_segments WHERE start=?', (segment.start,))
            rejects('archive durability', target.prune)
            assert rows(target, segment) == before
            with stores[1].transaction() as db:
                db.execute('INSERT INTO full_segments VALUES(?,?,?)', record)
            # A valid latest row cannot compensate for a corrupt earlier certificate.
            with stores[1].transaction() as db:
                db.execute("UPDATE full_segments SET certificate=? WHERE start=0", (b'bad',))
            rejects('archive durability', target.prune)
            rejects('archive durability', target.install, header, body)
            assert rows(target, segment) == before
            with stores[1].transaction() as db:
                db.execute('UPDATE full_segments SET certificate=? WHERE start=0', (genesis[1],))
            # Verify data again after repair, with the local replica already in its successor.
            assert len(target.retention.confirm(segment, header)) == 2

    fixture = simulate(root, publish=publish, replica_factory=factory)
    assert publications == 11 and seals == 3 and cuts == [83,84]
    plan, fields = decode(bytes.fromhex(fixture['binding']))
    # Lose all sealed rows in the second archive after witness pruning.
    with stores[1].transaction() as db:
        db.execute('DELETE FROM full_segments')
    first_segment = stores[0].genesis
    first_proof = bytes.fromhex(fixture['seals'][0][0])
    rejects('archive durability', FrameRetention(stores).confirm, first_segment,
            FrameGroup(fields, first_segment).header(first_proof))
    # After all witnesses have pruned, one archive alone can rebuild the exact history.
    survivor = FrameArchive(root/'archive0.db', plan, fields)
    follower = FrameArchive(root/'restored.db', plan, fields, create=True)
    pages = 0
    while True:
        status = apply(follower, page(survivor, request(follower)))
        pages += 1
        if status != 'NEXT_SEGMENT':
            break
    assert pages == 4 and follower.read() == survivor.read()
    for _, replica in live.items():
        with closing(replica.archive.open()) as db:
            previous = db.execute('SELECT pos,config FROM chain WHERE pos<?',
                                  (replica.cursor.start,)).fetchall()
        for position, config in previous:
            assert not rows(replica, Segment(config, position))
    repaired = FrameRetention([survivor, follower])
    previous = survivor.genesis
    for certificate_hex, _ in fixture['seals']:
        certificate = bytes.fromhex(certificate_hex)
        assert follower.certificate(previous) == certificate
        header = FrameGroup(fields, previous).header(certificate)
        assert len(repaired.confirm(previous, header)) == 2
        for entry in decode(certificate)[1]:
            record = decode(entry)
            if record[0] == 'admit':
                for packet in record[1]:
                    assert follower.outcome(previous, packet) == survivor.outcome(previous, packet)
        previous, _ = survivor.verify(previous, header)
    print('PASS: FS1-R2 3 seals gated on 2 distinct archives, 11 publications')
    print('PASS: missing seal, duplicate file and hardlink, corrupt certificate/base, missing retained row refused')
    print('PASS: older history missing or corrupt blocks install, retry and prune despite valid latest seal')
    print('PASS: 2 process cuts, catalog restart, idempotent install, old history retained until safe')
    print('PASS: all witnesses pruned, 1 archive restores 4 segments, replacement reverified')
    assert follower.certificate(previous) == bytes.fromhex(fixture['active'])
    return dict(profile='FS1-R2', publications=publications, seals=seals, deltas=deltas,
                archives=2, required=2, cuts=cuts, restored_pages=pages,
                final=fixture['final'], scope='local files and processes')


def policy_checks():
    rejects('retention policy', RetentionGate, [('one', lambda _: True)], 1)
    rejects('retention policy', RetentionGate, [('one', lambda _: True)] * 2, True)
    rejects('duplicate archive', RetentionGate, [('one', lambda _: True)] * 2)
    def offline(_):
        raise TimeoutError('offline')
    gate = RetentionGate([('a', lambda p: p == 'seal'), ('b', lambda p: p == 'seal'),
                          ('c', offline)], 2)
    assert gate.confirm('seal') == ('a', 'b')
    rejects('archive durability', gate.confirm, 'old')
    rejects('archive durability', RetentionGate([('a', lambda _: 1),
            ('b', lambda _: True)]).confirm, 'seal')
    print('PASS: retention policy thresholds, identities, unavailable callback and strict confirmation')


def worker(root):
    plan, fields, seed, header, body, mode = decode(sys.stdin.buffer.read(65537))
    stores = [FrameArchive(root/f'archive{i}.db', plan, fields) for i in range(2)]
    target = RetainedFrameReplica(root/'0', plan, fields, key(seed),
                                  retention=FrameRetention(stores))
    if mode == 83:
        target.archive.advance = lambda *a, **k: os._exit(83)
    elif mode == 84:
        target.prune = lambda: os._exit(84)
    target.install(header, body)
    raise AssertionError('missing process cut')


if __name__ == '__main__':
    if not __debug__:
        raise RuntimeError('requires assertions')
    if sys.argv[1:2] == ['cut']:
        worker(Path(sys.argv[2]))
    else:
        policy_checks()
        with TemporaryDirectory() as folder:
            result = run(Path(folder))
        if len(sys.argv) == 2:
            with Path(sys.argv[1]).open('x', encoding='utf8') as f:
                json.dump(result, f, indent=2)
