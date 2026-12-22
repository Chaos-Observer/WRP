"""FS1-R1 archive-before-install, hard exits, exact results and IPv6 catch-up."""
import asyncio
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from tempfile import TemporaryDirectory
import json
import os
import subprocess
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from check_frame_stream import simulate
from check_orbit_peer import credentials, refused
from check_witness import rejects
from core_wire import cbor, decode
from frame_archive import ALPN, FrameArchive, apply, page, pull, request, serve
from frame_cursor import FrameCursor
from wrp.segments import Segment


def packets(certificate):
    for entry in decode(certificate)[1]:
        record = decode(entry)
        if record[0] == 'admit':
            yield from record[1]


def crash(path, plan, fields, segment, proof):
    encoded = cbor([plan, fields, segment.config, segment.start, proof])
    child = subprocess.run([sys.executable, '-B', str(Path(__file__).resolve()), 'cut', str(path)],
                           input=encoded, timeout=20)
    assert child.returncode == 82


def exercise(root):
    path = root/'source.db'
    log = []
    cuts = 0

    def publish(plan, fields, segment, proof):
        nonlocal cuts
        src = FrameArchive(path, plan, fields, create=not log)
        if decode(decode(proof)[1][-1])[0] == 'seal':
            before = src.read()
            crash(path, plan, fields, segment, proof)
            src = FrameArchive(path, plan, fields)
            assert src.read() == before and src.certificate(segment) == log[-1][1]
            with src.transaction() as db:
                assert db.execute('SELECT count(*) FROM full_segments').fetchone() == (cuts,)
            cuts += 1
        assert src.publish(segment, proof)
        # Reopen after commit with no caller acknowledgment, then retry exactly.
        src = FrameArchive(path, plan, fields)
        assert not src.publish(segment,proof)
        if src.read()[0] != segment:
            rejects('archive conflict', src.publish, segment, log[-1][1])
        assert src.certificate(segment) == proof
        log.append((segment, proof))
        if len(log) == 1:
            for packet in packets(proof):
                assert src.outcome(segment, packet) == 'ADMITTED'

    fixture = simulate(root, publish=publish)
    plan, fields = decode(bytes.fromhex(fixture['binding']))
    assert cuts == 3 and len(log) == 11
    print('PASS: archive committed before witness pruning, 3 archive hard cuts, 11 publications')
    source = FrameArchive(path, plan, fields, floor=log[-1][0])
    rejects('retention mode', FrameCursor, path, plan, fields)
    by_segment = dict(log)
    assert len(by_segment) == 4
    expected = {
        (0,1):'ACQUIRED', (1,1):'TAKEN', (2,1):'TAKEN',
        (1,2):'DENIED', (2,2):'ACQUIRED', (3,1):'REVOKED',
        (1,3):'DENIED', (0,4):'HIT', (2,3):'HIT', (0,3):'EXHAUSTED',
        (1,4):'DENIED', (2,4):'INACTIVE'}
    def audit(store):
        seen = {}
        for segment, proof in by_segment.items():
            assert store.certificate(segment) == proof
            for packet in packets(proof):
                key = tuple(decode(packet)[0][1][:2])
                seen[key] = store.outcome(segment, packet)
        assert seen == expected
        rejects('missing packet', store.outcome, log[0][0], next(packets(log[-1][1])))
    audit(source)

    # Start at every signed prefix and at each boundary. Never skip a seal.
    replica = FrameCursor(root/'matrix.db', plan, fields, create=True)
    total = 0
    pages = []
    for segment, proof in log:
        cursor = request(replica)
        response = page(source, cursor)
        _, _, suffix, _ = decode(response)
        assert suffix == decode(by_segment[segment])[1][replica.read()[2]:]
        pages.append(response.hex())
        total += len(response)
        assert replica.advance(segment, proof)
    assert source.read() == replica.read()
    assert apply(replica, page(source, request(replica))) == 'UNCHANGED'
    print('PASS: 11 signed positions, suffix responses',total,'bytes, 12 exact historical results')

    other = FrameCursor(root/'race.db', plan, fields, create=True)
    query = request(other)
    response = page(source, query)
    req, term, tail, proof = decode(response)
    before = other.read()
    rejects('cursor', apply, other, cbor([req,term,tail[1:],proof]))
    rejects('quorum', apply, other, cbor([req,term,tail,proof[:1]]))
    rejects('base changed', apply, other, cbor([b'old',term,tail,proof]))
    for index, value, reason in [(0,'old','request'),(1,bytes(32),'unknown segment'),
                                 (2,False,'segment'),(3,True,'request'),(4,1,'request'),
                                 (5,bytes(32),'prefix')]:
        parts = decode(query)
        parts[index] = value
        rejects(reason,page,source,cbor(parts))
    assert before == other.read()
    assert other.advance(*log[0])
    rejects('base changed', apply, other, response)
    response = page(source, request(other))
    assert len(decode(response)[2]) == 2

    stale_before = other.read()
    base = tuple(decode(log[0][1])[1])
    with refused(ValueError):
        other.advance(log[0][0], log[1][1], expected_cursor=(2, base))
    assert other.read() == stale_before

    def race(_):
        try:
            return apply(other,response)
        except ValueError as exc:
            assert str(exc) in ('base changed','stale segment')
            return 'RETRY'
    with ThreadPoolExecutor(5) as pool:
        assert sorted(pool.map(race,range(5))) == ['NEXT_SEGMENT'] + ['RETRY']*4
    assert other.read()[0] == log[3][0]

    async def transport():
        server_pair, client_pair, guest_pair = credentials(root, protocol=ALPN)
        server, pin = server_pair
        client, allowed = client_pair
        guest, _ = guest_pair
        target = root/'subscriber.db'
        dst = FrameArchive(target, plan, fields, create=True)
        async def handler(r,w):
            await serve(r, w, source, allowed)
        async with await asyncio.start_server(handler,'::1',0,ssl=server) as service:
            port = service.sockets[0].getsockname()[1]
            async def sync(ctx=client, expected_pin=pin):
                return await pull('::1',port,ctx,'writer.test',expected_pin,dst)
            with refused(EOFError, OSError):
                await sync(guest)
            with refused(ValueError):
                await sync(client,'0'*64)
            assert dst.read() == before
            assert await sync() == 'NEXT_SEGMENT'
            saved = dst.read()
            second = saved[0]
            assert second == log[3][0]
            with source.transaction() as db:
                old = db.execute('SELECT * FROM full_segments WHERE start=?',(second.start,)).fetchone()
                db.execute('DELETE FROM full_segments WHERE start=?',(second.start,))
            rejects('history required', source.certificate, second)
            with refused(EOFError, OSError):
                await sync()
            assert dst.read() == saved
            with source.transaction() as db:
                db.execute('INSERT INTO full_segments VALUES(?,?,?)', (old[0],old[1],old[2]+b'x'))
            rejects('snapshot digest',source.certificate,second)
            with refused(EOFError, OSError):
                await sync()
            assert dst.read() == saved
            with source.transaction() as db:
                db.execute('UPDATE full_segments SET base=? WHERE start=?',(old[2],second.start))
            # A present but damaged vote must not pass even with the original snapshot.
            term, entries, votes = decode(old[1])
            votes[0][2] = bytes(64)
            with source.transaction() as db:
                db.execute('UPDATE full_segments SET certificate=? WHERE start=?',
                           (cbor([term,entries,votes]),second.start))
            rejects('signature',source.certificate,second)
            with refused(EOFError, OSError):
                await sync()
            assert dst.read() == saved
            with source.transaction() as db:
                db.execute('UPDATE full_segments SET certificate=? WHERE start=?',(old[1],second.start))
            # Reopen the subscriber between pulls; each response covers just one segment.
            for expected_status in ('NEXT_SEGMENT','NEXT_SEGMENT','ADVANCED','UNCHANGED'):
                dst = FrameArchive(target, plan, fields, floor=second)
                assert await sync() == expected_status
            assert source.read() == dst.read()
            audit(dst)
        print('PASS: IPv6 loopback mTLS 1.3, guest and pin refusal, gap, corrupt base, restart, convergence')
    asyncio.run(asyncio.wait_for(transport(),45))
    return dict(**fixture, publications=[raw.hex() for _,raw in log], pages=pages)


if __name__ == '__main__':
    if not __debug__:
        raise RuntimeError('requires assertions')
    if sys.argv[1:2] == ['cut']:
        plan, fields, config, start, proof = decode(sys.stdin.buffer.read(65537))
        store = FrameArchive(Path(sys.argv[2]), plan, fields)
        store.advance(Segment(config,start),proof,before_commit=lambda: os._exit(82))
        raise AssertionError('missing hard cut')
    with TemporaryDirectory() as tmp:
        evidence = exercise(Path(tmp))
        out = Path(sys.argv[1]) if len(sys.argv)==2 else Path(tmp)/'evidence.json'
        with out.open('x', encoding='utf8') as f:
            json.dump(evidence,f,indent=2)
        for script in ('audit_frame_stream.mjs','audit_frame_archive.mjs'):
            subprocess.run(['node',str(Path(__file__).resolve().parents[1] / 'node' / script),str(out),evidence['origin']],
                           timeout=15,check=True)
