"""F2-R1 suffix catch-up, term-only change and an unavailable majority on IPv6 TLS."""
import asyncio
import json
import subprocess
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
import sqlite3
from tempfile import TemporaryDirectory

import sys
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from check_ingress import scenario, setup
from check_live_votes import Coordinator, Group, rejects, cbor, decode
from check_orbit_peer import credentials, refused
from ingress_wire import admit, close, process, receipt, replay, sign
from subscription_wire import ALPN, Feed, serve, pull
from wrp.witness import require


def matrix(root):
    data = scenario(root)
    plan, fields = decode(bytes.fromhex(data['binding']))
    group = Group(fields)
    feed = Feed(plan, group)
    trace = [bytes.fromhex(c) for c in data['commits']]
    total = sent = full = 0
    vectors = []
    for start, old in enumerate([b''] + trace):
        for end in range(start, len(trace)):
            store = feed.open(root/f'cache-{start}-{end}', create=True)
            if old:
                assert store.advance(old)
            page = feed.page(feed.cursor(store.read()), trace[end])
            vectors.append([start, end, page.hex()])
            assert feed.apply(store, page)
            assert store.read() == trace[end]
            sent += len(page)
            full += len(trace[end])
            total += 1
    assert total == 55 and sent < full
    vector = root/'suffixes.json'
    vector.write_text(json.dumps(dict(binding=data['binding'], commits=data['commits'],
                                      pages=vectors)), encoding='utf8')
    subprocess.run(['node', str(Path(__file__).resolve().parents[1] / 'node' / 'audit_subscription.mjs'),
                    str(vector), data['root']], timeout=20, check=True)
    print('PASS: F2-R1', total, 'forward pairs, response bytes', sent, 'vs full', full)

    path = root/'reader.db'
    store = feed.open(path, create=True)
    store.advance(trace[6])
    request = feed.cursor(store.read())
    next_term = feed.page(request, trace[7])
    assert decode(next_term)[2] == []
    assert feed.apply(store, next_term)
    assert decode(feed.cursor(trace[6]))[-1] == decode(feed.cursor(trace[7]))[-1]
    rejects('base changed', feed.apply, store, next_term)
    rejects('stale term', store.advance, trace[6])
    rejects('source behind', feed.page, feed.cursor(trace[7]), trace[6])
    assert not feed.apply(store, feed.page(feed.cursor(trace[7]), trace[7]))
    request = feed.cursor(trace[7])
    req, term, suffix, proof = decode(feed.page(request, trace[9]))
    for bad in [suffix[1:], suffix[::-1], suffix + suffix]:
        rejects('cursor', feed.apply, store, cbor([req, term, bad, proof]))
    rejects('quorum', feed.apply, store, cbor([req, term, suffix, proof[:1]]))
    rejects('member', feed.apply, store, cbor([req, term, suffix, proof[:1]*2]))
    for i, bad, reason in [(0,'wrp-f2-subscription/2','profile'), (1,bytes(32),'profile'),
                           (2,True,'position'), (3,False,'position'), (4,bytes(32),'history changed')]:
        parts = decode(request)
        parts[i] = bad
        rejects(reason, feed.page, cbor(parts), trace[9])
    assert feed.open(path).read() == trace[7]
    handles = [feed.open(path) for _ in range(6)]
    with ThreadPoolExecutor(6) as pool:
        changed = list(pool.map(lambda s: s.advance(trace[9]), handles))
    assert sum(changed) == 1 and store.read() == trace[9]
    rejects('history changed', store.advance, trace[8])
    with sqlite3.connect(path) as db:
        db.execute('UPDATE subscription SET certificate=?', (b'bad',))
    db.close()
    with refused(ValueError):
        feed.open(path)
    print('PASS: F2-R1 empty suffix, stale and damaged cache, invalid proofs, 6 competing consumers')


async def live(root):
    for i in range(3):
        (root/str(i)).mkdir()
    def invoke(i, mode, value=None):
        return process(root/str(i), cbor([mode, value]))

    keys, plan, group = setup([invoke(i, 'new') for i in range(3)])
    for i in range(3):
        assert invoke(i, 'bind', cbor([plan, decode(group.fields)])) == group.config
    def call(i, request):
        ok, reply = decode(invoke(i, 'vote', request))
        require(ok, reply)
        return reply
    def leader(index):
        return Coordinator(group, keys[4+index], root/f'writer{index}', call,
                           lambda h: replay(plan, group, h))

    source = leader(0)
    source.recover(1, [0,1])
    feed = Feed(plan, group)
    path = root/'viewer.db'
    viewer = feed.open(path, create=True)
    take = sign(group, keys[0], 0, 1, 1, 'take', 0)
    enemy = sign(group, keys[1], 1, 1, 1, 'take', 0)
    (server, pin), (client, allowed), (guest, _) = credentials(root, protocol=ALPN)

    def current():
        require(source.state == 'ACTIVE', 'unavailable')
        return source.commit
    async def accept(r, w):
        await serve(r, w, feed, current, allowed)
    async with await asyncio.start_server(accept, '::1', 0, ssl=server) as service:
        port = service.sockets[0].getsockname()[1]
        async def sync(tls=client):
            return await pull('::1', port, tls, 'writer.test', pin, feed, viewer)
        with refused(EOFError, OSError):
            await sync(guest)
        assert not viewer.read()
        assert await sync() and not await sync()
        source.propose(admit([take]), [0,1])
        assert await sync()
        saved = viewer.read()
        assert receipt(plan, group, saved, take) == 'ADMITTED'
        rejects('quorum', source.propose, admit([enemy]), [0])
        assert source.state == 'FENCED'
        with refused(EOFError, OSError):
            await sync()
        assert viewer.read() == saved
        # The second majority does not contain witness 0's unconfirmed tail.
        source = leader(1)
        assert source.recover(2, [1,2]) == 1
        viewer = feed.open(path)
        assert await sync() and decode(viewer.read())[1] == decode(saved)[1]
        assert decode(viewer.read())[0] == 2
        source.propose(admit([enemy]), [1,2])
        source.propose(close(1, [take,enemy]), [1,2])
        viewer = feed.open(path)
        assert await sync() and not await sync()
        assert receipt(plan, group, viewer.read(), take) == 'ACQUIRED'
        assert receipt(plan, group, viewer.read(), enemy) == 'TAKEN'
        assert viewer.read() == source.commit
    print('PASS: F2-R1 IPv6 loopback mTLS 1.3, guest refused, minority fenced, term-only resume, 2-entry gap')


if __name__ == '__main__':
    if not __debug__:
        raise RuntimeError('requires assertions')
    with TemporaryDirectory() as tmp:
        matrix(Path(tmp))
    with TemporaryDirectory() as tmp:
        asyncio.run(asyncio.wait_for(live(Path(tmp)), 30))
