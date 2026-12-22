"""H1 to durable Craft over IPv6 mTLS, with deliberate loss of the first receipt."""
import asyncio
from contextlib import closing
import json
from pathlib import Path
from secrets import token_bytes
import sys
from tempfile import TemporaryDirectory

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from check_craft import BODY, OP, SPECS, audit
from check_handshake import A, B, ALPN, NONCE_A, NONCE_B, now, receive
from check_orbit_peer import credentials
from core_wire import CLIENT, NOW, PROFILE, context, pack, unpack
from craft_domain import connect, initialize, lookup, resolve
from craft_session import CraftSession, FEATURE
from handshake import NegotiationError, finish, respond, start
from peer_tls import authorize

FEATURES = [FEATURE, 'inventory']
OFFER = dict(B, profiles=[PROFILE], features=FEATURES, required=FEATURES, max_frame=1024)
VECTOR = SPECS / 'craft-session-1.json'


def fixture(path):
    initialize(path)
    hello = start(dict(OFFER, max_frame=2048), NONCE_A, NOW)
    selected = respond(hello, OFFER, NONCE_B, NOW)
    last = finish(hello, selected, NOW)
    session = CraftSession.establish(hello, selected, last, NOW)
    command = pack(context('Command', session.message_id), BODY, CLIENT)
    receipt = session.execute(path, command, lambda: NOW)
    return dict(generator='check_craft_session.py/1', profile=PROFILE, features=FEATURES,
                message_id=session.message_id, max_frame=session.max_frame,
                frames_hex=[raw.hex() for raw in (hello, selected, last, command, receipt)])


async def limits():
    for offer in [A, dict(OFFER, profiles=['test-alt']), dict(OFFER, features=[FEATURE], required=[])]:
        h = start(offer, NONCE_A, NOW)
        s = respond(h, offer, NONCE_B, NOW)
        try:
            CraftSession.establish(h, s, finish(h, s, NOW), NOW)
        except NegotiationError as exc:
            assert str(exc) == 'UNSUPPORTED'
        else:
            raise AssertionError('unexpected profile or features accepted')
    for size in [0, 1024, 1025]:
        reader = asyncio.StreamReader()
        reader.feed_data(size.to_bytes(4, 'big') + bytes(size))
        try:
            value = await receive(reader, 1024)
        except ValueError:
            assert size != 1024
        else:
            assert size == len(value) == 1024


async def run(folder):
    await limits()
    path = folder / 'workshop.db'
    initialize(path)
    (tls, server_pin), (_, client_pin), _ = credentials(folder, protocol=ALPN, keep_client_key=True)
    expected = ['drop', 'old', 'retry', 'conflict', 'denied']
    modes = iter(expected)
    outcomes = asyncio.Queue()
    ids = set()

    async def handle(reader, writer):
        authorize(writer, client_pin, ALPN)
        mode = next(modes)
        hello = await receive(reader)
        selected = respond(hello, OFFER, token_bytes(32), now())
        writer.write(len(selected).to_bytes(4, 'big') + selected)
        await writer.drain()
        last = await receive(reader)
        session = CraftSession.establish(hello, selected, last, now())
        assert session.message_id not in ids
        ids.add(session.message_id)
        raw = await receive(reader, session.max_frame)
        try:
            reply = session.execute(path, raw, now)
        except ValueError as exc:
            assert (mode, str(exc)) in [('old','UNAUTHENTICATED'), ('denied','denied')]
            return mode
        _, body = unpack(reply, 'Receipt', now())
        if mode == 'drop':
            assert body['position'] == 1 and lookup(path, OP) == ('RESERVED', 1)
            return mode
        assert mode in ('retry', 'conflict')
        if mode == 'conflict':
            with closing(connect(path)) as db:
                db.execute('UPDATE account SET can_read=0')
        writer.write(len(reply).to_bytes(4, 'big') + reply)
        await writer.drain()
        return mode

    async def serve(reader, writer):
        try:
            outcomes.put_nowait(await asyncio.wait_for(handle(reader, writer), 6))
        except Exception as exc:
            outcomes.put_nowait(exc)
        finally:
            writer.close()
            await writer.wait_closed()

    async with await asyncio.start_server(serve, '::1', 0, ssl=tls, ssl_handshake_timeout=5) as server:
        port = server.sockets[0].getsockname()[1]
        child = await asyncio.create_subprocess_exec('node', str(Path(__file__).resolve().parents[1] / 'node' / 'check_craft_session.mjs'),
                                                     str(folder), str(port), server_pin)
        try:
            status = await asyncio.wait_for(child.wait(), 20)
            observed = []
            while not outcomes.empty():
                item = outcomes.get_nowait()
                if isinstance(item, Exception):
                    raise item
                observed.append(item)
            assert status == 0 and observed == expected, observed
        finally:
            if child.returncode is None:
                child.kill()
                await child.wait()

    with closing(connect(path)) as db:
        assert db.execute('SELECT available FROM account').fetchone() == (0,)
        assert db.execute('SELECT op,state FROM decisions').fetchall() == [(OP, 'RESERVED')]
        assert db.execute('SELECT seq,state FROM events').fetchall() == [(1, 'RESERVED')]
        assert db.execute('SELECT * FROM outbox').fetchall() == [(1,)]
        db.execute('UPDATE account SET can_read=1')
    audit(path)
    resolve(path, OP)
    assert lookup(path, OP) == ('COMPLETED', 2)
    audit(path)
    print('PASS: five H1 sessions, lost receipt, stale command refused, retry at 1, conflict, read revoked, one panel')


if __name__ == '__main__':
    if sys.flags.optimize:
        raise RuntimeError('requires assertions')
    with TemporaryDirectory() as directory:
        root = Path(directory)
        vector = fixture(root / 'fixture.db')
        if sys.argv[1:] == ['--generate']:
            VECTOR.write_text(json.dumps(vector, indent=2)+'\n', encoding='utf8')
        else:
            assert vector == json.loads(VECTOR.read_text(encoding='utf8'))
            asyncio.run(run(root))
