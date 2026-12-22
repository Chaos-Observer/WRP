"""H1 signed vectors plus a Node initiator and a Python IPv6 mTLS responder."""
import asyncio
import json
from pathlib import Path
from secrets import token_bytes
import subprocess
import sys
from tempfile import TemporaryDirectory
from time import time_ns

from check_orbit_peer import credentials
from core_wire import CLIENT, pack, NOW, WORLD, PROFILE, cbor, decode, signing_input
from handshake import (ROUTES, NegotiationError, confirm, digest, finish, frame,
                       negotiate, respond, start)
from peer_tls import authorize

VECTOR = Path(__file__).resolve().parents[1] / 'specs/v0.6/handshake-1.json'
ALPN = 'wrp-h1-test/1'
A = dict(world=WORLD, config=digest(b'sample-config'), profiles=[PROFILE, 'test-alt'],
         features=['history', 'inventory', 'optional'], required=['inventory'], max_frame=65536)
B = dict(A, profiles=['test-alt', PROFILE], features=['history', 'inventory'],
         required=['history'], max_frame=8192)
NONCE_A, NONCE_B = bytes(range(64, 96)), bytes(range(96, 128))


def vector():
    h = start(A, NONCE_A, NOW)
    s = respond(h, B, NONCE_B, NOW)
    f = finish(h, s, NOW)
    choice = confirm(h, s, f, NOW)
    assert choice.wire() == dict(profile=PROFILE, features=['history', 'inventory'], max_frame=8192)
    frames = []
    for raw in [h, s, f]:
        ctx, body, sig = decode(raw)
        key = ROUTES[ctx[2]][3].public_key()
        frames.append(dict(context=ctx, body_cbor_hex=cbor(body).hex(),
                           body_sha256_hex=digest(cbor(body)).hex(),
                           signing_input_hex=signing_input(ctx, body).hex(),
                           public_key_hex=key.public_bytes_raw().hex(),
                           signature_hex=sig.hex(), frame_hex=raw.hex()))
    def offer(obj):
        return dict(obj, config=obj['config'].hex())
    return dict(generator='check_handshake.py/1', now=NOW, initiator=offer(A), responder=offer(B),
                nonce_a=NONCE_A.hex(), nonce_b=NONCE_B.hex(), choice=choice.wire(), frames=frames)


def reject(code, func, *args):
    try:
        func(*args)
    except NegotiationError as err:
        assert str(err) == code, err
    else:
        raise AssertionError(f'{func.__name__} accepted {code}')


def negative():
    for change in [dict(unknown=True), dict(max_frame=True), dict(max_frame=65537),
                   dict(max_frame=1023), dict(config=b'x'), dict(profiles=['a']*2),
                   dict(features=['inventory', 'history']), dict(required=['absent']),
                   dict(profiles=[]), dict(profiles=['a']*17), dict(world='')]:
        reject('MALFORMED', negotiate, A, dict(B, **change))
    for change in [dict(config=bytes(32)), dict(world='wrp:world:other')]:
        reject('STALE_VERSION', negotiate, A, dict(B, **change))
    for change in [dict(profiles=['other']), dict(features=['history']),
                   dict(features=['history', 'new'], required=['new'])]:
        reject('UNSUPPORTED', negotiate, A, dict(B, **change))
    reject('UNSUPPORTED', negotiate, dict(A, required=['optional']), B)
    assert negotiate(A, dict(B, profiles=['test-alt'], max_frame=1024)).profile == 'test-alt'
    h, s, f = [bytes.fromhex(row['frame_hex']) for row in vector()['frames']]
    auth = 'UNAUTHENTICATED'
    for i in range(3):
        trio = [h, s, f]
        raw = trio[i]
        trio[i] = raw[:-1] + bytes([raw[-1] ^ 1])
        reject(auth, confirm, *trio, NOW)
    reject(auth, confirm, h, s, f, NOW+60000)
    reject(auth, confirm, h, s, f, NOW-1)
    reject(auth, respond, h, B, NONCE_A, NOW)
    reject(auth, finish, start(A, token_bytes(32), NOW), s, NOW)
    reject(auth, confirm, h, respond(h, B, token_bytes(32), NOW), f, NOW)
    reject(auth, confirm, h, f, s, NOW)
    reject('MALFORMED', respond, h+b'X', B, NONCE_B, NOW)
    _, selected, _ = decode(s)
    for overrides in [dict(profile='test-alt'), dict(max_frame=65536), dict(features=[])]:
        wrong = dict(selected, choice=dict(selected['choice'], **overrides))
        reject('UNSUPPORTED', finish, h, frame('Select', NONCE_B.hex(), wrong, NOW), NOW)
    for i in (3, 4, 5):
        ctx, body, _ = decode(h)
        ctx[i] = 'wrong'
        reject(auth, respond, pack(ctx, body, CLIENT), B, NONCE_B, NOW)


def now():
    return time_ns() // 1000000


async def receive(reader, limit=65536):
    n = int.from_bytes(await reader.readexactly(4), 'big')
    if not 1 <= n <= min(limit, 65536):
        raise ValueError('frame size')
    return await reader.readexactly(n)


async def exchange(folder):
    (tls, server_pin), (_, client_pin), _ = credentials(folder, protocol=ALPN, keep_client_key=True)
    completed = asyncio.get_running_loop().create_future()

    async def serve(reader, writer):
        try:
            authorize(writer, client_pin, ALPN)
            hello = await receive(reader)
            selected = respond(hello, B, token_bytes(32), now())
            writer.write(len(selected).to_bytes(4, 'big') + selected)
            await writer.drain()
            last = await receive(reader)
            choice = confirm(hello, selected, last, now())
            completed.set_result(choice.wire())
        except Exception as exc:
            completed.set_exception(exc)
        finally:
            writer.close()
            await writer.wait_closed()

    async with await asyncio.start_server(serve, '::1', 0, ssl=tls, ssl_handshake_timeout=5) as server:
        port = server.sockets[0].getsockname()[1]
        child = await asyncio.create_subprocess_exec('node', str(Path(__file__).resolve().parent / 'node' / 'check_handshake.mjs'),
                                                     str(folder), str(port), server_pin)
        try:
            status = await asyncio.wait_for(child.wait(), 12)
            if completed.done() or status == 0:
                assert await asyncio.wait_for(completed, 3) == negotiate(A, B).wire()
            assert status == 0
        finally:
            if child.returncode is None:
                child.kill()
                await child.wait()


if __name__ == '__main__':
    if sys.argv[1:] == ['--generate']:
        VECTOR.write_text(json.dumps(vector(), indent=2)+'\n', encoding='utf8')
    else:
        if sys.flags.optimize:
            raise RuntimeError("requires assertions")
        assert vector() == json.loads(VECTOR.read_text(encoding='utf8'))
        negative()
        if sys.argv[1:] == ['--vectors']:
            subprocess.run(['node', str(Path(__file__).resolve().parent / 'node' / 'check_handshake.mjs')], check=True, timeout=10)
            print('PASS: H1 policy and signed vectors in Python and Node.js')
            sys.exit(0)
        with TemporaryDirectory() as folder:
            asyncio.run(exchange(Path(folder)))
        print('PASS: H1 signed transcript, policy and Node/Python IPv6 mutual TLS 1.3')
