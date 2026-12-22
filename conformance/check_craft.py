"""Cross-process Craft exchange and crash recovery at the local authority."""
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from hashlib import sha256
import json
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
from threading import Barrier

from core_wire import (CLIENT, SERVER, NOW, ACTOR, DOMAIN, WORLD, cbor, context,
                       decode, pack, signing_input, unpack)
from craft_domain import RECIPE, connect, initialize, lookup, resolve, submit

HERE = Path(__file__).resolve().parent
SPECS = HERE.parent / 'specs' / 'v0.6'
GOLD = SPECS / 'craft-exchange-1.json'
NODE = ['node', str(HERE / 'node' / 'check_wire.mjs')]
OP = 'craft-01'
BODY = dict(actor=ACTOR, domain=DOMAIN, world=WORLD, action='Craft',
            operation=OP, recipe=RECIPE, epoch=1)
CTX = context('Command','msg-craft')
FRAME = pack(CTX, BODY, CLIENT)


def now():
    return NOW


def fixture():
    result = dict(operation=OP, correlation_id=CTX[6], position=1, state='RESERVED',
                  status='COMMITTED', request_digest=sha256(cbor(BODY)).hexdigest())
    frames = []
    for ctx, body, key in [(CTX, BODY, CLIENT),
                           (context('Receipt','reply-'+CTX[6]), result, SERVER)]:
        signed = signing_input(ctx, body)
        frames.append(dict(context=ctx, body=body, body_cbor_hex=cbor(body).hex(),
                           body_sha256_hex=sha256(cbor(body)).hexdigest(),
                           public_key_hex=key.public_key().public_bytes_raw().hex(),
                           signing_input_hex=signed.hex(), signature_hex=key.sign(signed).hex(),
                           frame_hex=pack(ctx, body, key).hex()))
    return dict(vector_id='craft-exchange-1', profile_revision='0.6-test', generator=1,
                warning='Public fixture keys only. Never use for real assets.', frames=frames)


def rejects(fn, *args):
    try:
        fn(*args)
    except ValueError:
        return
    raise AssertionError('unexpected acceptance')


def wire():
    gold = json.loads(GOLD.read_text('utf8'))
    assert fixture() == gold
    for f in gold['frames']:
        raw = bytes.fromhex(f['frame_hex'])
        kind = f['context'][2]
        assert unpack(raw, kind, NOW) == (f['context'], f['body'])
        for i in range(len(raw)):
            rejects(unpack, raw[:i], kind, NOW)
        for i in range(len(raw)):
            mutated = raw[:i] + bytes([raw[i]^1]) + raw[i+1:]
            rejects(unpack, mutated, kind, NOW)
    cases = json.loads((SPECS/'core-decoding.json').read_text('utf8'))
    for data in cases['reject'].values():
        rejects(decode, bytes.fromhex(data))
    for data in cases['accept']:
        decode(bytes.fromhex(data))
    for good, bad in [('a'*16384,'a'*16385), ([0]*4096,[0]*4097), (bytes(65533),bytes(65534))]:
        assert decode(cbor(good)) == good
        rejects(decode,cbor(bad))
    subprocess.run(NODE,check=True)
    print('PASS: shared decode fixtures, frame limits, truncations and single-bit changes')


def audit(path):
    with closing(connect(path)) as db:
        assert db.execute('PRAGMA integrity_check').fetchone() == ('ok',)
        assert not db.execute('PRAGMA foreign_key_check').fetchall()
        available, = db.execute("SELECT available FROM account").fetchone()
        states = dict(db.execute('SELECT op,state FROM decisions'))
        panels = {row[0] for row in db.execute('SELECT op FROM panels')}
        assert panels == {op for op,s in states.items() if s == 'COMPLETED'}
        assert available + 3*(len(panels)+list(states.values()).count('RESERVED')) == 3
        assert not db.execute('SELECT seq FROM events EXCEPT SELECT seq FROM outbox').fetchall()
        expected = len(states)+sum(s in ('COMPLETED','CANCELLED','REVOKED') for s in states.values())
        assert db.execute('SELECT count(*) FROM events').fetchone()[0] == expected
        for op,state in states.items():
            assert lookup(path,op)[0] == state


def response(path, frame=FRAME):
    return unpack(submit(path,frame,now),'Receipt',NOW)[1]


def exchange(path):
    initialize(path)
    for changes in [dict(world='other'),dict(actor='other'),dict(domain='other'),
                    dict(epoch=True),dict(epoch=2**63),dict(required='unknown')]:
        rejects(submit,path,pack(CTX,BODY|changes,CLIENT),now)
    for index, value in [(0,False),(1,'legacy'),(3,'other'),(5,'other')]:
        ctx = CTX.copy()
        ctx[index] = value
        rejects(submit,path,pack(ctx,BODY,CLIENT),now)
    rejects(submit,path,FRAME,iter([NOW,NOW+60000]).__next__)
    assert lookup(path,OP) == ('UNKNOWN',0)
    reply = submit(path, FRAME, now)
    assert reply.hex() == fixture()['frames'][1]['frame_hex']
    fresh = bytes.fromhex(subprocess.check_output(NODE+['send'],text=True))
    assert fresh != FRAME
    retry = submit(path,fresh,now)
    subprocess.run(NODE+['receive'],input=retry.hex(),text=True,check=True)
    assert response(path,pack(CTX,BODY|dict(recipe='other'),CLIENT))['state'] == 'ID_CONFLICT'
    denied = pack(CTX,BODY|dict(operation='craft-02'),CLIENT)
    assert response(path,denied)['state'] == 'INSUFFICIENT_QUANTITY'
    with closing(connect(path)) as db:
        db.execute('UPDATE account SET epoch=2')
    assert resolve(path,OP) == 'REVOKED'
    assert response(path,denied)['state'] == 'INSUFFICIENT_QUANTITY'
    assert response(path,pack(CTX,BODY|dict(operation='craft-03'),CLIENT))['state'] == 'DENIED'
    assert submit(path,FRAME,now) == reply
    assert lookup(path,OP)[0] == 'REVOKED'
    audit(path)
    with closing(connect(path)) as db:
        db.execute('UPDATE account SET can_read=0')
    rejects(submit,path,FRAME,now)
    rejects(lookup,path,OP)
    print('PASS: Node -> Python SQLite -> Node retry, original decision, revocation and read denial')


def crashes(root):
    for cut in ['debit','reserve_event','reserved','created','refund','terminal_event','settled']:
        path = root/cut
        initialize(path)
        start = cut in ('debit','reserve_event','reserved')
        if not start:
            submit(path,FRAME,now)
        child = subprocess.run([sys.executable,__file__,'cut',str(path),cut],timeout=20)
        assert child.returncode == 79, (cut,child.returncode)
        audit(path)
        before = 'UNKNOWN' if cut in ('debit','reserve_event') else (
            'COMPLETED' if cut == 'settled' else 'RESERVED')
        assert lookup(path,OP)[0] == before
        assert response(path)['state'] == 'RESERVED'
        final = 'CANCELLED' if cut == 'refund' else 'COMPLETED'
        assert resolve(path,OP,cancel=cut=='refund') == final
        assert resolve(path,OP,cancel=cut!='refund') == final
        assert lookup(path,OP) == (final,2)
        audit(path)
    print('PASS: 7 abrupt exits, original decisions, atomic product/refund and outbox')


def race(path):
    initialize(path)
    def together(left,right):
        barrier = Barrier(2,timeout=10)
        def run(fn):
            barrier.wait()
            return fn()
        with ThreadPoolExecutor(2) as pool:
            return list(pool.map(run,[left,right]))
    second = pack(CTX,BODY|dict(operation='craft-02'),CLIENT)
    a,b = together(lambda: response(path),lambda: response(path,second))
    assert {a['state'],b['state']} == {'RESERVED','INSUFFICIENT_QUANTITY'}
    winner = next(r['operation'] for r in (a,b) if r['state']=='RESERVED')
    outcome = together(lambda: resolve(path,winner),lambda: resolve(path,winner,cancel=True))
    assert outcome[0] == outcome[1] in ('COMPLETED','CANCELLED')
    audit(path)
    print('PASS: two connections competing for inventory, completion racing cancellation')


if __name__ == '__main__':
    if not __debug__:
        raise RuntimeError('tests require enabled assertions')
    if len(sys.argv) == 4 and sys.argv[1] == 'cut':
        path, cut = sys.argv[2:]
        submit(path,FRAME,now,cut)
        resolve(path,OP,cancel=cut=='refund',cut=cut)
        raise AssertionError('cut missed')
    wire()
    with TemporaryDirectory() as folder:
        root = Path(folder)
        exchange(root/'exchange')
        crashes(root)
        race(root/'race')
