"""Interactive Windows/Linux or local I1 + H1 conformance scenario."""
from contextlib import closing
import json
from pathlib import Path
from secrets import token_bytes
import sys
from tempfile import TemporaryDirectory

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from check_identity import event, public
from core_wire import ACTOR, CLIENT, DOMAIN, NOW, PROFILE, WORLD, cbor, context, pack, unpack
from craft_domain import RECIPE, initialize, storage, submit
from device_session import DEVICE, FEATURE, DeviceSession, challenge
from handshake import digest, finish, respond, start
from identity_log import Account, apply, synchronize

FEATURES = sorted([DEVICE, FEATURE, 'inventory'])
OFFER = dict(world=WORLD, config=digest(b'sample-config'), profiles=[PROFILE],
             features=FEATURES, required=FEATURES, max_frame=1024)
BODY = dict(actor=ACTOR, domain=DOMAIN, world=WORLD, action='Craft',
            operation='craft-01', recipe=RECIPE, epoch=1)


def endorse(state, device, nonce):
    data = cbor([state.principal, state.epoch, state.head, nonce])
    return cbor([state.epoch, state.head, public(device), device.sign(b'WRP-I1-DEVICE\0' + data)])


class Peer:
    def __init__(self, path, random=token_bytes):
        self.path, self.random = path, random
        self.session = self.pending = None
        initialize(path)

    def handle(self, request):
        task, *args = request
        try:
            if task == 'init':
                self.anchor = Account.anchor(ACTOR, *map(bytes.fromhex, args))
            elif task == 'sync':
                epoch, head, batch = args
                synchronize(self.path, self.anchor, list(map(bytes.fromhex, batch)),
                            (epoch, bytes.fromhex(head)))
            elif task == 'hello':
                self.session = self.pending = None
                h = bytes.fromhex(args[0])
                s = respond(h, OFFER, self.random(32), NOW)
                self.pending = h, s
                return s.hex()
            elif task == 'finish':
                pending, self.pending = self.pending, None
                if pending is None:
                    raise ValueError('order')
                self.session = DeviceSession.establish(self.path, self.anchor, *pending,
                                                       *map(bytes.fromhex, args), NOW)
            elif task == 'command':
                if self.session is None:
                    raise ValueError('order')
                return self.session.execute(self.path, *map(bytes.fromhex, args), lambda: NOW).hex()
            elif task == 'legacy':
                submit(self.path, bytes.fromhex(args[0]), lambda: NOW)
            elif task == 'audit':
                with closing(storage.connect(self.path)) as db:
                    return [db.execute('SELECT available FROM account').fetchone()[0]] + [
                        db.execute('SELECT count(*) FROM ' + table).fetchone()[0]
                        for table in ('decisions', 'events', 'outbox')]
            else:
                raise ValueError('unknown')
        except ValueError as exc:
            return str(exc)
        return 'ok'


def scenario(call, fixed=False):
    keys = [Ed25519PrivateKey.from_private_bytes(bytes([i])*32) if fixed
            else Ed25519PrivateKey.generate() for i in range(1, 6)]
    controller, recovery, first, second, replacement = keys
    state = Account.anchor(ACTOR, public(controller), public(recovery))
    trace = []

    def invoke(*args):
        result = call(list(args))
        trace.append([list(args), result])
        return result

    def expect(result, *args):
        actual = invoke(*args)
        assert actual == result, (args[0], actual, result)

    def change(action, key):
        nonlocal state
        raw = event(state, controller, action, key)
        state = apply(state, raw)
        expect('ok','sync',state.epoch,state.head.hex(),[raw.hex()])

    def open_session(key, result='ok'):
        nonce = bytes([len(trace)])*32 if fixed else token_bytes(32)
        hello = start(OFFER, nonce, NOW)
        selected = bytes.fromhex(invoke('hello',hello.hex()))
        last = finish(hello,selected,NOW)
        expect(result,'finish',last.hex(),endorse(state,key,challenge(last)).hex())
        return last

    def signed(last, key, body=BODY):
        ctx = context('Command','h1-'+digest(last).hex())
        raw = pack(ctx,body,CLIENT)
        return raw.hex(), endorse(state,key,challenge(last,raw)).hex()

    def accept(last, key):
        request = signed(last,key)
        reply = bytes.fromhex(invoke('command',*request))
        _, body = unpack(reply,'Receipt',NOW)
        assert body == dict(operation=BODY['operation'],correlation_id='h1-'+digest(last).hex(),
                            state='RESERVED',status='COMMITTED',position=1,
                            request_digest=digest(cbor(BODY)).hex())
        return request

    expect('ok','init',public(controller).hex(),public(recovery).hex())
    change('add',first)
    change('add',second)
    old = open_session(first)
    pending = signed(old,first)
    expect('device proof required','legacy',pending[0])
    expect('UNAUTHENTICATED','command',*signed(old,second))
    altered = signed(old,first,dict(BODY,operation='other'))
    expect('signature','command',altered[0],pending[1])
    change('remove',first)
    expect('history','command',*pending)
    expect([3,0,0,0],'audit')
    open_session(first,'device')
    live = open_session(second)
    request = accept(live,second)
    expect('REPLAY','command',*request)
    new = open_session(second)
    expect('UNAUTHENTICATED','command',*request)
    accept(new,second)
    next_session = open_session(second)
    in_flight = signed(next_session,second)
    removal = event(state,controller,'remove',second)
    target = apply(state,removal)
    expect('stale','sync',target.epoch,target.head.hex(),[])
    expect('stale','command',*in_flight)
    expect('ok','sync',target.epoch,target.head.hex(),[removal.hex()])
    state = target
    expect('history','command',*in_flight)
    change('add',replacement)
    accept(open_session(replacement),replacement)
    expect([0,1,1,1],'audit')
    return trace


def worker():
    peer = Peer(Path('device.db'))
    for line in sys.stdin.buffer:
        if len(line) > 16384:
            raise ValueError('lab message limit')
        print(json.dumps(peer.handle(json.loads(line))), flush=True)


if __name__ == '__main__':
    if sys.flags.optimize:
        raise RuntimeError('requires assertions')
    if sys.argv[1:] == ['--worker']:
        worker()
    else:
        vector = Path(__file__).resolve().parents[1] / 'specs/v0.6/device-session-1.json'
        with TemporaryDirectory() as folder:
            counter = iter(range(80,120))
            peer = Peer(Path(folder)/'fixed.db',lambda n: bytes([next(counter)])*n)
            data = dict(generator='check_device_session.py/1', steps=scenario(peer.handle,True))
            if sys.argv[1:] == ['--generate']:
                vector.write_text(json.dumps(data,indent=2)+'\n',encoding='utf8')
            else:
                assert data == json.loads(vector.read_text(encoding='utf8'))
                steps = scenario(Peer(Path(folder)/'fresh.db').handle)
                print(f'PASS: {len(steps)} I1/H1 exchanges, stale sessions blocked, one debit and one outbox')
                from device_race import run
                run()
