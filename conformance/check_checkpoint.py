"""IC1 two-database scenario. Only signed heads and I1 events cross the boundary."""
from contextlib import closing
import json
from pathlib import Path
from secrets import token_bytes
import sys
from tempfile import TemporaryDirectory
from time import monotonic_ns, sleep

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from check_device_session import BODY, OFFER, Peer, endorse
from check_identity import event, public
from core_wire import ACTOR, CLIENT, NOW, cbor, context, decode, pack, unpack
from craft_domain import storage
from device_session import challenge
from handshake import digest, finish, start
from identity_checkpoint import Checkpoints, PREFIX, WINDOW_NS, issue
from identity_log import Account, apply, synchronize


class Workshop:
    """Lab RPC facade. No direct sync, alternate submit or caller-supplied checkpoint key."""
    def __init__(self, path, clock=monotonic_ns, random=token_bytes):
        self.peer = Peer(path, random)
        self.clock, self.random = clock, random
        self.gate = self.command = None

    def handle(self, request):
        kind, *args = request
        try:
            if kind == 'configure' and self.gate is None:
                ctrl, recovery, pin = map(bytes.fromhex,args)
                self.peer.anchor = Account.anchor(ACTOR,ctrl,recovery)
                self.gate = Checkpoints(self.peer.path,self.peer.anchor,pin,
                                        clock=self.clock,random=self.random)
            elif kind == 'ask':
                self.command = None
                if args:
                    if self.peer.session is None:
                        return 'order'
                    raw, proof = map(bytes.fromhex,args)
                    if len(raw) > self.peer.session.limit or len(proof) > 256:
                        return 'size'
                    self.command = self.peer.session, raw, proof
                return self.gate.begin(None if not args else raw).hex()
            elif kind == 'answer':
                command, self.command = self.command, None
                signed, batch = args
                evidence = self.gate.accept(bytes.fromhex(signed),list(map(bytes.fromhex,batch)))
                if command is not None:
                    session, raw, proof = command
                    return session.execute(self.peer.path,raw,proof,lambda:NOW,checkpoint=evidence).hex()
            elif kind in ('hello','finish','audit'):
                if kind == 'hello':
                    self.command = self.gate.pending = None
                return self.peer.handle(request)
            else:
                return 'unsupported'
        except ValueError as exc:
            return str(exc)
        return 'ok'


def scenario(call, path, *, fixed=False, advance=None, edge=None, delayed=False):
    def key(n):
        return Ed25519PrivateKey.from_private_bytes(bytes([n])*32) if fixed else Ed25519PrivateKey.generate()

    ctrl, recovery, signer, a, b = map(key,range(1,6))
    anchor = state = Account.anchor(ACTOR,public(ctrl),public(recovery))
    trace = []

    def rpc(*args):
        result = call(list(args))
        trace.append([list(args),result])
        return result

    def update(action, device):
        nonlocal state
        raw = event(state,ctrl,action,device)
        state = apply(state,raw)
        synchronize(path,anchor,[raw],(state.epoch,state.head))
        return raw.hex()

    def ask(*args):
        request = bytes.fromhex(rpc('ask',*args))
        return issue(path,anchor,signer,request)

    def answer(signed, *events):
        return rpc('answer',signed.hex(),list(events))

    def command(device):
        nonce = bytes([len(trace)])*32 if fixed else token_bytes(32)
        h = start(OFFER,nonce,NOW)
        s = bytes.fromhex(rpc('hello',h.hex()))
        f = finish(h,s,NOW)
        assert rpc('finish',f.hex(),endorse(state,device,challenge(f)).hex()) == 'ok'
        raw = pack(context('Command','h1-'+digest(f).hex()),BODY,CLIENT)
        return raw.hex(),endorse(state,device,challenge(f,raw)).hex()

    assert rpc('configure',public(ctrl).hex(),public(recovery).hex(),public(signer).hex()) == 'ok'
    events = [update('add',a),update('add',b)]
    baseline = ask()
    assert answer(baseline,*events) == 'ok'
    cmd = command(a)
    assert rpc('command',*cmd) == 'unsupported'
    assert rpc('sync',2,state.head.hex(),[]) == 'unsupported'
    assert answer(baseline) == 'order'
    ask(*cmd)
    assert answer(b'') == 'unavailable'
    signed = ask(*cmd)
    assert answer(signed[:-1]+bytes([signed[-1]^1])) == 'signature'
    signed = ask(*cmd)
    body = decode(signed)[0]
    assert answer(cbor([body,ctrl.sign(PREFIX+cbor(body))])) == 'signature'
    ask(*cmd)
    assert answer(baseline) == 'scope'
    for index, other in [(0,bytes(32)),(1,'foreign'),(2,'foreign'),(4,None)]:
        body = decode(ask(*cmd))[0]
        body[0][index] = other
        assert answer(cbor([body,signer.sign(PREFIX+cbor(body))])) == 'scope'
    if delayed or (advance and not edge):
        withheld = ask(*cmd)
        if delayed:
            sleep(WINDOW_NS / 1_000_000_000 + 0.2)
        else:
            advance(WINDOW_NS)
        assert answer(withheld) == 'expired'
    assert rpc('audit') == [3,0,0,0]
    # The authority commits removal while a command is already waiting for its answer.
    query = bytes.fromhex(rpc('ask',*cmd))
    removed = update('remove',a)
    signed = issue(path,anchor,signer,query)
    assert answer(signed) == 'stale'
    assert answer(signed,removed) == 'order'
    # Simulate a trusted signer restored from an old snapshot, with a fresh challenge.
    body = decode(ask(*cmd))[0]
    body[1:] = decode(baseline)[0][1:]
    assert answer(cbor([body,signer.sign(PREFIX+cbor(body))])) == 'stale'
    assert answer(ask(*cmd),removed) == 'history'
    assert rpc('audit') == [3,0,0,0]
    if edge:
        cmd = command(b)
        signed = ask(*cmd)
        if edge == 'deadline':
            advance(WINDOW_NS)
            assert answer(signed) == 'expired'
            assert rpc('audit') == [3,0,0,0]
        else:
            update('remove', b)
            advance(WINDOW_NS-1)
            _, receipt = unpack(bytes.fromhex(answer(signed)), 'Receipt', NOW)
            assert receipt['state'] == 'RESERVED'
            assert rpc('audit') == [0,1,1,1]
        return trace
    for _ in range(2):
        cmd = command(b)
        reply = bytes.fromhex(answer(ask(*cmd)))
        _, receipt = unpack(reply,'Receipt',NOW)
        assert receipt == dict(correlation_id=decode(bytes.fromhex(cmd[0]))[0][6],
                               operation=BODY['operation'],state='RESERVED',status='COMMITTED',
                               position=1,request_digest=digest(cbor(BODY)).hex())
    assert rpc('audit') == [0,1,1,1]
    return trace


def boundary(root):
    for edge in ('deadline', 'in_flight'):
        path = root / (edge+'.db')
        samples = []
        workshop = Workshop(path,clock=lambda: samples.pop(0) if samples else 0)

        def advance(delta):
            # Force two distinct times at signature acceptance and the write transaction.
            samples.extend([0, delta])

        scenario(workshop.handle, root / (edge+'-authority.db'), advance=advance, edge=edge)
        assert not samples
        if edge == 'deadline':
            with closing(storage.connect(path)) as db:
                assert not db.execute("SELECT 1 FROM sqlite_master WHERE name='i1_consumed'").fetchone()


def worker():
    workshop = Workshop(Path('workshop.db'))
    for line in sys.stdin.buffer:
        if len(line) > 16384:
            raise ValueError('lab message limit')
        print(json.dumps(workshop.handle(json.loads(line))),flush=True)


if __name__ == '__main__':
    if sys.flags.optimize:
        raise RuntimeError('requires assertions')
    if sys.argv[1:] == ['--worker']:
        worker()
    else:
        vector = Path(__file__).resolve().parents[1] / 'specs/v0.6/identity-checkpoint-1.json'
        with TemporaryDirectory() as folder:
            root = Path(folder)
            counter = iter(range(100,200))
            ticks = [0]
            def advance(delta):
                ticks[0] += delta
            fixed = Workshop(root/'fixed.db',lambda:ticks[0],lambda n:bytes([next(counter)])*n)
            data = dict(generator='check_checkpoint.py/1',
                        steps=scenario(fixed.handle,root/'fixed-authority.db',fixed=True,advance=advance))
            if sys.argv[1:] == ['--generate']:
                vector.write_text(json.dumps(data,indent=2)+'\n',encoding='utf8')
            else:
                assert json.loads(vector.read_text(encoding='utf8')) == data
                trace = scenario(Workshop(root/'live.db').handle,root/'authority.db')
                boundary(root)
                print('PASS: IC1 two stores,',len(trace),'live steps, stale head, outage, deadlines, one debit')
