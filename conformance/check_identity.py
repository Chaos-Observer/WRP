"""Generate I1 public vectors and check the same lagging-replica scenario on two hosts."""
import json
from pathlib import Path
import sqlite3
import sys
from tempfile import TemporaryDirectory
from contextlib import closing
from secrets import token_bytes

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from identity_log import Account, apply, cbor, device_proof, synchronize

VECTOR = Path(__file__).resolve().parents[1] / 'specs/v0.6/identity-1.json'
PERSON = 'wrp:principal:alice'


def public(k):
    return k.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)


def event(state, issuer, action, key):
    body = [state.principal, state.epoch+1, state.head, action, public(key)]
    sig = issuer.sign(b'WRP-I1-ISSUE\0' + cbor(body))
    proof = None if action == 'remove' else key.sign(b'WRP-I1-ACCEPT\0' + cbor(body))
    return cbor([body, sig, proof])


def make(fixed=False):
    def new(i):
        return Ed25519PrivateKey.from_private_bytes(bytes([i])*32) if fixed else Ed25519PrivateKey.generate()
    ctrl, recovery, a, b, rotated, restored, fresh = [new(i) for i in range(1,8)]
    anchor = Account.anchor(PERSON, public(ctrl), public(recovery))
    states, frames = [anchor], []
    for issuer, action, key in [(ctrl,'add',a), (ctrl,'add',b), (ctrl,'rotate',rotated),
                                (rotated,'remove',a), (recovery,'recover',restored),
                                (restored,'add',fresh)]:
        raw = event(states[-1], issuer, action, key)
        frames.append(raw)
        states.append(apply(states[-1], raw))
    assert states[2].devices == states[3].devices == {public(a), public(b)}
    assert states[4].devices == {public(b)} and not states[5].devices
    assert states[6].devices == {public(fresh)}
    vector = dict(generator='check_identity.py/1', principal=PERSON, controller=public(ctrl).hex(),
                  recovery=public(recovery).hex(), frames=[raw.hex() for raw in frames],
                  heads=[s.head.hex() for s in states])
    steps = []

    def step(target, batch, signer, result='ok', signed_at=None):
        state = states[target if signed_at is None else signed_at]
        nonce = token_bytes(32)
        signature = signer.sign(b'WRP-I1-DEVICE\0' + cbor([PERSON, state.epoch, state.head, nonce]))
        steps.append((dict(anchor=[PERSON,vector['controller'],vector['recovery']],
                           target=target, head=states[target].head.hex(), batch=[r.hex() for r in batch],
                           challenge=nonce.hex(), device=public(signer).hex(), proof=signature.hex()), result))

    step(2, frames[:2], a)
    step(4, [], a, 'stale')
    step(4, [frames[3]], a, 'history')
    step(4, [frames[2], event(states[3],ctrl,'remove',a)], b, 'signature')
    step(2, [], a, 'stale')
    step(4, frames[2:4], b)
    step(4, [], a, 'device')
    step(4, [], b, 'signature', signed_at=2)
    step(2, [], a, 'stale')
    step(4, [frames[2]], b, 'history')
    step(4, [], b)
    steps[-1][0]['head'] = states[2].head.hex()
    steps[-1] = (steps[-1][0], 'stale')
    step(5, [event(states[4],rotated,'recover',restored)], b, 'signature')
    step(5, [frames[4]], b, 'device')
    step(6, [event(states[5],restored,'add',a)], a, 'key reuse')
    step(6, [event(states[5],rotated,'add',fresh)], fresh, 'signature')
    step(6, [frames[5]], fresh)
    step(6, [], fresh)
    return vector, steps


def worker(path, req):
    name, ctrl, recovery = req['anchor']
    anchor = Account.anchor(name, bytes.fromhex(ctrl), bytes.fromhex(recovery))
    try:
        state = synchronize(path, anchor, list(map(bytes.fromhex, req['batch'])),
                            (req['target'],bytes.fromhex(req['head'])))
        device_proof(state, *(bytes.fromhex(req[k]) for k in ('challenge','device','proof')))
        return 'ok', state.head.hex()
    except ValueError as exc:
        return str(exc), None


def scenario(call):
    vector, steps = make()
    for i, (request, result) in enumerate(steps, 1):
        expected = (result, request['head'] if result == 'ok' else None)
        observed = tuple(call(request))
        assert observed == expected, (i, observed, expected)
    print(f"PASS: {len(steps)} I1 checks, epoch 6, head {vector['heads'][-1]}")


def local():
    fixed, _ = make(True)
    assert fixed == json.loads(VECTOR.read_text(encoding='utf8'))
    with TemporaryDirectory() as folder:
        path = Path(folder) / 'identity.db'
        scenario(lambda req: worker(path, req))
        # Restore a correctly signed old prefix. An independent latest head must block use.
        _, steps = make()
        other = Path(folder) / 'backup.db'
        assert worker(other,steps[0][0])[0] == 'ok'
        assert worker(other,steps[5][0])[0] == 'ok'
        with closing(sqlite3.connect(other)) as db, db:
            db.execute('DELETE FROM events WHERE epoch > 2')
        assert worker(other,steps[1][0])[0] == 'stale'
        assert worker(other,steps[5][0])[0] == 'ok'


if __name__ == '__main__':
    if sys.flags.optimize:
        raise RuntimeError('requires assertions')
    if sys.argv[1:] == ['--generate']:
        VECTOR.write_text(json.dumps(make(True)[0],indent=2)+'\n',encoding='utf8')
    elif sys.argv[1:] == ['--worker']:
        print(json.dumps(worker('replica.db',json.loads(sys.stdin.buffer.readline(65536)))))
    else:
        local()
