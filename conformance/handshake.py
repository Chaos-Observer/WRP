"""H1 test adapters. Both signing keys are deliberately public fixtures."""
from hashlib import sha256
from pathlib import Path
import sys

from cryptography.exceptions import InvalidSignature

from core_wire import ACTOR, CLIENT, DOMAIN, SERVER, cbor, decode, pack, signing_input
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from wrp.negotiation import NegotiationError, negotiate, validate

BOOT = 'wrp-hello-v0.6-test-1'
ROUTES = {
    'Hello': (ACTOR, 'alice-key-1', DOMAIN, CLIENT),
    'Select': (DOMAIN, 'domain-key-1', ACTOR, SERVER),
    'Finish': (ACTOR, 'alice-key-1', DOMAIN, CLIENT),
}


def digest(raw):
    return sha256(raw).digest()


def require(ok, code='MALFORMED'):
    if not ok:
        raise NegotiationError(code)


def frame(kind, msg, body, now):
    sender, key_id, audience, key = ROUTES[kind]
    ctx = [0, BOOT, kind, sender, key_id, audience, msg, now, now + 60000]
    return pack(ctx, body, key)


def read(raw, kind, now):
    try:
        env = decode(raw)
    except ValueError as exc:
        raise NegotiationError('MALFORMED') from exc
    require(type(env) is list and len(env) == 3)
    ctx, body, sig = env
    require(type(ctx) is list and len(ctx) == 9 and type(ctx[0]) is int
            and type(ctx[7]) is int and type(ctx[8]) is int and type(body) is dict
            and type(sig) is bytes and len(sig) == 64)
    sender, key_id, audience, key = ROUTES[kind]
    require(ctx[:6] == [0, BOOT, kind, sender, key_id, audience]
            and 0 <= ctx[7] <= now < ctx[8] <= ctx[7]+60000, 'UNAUTHENTICATED')
    try:
        key.public_key().verify(sig, signing_input(ctx, body))
    except InvalidSignature as exc:
        raise NegotiationError('UNAUTHENTICATED') from exc
    fields = {'Hello': {'nonce', 'offer'},
              'Select': {'nonce', 'offer', 'choice', 'correlation_id', 'hello_hash'},
              'Finish': {'correlation_id', 'select_hash'}}[kind]
    require(body.keys() == fields)
    if kind == 'Finish':
        require(type(body['select_hash']) is bytes and len(body['select_hash']) == 32)
        msg = body['select_hash'].hex()
    else:
        validate(body['offer'])
        require(type(body['nonce']) is bytes and len(body['nonce']) == 32)
        msg = body['nonce'].hex()
    require(ctx[6] == msg, 'UNAUTHENTICATED')
    return body


def start(offer, nonce, now):
    validate(offer)
    require(type(nonce) is bytes and len(nonce) == 32)
    return frame('Hello', nonce.hex(), dict(offer=offer, nonce=nonce), now)


def respond(hello, offer, nonce, now):
    first = read(hello, 'Hello', now)
    require(type(nonce) is bytes and len(nonce) == 32)
    require(nonce != first['nonce'], 'UNAUTHENTICATED')
    choice = negotiate(first['offer'], offer)
    return frame('Select', nonce.hex(), dict(offer=offer, nonce=nonce, choice=choice.wire(),
                 correlation_id=first['nonce'].hex(), hello_hash=digest(hello)), now)


def check_pair(hello, selected, now):
    first = read(hello, 'Hello', now)
    second = read(selected, 'Select', now)
    require(second['hello_hash'] == digest(hello) and first['nonce'] != second['nonce']
            and second['correlation_id'] == first['nonce'].hex(), 'UNAUTHENTICATED')
    choice = negotiate(first['offer'], second['offer'])
    require(cbor(second['choice']) == cbor(choice.wire()), 'UNSUPPORTED')
    return second['nonce'].hex(), choice


def finish(hello, selected, now):
    correlation, _ = check_pair(hello, selected, now)
    return frame('Finish', digest(selected).hex(), dict(correlation_id=correlation,
                 select_hash=digest(selected)), now)


def confirm(hello, selected, last, now):
    correlation, choice = check_pair(hello, selected, now)
    body = read(last, 'Finish', now)
    require(body['correlation_id'] == correlation and body['select_hash'] == digest(selected),
            'UNAUTHENTICATED')
    return choice
