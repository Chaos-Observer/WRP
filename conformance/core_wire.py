"""Bounded decoder and signed envelopes for the v0.6 conformance lab only."""
from hashlib import sha256

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from check_core_vector import PREFIX, TEST_SEED, cbor

PROFILE = 'wrp-core-v0.6-test'
ACTOR = 'wrp:principal:alice'
DOMAIN = 'wrp:domain:inventory'
WORLD = 'wrp:world:sample'
NOW = 1800000000000
# Two public fixture seeds. A receiver selects a pinned key, never a key in a packet.
CLIENT = Ed25519PrivateKey.from_private_bytes(TEST_SEED)
SERVER = Ed25519PrivateKey.from_private_bytes(bytes(range(32, 64)))


def decode(raw):
    if not isinstance(raw, bytes) or not 0 < len(raw) <= 65536:
        raise ValueError('frame size')
    pos = 0

    def take(n):
        nonlocal pos
        if n > len(raw) - pos:
            raise ValueError('truncated')
        pos += n
        return raw[pos-n:pos]

    def read(depth):
        if depth > 16:
            raise ValueError('depth')
        tag = take(1)[0]
        if tag in (244, 245, 246):
            return (False, True, None)[tag-244]
        major, n = divmod(tag, 32)
        if major > 5 or n > 27:
            raise ValueError('unsupported CBOR')
        if n >= 24:
            width = 1 << (n-24)
            n = int.from_bytes(take(width), 'big')
            if n < (24 if width == 1 else 1 << (width * 4)):
                raise ValueError('nonminimal')
        if major == 0:
            return n
        if major == 1:
            return -1-n
        if major == 2:
            return take(n)
        if major == 3:
            if n > 16384:
                raise ValueError('text size')
            return take(n).decode('utf8')
        if n > 4096:
            raise ValueError('collection size')
        if major == 4:
            return [read(depth+1) for _ in range(n)]
        result = {}
        for _ in range(n):
            key = read(depth+1)
            if not isinstance(key, str) or not key.isascii() or key in result:
                raise ValueError('map key')
            result[key] = read(depth+1)
        return result

    value = read(1)
    if pos != len(raw) or cbor(value) != raw:
        raise ValueError('noncanonical')
    return value


def context(kind, msg, now=NOW):
    if kind == 'Command':
        route = [ACTOR, 'alice-key-1', DOMAIN]
    elif kind == 'Receipt':
        route = [DOMAIN, 'domain-key-1', ACTOR]
    else:
        raise ValueError('kind')
    return [0, PROFILE, kind, *route, msg, now, now+60000]


def signing_input(ctx, body):
    return PREFIX + cbor([*ctx, sha256(cbor(body)).digest()])


def pack(ctx, body, key):
    return cbor([ctx, body, key.sign(signing_input(ctx, body))])


def identifier(value):
    return (isinstance(value, str) and 0 < len(value) <= 128 and
            value.isascii() and value.isprintable() and ' ' not in value)


def unpack(raw, kind, now):
    frame = decode(raw)
    if not isinstance(frame, list) or len(frame) != 3:
        raise ValueError('envelope')
    ctx, body, signature = frame
    if (not isinstance(ctx, list) or len(ctx) != 9 or type(ctx[0]) is not int
            or ctx[:6] != context(kind, '')[:6] or not identifier(ctx[6])
            or type(ctx[7]) is not int or type(ctx[8]) is not int
            or not 0 <= ctx[7] <= now < ctx[8] <= ctx[7]+60000
            or not isinstance(body, dict) or not isinstance(signature, bytes)
            or len(signature) != 64):
        raise ValueError('context')
    key = CLIENT if kind == 'Command' else SERVER
    try:
        key.public_key().verify(signature, signing_input(ctx, body))
    except InvalidSignature as error:
        raise ValueError('signature') from error
    return ctx, body
