"""WRP trial-1: one authenticated command per TLS connection."""
import secrets
import socket
import ssl
import struct
import hashlib

import cbor2
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

PROFILE = "wrp-trial-1"
LIMIT = 65536
TARGET = "lab/trials"


def encode(value):
    return cbor2.dumps(value, canonical=True)


def digest(value):
    return hashlib.sha256(encode(value)).digest()


def decode(data):
    if not 0 < len(data) <= LIMIT:
        raise ValueError("invalid frame")
    try:
        value = cbor2.loads(data)
    except (ValueError, TypeError, RecursionError) as exc:
        raise ValueError("invalid or excessively nested CBOR") from exc

    def check(x, depth):
        if depth > 12:
            raise ValueError("depth")
        if type(x) is dict and all(type(k) is str for k in x):
            for v in x.values():
                check(v, depth + 1)
        elif type(x) is list:
            for v in x:
                check(v, depth + 1)
        elif type(x) not in (bytes, str) and not (type(x) is int and 0 <= x < 2**53):
            raise ValueError("unsupported type")
    check(value, 1)
    if type(value) is not dict or encode(value) != data:
        raise ValueError("noncanonical payload")
    return value


def public(seed):
    return Ed25519PrivateKey.from_private_bytes(seed).public_key().public_bytes_raw()


def seal(seed, message):
    raw = encode([PROFILE, TARGET, message])
    sig = Ed25519PrivateKey.from_private_bytes(seed).sign(raw)
    return {"body": message, "sig": sig}


def verify(key, packet, kind, nonce):
    if set(packet) != {"body", "sig"}:
        raise ValueError("envelope")
    m = packet["body"]
    Ed25519PublicKey.from_public_bytes(key).verify(packet["sig"], encode([PROFILE, TARGET, m]))
    if m["kind"] != kind or m["nonce"] != nonce:
        raise ValueError("message binding")
    return m


def send(conn, packet):
    data = encode(packet)
    if len(data) > LIMIT:
        raise ValueError("oversize")
    conn.sendall(struct.pack(">I", len(data)) + data)


def exact(conn, size):
    buf = bytearray()
    while len(buf) < size:
        block = conn.recv(size - len(buf))
        if not block:
            raise EOFError("connection ended before receipt")
        buf.extend(block)
    return bytes(buf)


def receive(conn):
    size, = struct.unpack(">I", exact(conn, 4))
    if not 0 < size <= LIMIT:
        raise ValueError("invalid length")
    return decode(exact(conn, size))


def call(address, certificate, server_key, actor, seed, command):
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    ctx.load_verify_locations(cadata=certificate)
    with socket.create_connection(address, timeout=8) as sock:
        with ctx.wrap_socket(sock, server_hostname="localhost") as conn:
            challenge = receive(conn)
            nonce = challenge["nonce"]
            if (challenge.get("profile") != PROFILE or type(nonce) is not bytes
                    or len(nonce) != 32):
                raise ValueError("bad challenge")
            msg = dict(kind="request", nonce=nonce, actor=actor, command=command)
            send(conn, seal(seed, msg))
            reply = verify(server_key, receive(conn), "reply", nonce)
            if not secrets.compare_digest(reply["request"], digest(msg)):
                raise ValueError("response mismatch")
            return reply["result"]
