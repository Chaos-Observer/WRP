"""Deterministic-CBOR and Ed25519 golden vector for the v0.6 core draft.

The private seed is deliberately public test material. Never use it outside
this conformance vector.
"""
from hashlib import sha256
import json
from pathlib import Path
import sys

from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey, Ed25519PublicKey,
)
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat


ROOT = Path(__file__).resolve().parents[1]
VECTOR_PATH = ROOT / "specs" / "v0.6" / "core-command-1.json"
TEST_SEED = bytes(range(32))
PREFIX = b"WRP-SIG-V0\x00"


def head(major, value):
    if value < 0:
        raise ValueError("negative CBOR argument")
    if value < 24:
        return bytes([(major << 5) | value])
    if value <= 0xFF:
        return bytes([(major << 5) | 24, value])
    if value <= 0xFFFF:
        return bytes([(major << 5) | 25]) + value.to_bytes(2, "big")
    if value <= 0xFFFFFFFF:
        return bytes([(major << 5) | 26]) + value.to_bytes(4, "big")
    if value <= 0xFFFFFFFFFFFFFFFF:
        return bytes([(major << 5) | 27]) + value.to_bytes(8, "big")
    raise ValueError("integer out of range")


def cbor(value):
    if value is None:
        return b"\xf6"
    if value is False:
        return b"\xf4"
    if value is True:
        return b"\xf5"
    if isinstance(value, int):
        return head(0, value) if value >= 0 else head(1, -1 - value)
    if isinstance(value, bytes):
        return head(2, len(value)) + value
    if isinstance(value, str):
        data = value.encode("utf-8", "strict")
        return head(3, len(data)) + data
    if isinstance(value, list):
        return head(4, len(value)) + b"".join(cbor(item) for item in value)
    if isinstance(value, dict):
        pairs = [(cbor(key), cbor(item)) for key, item in value.items()]
        pairs.sort(key=lambda pair: (len(pair[0]), pair[0]))
        return head(5, len(pairs)) + b"".join(k + v for k, v in pairs)
    raise TypeError(f"unsupported CBOR value: {type(value).__name__}")


def make_vector():
    body = {
        "action": "Move",
        "actor": "wrp:principal:alice",
        "domain": "wrp:domain:inventory",
        "expected_version": 7,
        "item": "wrp:item:ore-1",
        "operation": "op-0001",
        "target": "bag-b",
        "world": "wrp:world:sample",
    }
    body_bytes = cbor(body)
    body_digest = sha256(body_bytes).digest()
    context = [0, "wrp-core-v0.6-test", "Command", "wrp:principal:alice",
               "alice-key-1", "wrp:domain:inventory", "msg-0001",
               1_800_000_000_000, 1_800_000_060_000, body_digest]
    signing_input = PREFIX + cbor(context)
    private_key = Ed25519PrivateKey.from_private_bytes(TEST_SEED)
    public_key = private_key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    signature = private_key.sign(signing_input)
    return {
        "vector_id": "core-command-1",
        "warning": "Public conformance key only. Never use as an operational key.",
        "body": body,
        "body_cbor_hex": body_bytes.hex(),
        "body_sha256_hex": body_digest.hex(),
        "context": {"protocol_major": 0, "profile_id": "wrp-core-v0.6-test",
                    "message_type": "Command", "sender_principal": "wrp:principal:alice",
                    "signing_key_id": "alice-key-1", "audience": "wrp:domain:inventory",
                    "message_id": "msg-0001", "issued_at": 1_800_000_000_000,
                    "expires_at": 1_800_000_060_000},
        "signing_input_hex": signing_input.hex(),
        "public_key_hex": public_key.hex(),
        "signature_hex": signature.hex(),
    }


def run():
    expected = json.loads(VECTOR_PATH.read_text(encoding="utf-8"))
    actual = make_vector()
    if actual != expected:
        raise AssertionError("golden vector differs\nexpected=" +
                             json.dumps(expected, indent=2) + "\nactual=" +
                             json.dumps(actual, indent=2))
    key = Ed25519PublicKey.from_public_bytes(bytes.fromhex(actual["public_key_hex"]))
    key.verify(bytes.fromhex(actual["signature_hex"]),
               bytes.fromhex(actual["signing_input_hex"]))
    altered = bytearray.fromhex(actual["signing_input_hex"])
    altered[-1] ^= 1
    try:
        key.verify(bytes.fromhex(actual["signature_hex"]), bytes(altered))
    except Exception:
        pass
    else:
        raise AssertionError("signature accepted modified signed bytes")
    if cbor(24) != bytes.fromhex("1818"):
        raise AssertionError("non-minimal integer vector failure")
    try:
        cbor(1.5)
    except TypeError:
        pass
    else:
        raise AssertionError("floating point accepted")
    print("PASS: deterministic CBOR body, SHA-256, Ed25519 signature, tamper and type checks")


if __name__ == "__main__":
    run()
