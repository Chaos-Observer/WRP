"""Independent receipt v1 decoder for conformance, never an authority service."""

from __future__ import annotations

import json
from typing import Any

import cbor2
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

PROFILE = "wrp.identity.control-migration.receipt/1.0.0"
PHASES = ("Locked", "Accepted", "Relinquished", "Active", "Cancelled")
MAX_U64 = (1 << 64) - 1


def _object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    value = dict(pairs)
    if len(value) != len(pairs):
        raise ValueError("duplicate key")
    return value


def _fields(value: Any, keys: str) -> None:
    if type(value) is not dict or set(value) != set(keys.split()):
        raise ValueError("wrong receipt fields")


def _bytes(value: Any, length: int = 32) -> bytes:
    if (
        type(value) is not list
        or len(value) != length
        or not all(type(octet) is int and 0 <= octet <= 255 for octet in value)
        or not any(value)
    ):
        raise ValueError("invalid byte array")
    return bytes(value)


def _number(value: Any, maximum: int = MAX_U64) -> int:
    if (
        type(value) is not str
        or not 1 <= len(value) <= 20
        or not value.isascii()
        or not value.isdecimal()
        or value[0] == "0"
        or int(value) > maximum
    ):
        raise ValueError("invalid decimal")
    return int(value)


def signed_bytes(proof: dict[str, Any]) -> bytes:
    """Reconstruct the exact CBOR payload from typed v1 JSON fields."""
    _fields(proof, "receipt signer_domain checkpoint public_key signature")
    receipt = proof["receipt"]
    _fields(receipt, "contract phase domain revision")
    contract = receipt["contract"]
    _fields(contract, "migration account source target generation controllers checkpoint terms")
    phase = PHASES.index(receipt["phase"])
    source, target = _bytes(contract["source"]), _bytes(contract["target"])
    domain = _bytes(receipt["domain"])
    if (
        source == target
        or domain != _bytes(proof["signer_domain"])
        or domain != (source if phase in (0, 2, 4) else target)
    ):
        raise ValueError("wrong phase or domain")
    raw = contract["controllers"]
    if type(raw) is not list or not raw:
        raise ValueError("missing controllers")
    controllers = sorted(_bytes(item) for item in raw)
    if len(controllers) != len(set(controllers)):
        raise ValueError("duplicate controller")
    return cbor2.dumps(
        [
            PROFILE,
            _bytes(contract["migration"], 16),
            _bytes(contract["account"]),
            source,
            target,
            _number(contract["generation"], MAX_U64 - 1),
            controllers,
            _bytes(contract["checkpoint"]),
            _bytes(contract["terms"]),
            phase,
            domain,
            _number(receipt["revision"]),
            _bytes(proof["signer_domain"]),
            _bytes(proof["checkpoint"]),
            _bytes(proof["public_key"]),
        ],
        canonical=True,
    )


def verify(
    data: bytes, *, domain: bytes, public_key: bytes, checkpoint: bytes
) -> dict[str, Any]:
    """The enrollment and expected checkpoint must be chosen by the caller."""
    if not 0 < len(data) <= 8192:
        raise ValueError("receipt size")
    try:
        proof = json.loads(data.decode("utf-8"), object_pairs_hook=_object)
    except RecursionError as exc:
        raise ValueError("receipt nesting") from exc
    payload = signed_bytes(proof)
    if (
        _bytes(proof["signer_domain"]) != domain
        or _bytes(proof["public_key"]) != public_key
        or _bytes(proof["checkpoint"]) != checkpoint
    ):
        raise ValueError("wrong enrollment or checkpoint")
    Ed25519PublicKey.from_public_bytes(public_key).verify(_bytes(proof["signature"], 64), payload)
    return proof["receipt"]
