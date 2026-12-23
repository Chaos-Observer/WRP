"""Candidate signed quorum certificate for a bounded read response.

This adapter authenticates a response record against a configured member set and threshold,
then delegates durable installation to ReadPermitStore. It does not elect members, order
authorization events, replicate logs, or provide Byzantine fault tolerance.
"""
from dataclasses import dataclass
import hashlib
import hmac
import json

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from .read_permit import ReadPermit, ReadRequest, ReadResponse
from .read_permit_store import ReadPermitStore, ReadPermitStoreError

PROFILE = "WRP-READ-RESPONSE-CERT-2"
MAX_MEMBERS = 32
MAX_ATTESTATIONS = 32


class ReadReplicaError(ValueError):
    pass


@dataclass(frozen=True)
class ResponseRecord:
    binding: str
    permit_ref: str
    query_ref: str
    snapshot_ref: str
    filter_ref: str
    page: int
    content_ref: str
    byte_count: int
    payload_sha256: str


def _text(value):
    if type(value) is not str or not value or len(value) > 1024:
        return False
    try:
        return len(value.encode("utf-8")) <= 4096
    except UnicodeError:
        return False


def _hex(value, length):
    return type(value) is str and len(value) == length and all(c in "0123456789abcdef" for c in value)


def _canonical(value):
    try:
        return json.dumps(value, ensure_ascii=True, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("ascii")
    except (TypeError, ValueError, UnicodeError) as exc:
        raise ReadReplicaError("record cannot be canonically encoded") from exc


def _public(key):
    try:
        return key.public_key().public_bytes_raw().hex()
    except AttributeError as exc:
        raise ReadReplicaError("invalid signing key") from exc


def _record_value(record):
    if type(record) is not ResponseRecord:
        raise ReadReplicaError("invalid response record")
    if not _hex(record.binding,64) or not _text(record.permit_ref) or not _text(record.query_ref):
        raise ReadReplicaError("invalid response identity")
    if not _text(record.snapshot_ref) or not _text(record.filter_ref) or type(record.page) is not int or record.page != 0:
        raise ReadReplicaError("invalid response view")
    if not _text(record.content_ref) or type(record.byte_count) is not int or record.byte_count < 0:
        raise ReadReplicaError("invalid response size")
    if not _hex(record.payload_sha256,64):
        raise ReadReplicaError("invalid payload digest")
    return [PROFILE, record.binding, record.permit_ref, record.query_ref, record.snapshot_ref,
            record.filter_ref, record.page, record.content_ref, record.byte_count, record.payload_sha256]


def response_record(binding, response, payload):
    if type(binding) is not str or not _hex(binding,64) or type(payload) is not bytes:
        raise ReadReplicaError("invalid binding or payload")
    if type(response) is not ReadResponse:
        raise ReadReplicaError("invalid response")
    if len(payload) != response.byte_count:
        raise ReadReplicaError("payload size differs from response")
    return ResponseRecord(binding,response.permit_ref,response.query_ref,response.snapshot_ref,
        response.filter_ref,response.page,response.content_ref,response.byte_count,
        hashlib.sha256(payload).hexdigest())


def record_digest(record):
    return hashlib.sha256(b"WRP-READ-RESPONSE-RECORD-1\x00" + _canonical(_record_value(record))).hexdigest()


def configuration_ref(members, threshold):
    """Bind the normalized member roster and threshold as one explicit trust configuration."""
    if type(members) not in (tuple,list) or not 1 <= len(members) <= MAX_MEMBERS:
        raise ReadReplicaError("invalid member set")
    if len(set(members)) != len(members) or not all(_hex(x,64) for x in members):
        raise ReadReplicaError("invalid member key")
    if type(threshold) is not int or not 1 <= threshold <= len(members):
        raise ReadReplicaError("invalid quorum threshold")
    body=[PROFILE,sorted(members),threshold]
    return hashlib.sha256(b"WRP-READ-RESPONSE-CONFIG-2\x00"+_canonical(body)).hexdigest()


def _attestation_digest(record, config_ref):
    if not _hex(config_ref,64):
        raise ReadReplicaError("invalid response configuration reference")
    return hashlib.sha256(b"WRP-READ-RESPONSE-ATTESTATION-2\x00"+
        bytes.fromhex(record_digest(record))+bytes.fromhex(config_ref)).digest()


def attest(private_key, record, members, *, threshold=2):
    if not isinstance(private_key, Ed25519PrivateKey):
        raise ReadReplicaError("invalid member signing key")
    if _public(private_key) not in members:
        raise ReadReplicaError("signing key is not in the configured member roster")
    config_ref=configuration_ref(members,threshold)
    digest=_attestation_digest(record,config_ref)
    return [_public(private_key), private_key.sign(digest).hex()]


def certificate(record, attestations, members, *, threshold=2):
    config_ref=configuration_ref(members,threshold)
    if type(attestations) not in (tuple,list) or not 0 < len(attestations) <= MAX_ATTESTATIONS:
        raise ReadReplicaError("invalid attestations")
    digest=_attestation_digest(record,config_ref); seen=set()
    for row in attestations:
        if type(row) not in (tuple,list) or len(row) != 2:
            raise ReadReplicaError("invalid attestation")
        signer,signature=row
        if signer not in members or signer in seen or not _hex(signer,64) or not _hex(signature,128):
            raise ReadReplicaError("attestation member or shape invalid")
        try:
            Ed25519PublicKey.from_public_bytes(bytes.fromhex(signer)).verify(bytes.fromhex(signature),digest)
        except (InvalidSignature, ValueError) as exc:
            raise ReadReplicaError("attestation signature invalid") from exc
        seen.add(signer)
    if len(seen) < threshold:
        raise ReadReplicaError("response quorum not reached")
    return [PROFILE, config_ref, _record_value(record),
            [[signer,next(row[1] for row in attestations if row[0]==signer)] for signer in sorted(seen)],
            threshold]



def encode_certificate(raw_certificate,members,*,threshold=2):
    """Return canonical bounded certificate bytes after verifying the configured policy."""
    verify_certificate(raw_certificate,members,threshold=threshold)
    encoded=_canonical(raw_certificate)
    if not 1 <= len(encoded) <= 16384:
        raise ReadReplicaError("response certificate exceeds storage budget")
    return encoded

def verify_certificate(raw, members, *, threshold=2):
    if type(raw) not in (tuple,list) or len(raw) != 5 or raw[0] != PROFILE:
        raise ReadReplicaError("invalid response certificate")
    declared_config, values, attestations, declared_threshold = raw[1:]
    if declared_threshold != threshold or declared_config != configuration_ref(members,threshold):
        raise ReadReplicaError("certificate configuration differs from policy")
    if type(values) not in (tuple,list) or len(values) != 10:
        raise ReadReplicaError("invalid response record fields")
    record=ResponseRecord(values[1],values[2],values[3],values[4],values[5],values[6],values[7],values[8],values[9])
    if values[0] != PROFILE:
        raise ReadReplicaError("invalid response record profile")
    certificate(record,attestations,members,threshold=threshold)
    return record


def install_certificate(store, permit, request, binding, response, payload, raw_certificate, members, *, threshold=2,
                        now_earliest_ms, now_latest_ms, max_clock_uncertainty_ms, latest_revoke_position=None):
    if type(store) is not ReadPermitStore:
        raise ReadReplicaError("invalid response store")
    record=response_record(binding,response,payload)
    verified=verify_certificate(raw_certificate,members,threshold=threshold)
    if not hmac.compare_digest(record_digest(record),record_digest(verified)):
        raise ReadReplicaError("certificate does not bind supplied response")
    encoded=encode_certificate(raw_certificate,members,threshold=threshold)
    try:
        return store.persist_response(permit,request,binding,response,payload,
            now_earliest_ms=now_earliest_ms,now_latest_ms=now_latest_ms,
            max_clock_uncertainty_ms=max_clock_uncertainty_ms,latest_revoke_position=latest_revoke_position,
            certificate=encoded)
    except ReadPermitStoreError as exc:
        raise ReadReplicaError("durable response installation refused") from exc


def load_certified_response(store, permit, binding, members, *, threshold=2):
    """Reverify the persisted certificate under host-selected policy before replay.

    Callers must still authenticate the reader and revalidate delivery policy.
    This helper does not grant a new read permission or refresh an expired permit.
    """
    if type(store) is not ReadPermitStore:
        raise ReadReplicaError("invalid response store")
    try:
        saved=store.get_response(permit,binding)
    except ReadPermitStoreError as exc:
        raise ReadReplicaError("durable response read refused") from exc
    if saved is None:
        return None
    if saved.certificate is None:
        raise ReadReplicaError("stored response has no verified certificate")
    if not 1 <= len(saved.certificate) <= 16384:
        raise ReadReplicaError("stored response certificate exceeds budget")
    try:
        raw=json.loads(saved.certificate)
    except (ValueError,UnicodeError,RecursionError) as exc:
        raise ReadReplicaError("stored response certificate encoding invalid") from exc
    if _canonical(raw)!=saved.certificate:
        raise ReadReplicaError("stored response certificate is not canonical")
    verified=verify_certificate(raw,members,threshold=threshold)
    record=response_record(binding,saved.response,saved.payload)
    if not hmac.compare_digest(record_digest(record),record_digest(verified)):
        raise ReadReplicaError("stored certificate does not bind response")
    return saved
