"""Candidate bounded read permits. A trusted host supplies its clock interval and root proof.

This module checks logical binding and budget fields. It does not verify signatures, root chains,
wall-clock attestations or transport delivery.
"""
from dataclasses import dataclass
import hashlib
import hmac
import json

MAX_RESPONSE_BYTES = 65536
MAX_PERMIT_LIFETIME_MS = 300000


class ReadPermitError(ValueError):
    pass


def _reference(value):
    if type(value) is not str or not value.strip() or len(value) > 1024:
        return False
    try:
        return len(value.encode("utf-8")) <= 4096
    except UnicodeError:
        return False


def _integer(value):
    return type(value) is int and 0 <= value < 2**63


def _semantic_binding(permit):
    """Return the canonical digest for every field that grants read authority."""
    semantic={"profile":permit.profile,"authorization_domain":permit.authorization_domain,
              "data_domain":permit.data_domain,"audience_ref":permit.audience_ref,"device_ref":permit.device_ref,
              "query_ref":permit.query_ref,"snapshot_ref":permit.snapshot_ref,"filter_ref":permit.filter_ref,
              "permit_ref":permit.permit_ref,"issuance_position":permit.issuance_position,
              "issued_at_ms":permit.issued_at_ms,"expires_at_ms":permit.expires_at_ms,
              "max_pages":permit.max_pages,"max_response_bytes":permit.max_response_bytes}
    encoded=json.dumps(semantic,sort_keys=True,separators=(",",":"),ensure_ascii=False,allow_nan=False).encode("utf-8")
    return hashlib.sha256(b"WRP-READ-PERMIT-1\x00"+encoded).hexdigest()

@dataclass(frozen=True)
class ReadPermit:
    profile: str
    authorization_domain: str
    data_domain: str
    audience_ref: str
    device_ref: str
    query_ref: str
    snapshot_ref: str
    filter_ref: str
    permit_ref: str
    issuance_position: int
    issued_at_ms: int
    expires_at_ms: int
    max_pages: int
    max_response_bytes: int


@dataclass(frozen=True)
class ReadRequest:
    profile: str
    data_domain: str
    audience_ref: str
    device_ref: str
    query_ref: str
    snapshot_ref: str
    filter_ref: str


@dataclass(frozen=True)
class ReadResponse:
    permit_ref: str
    query_ref: str
    snapshot_ref: str
    filter_ref: str
    page: int
    content_ref: str
    byte_count: int


def _validate_permit(permit):
    if type(permit) is not ReadPermit:
        raise ReadPermitError("invalid permit value")
    refs=(permit.profile,permit.authorization_domain,permit.data_domain,permit.audience_ref,
          permit.device_ref,permit.query_ref,permit.snapshot_ref,permit.filter_ref,permit.permit_ref)
    if not all(_reference(x) for x in refs):
        raise ReadPermitError("invalid permit reference")
    if not all(_integer(x) for x in (permit.issuance_position,permit.issued_at_ms,permit.expires_at_ms,
                                     permit.max_pages,permit.max_response_bytes)):
        raise ReadPermitError("invalid permit limits or position")
    if permit.expires_at_ms <= permit.issued_at_ms or permit.expires_at_ms-permit.issued_at_ms > MAX_PERMIT_LIFETIME_MS:
        raise ReadPermitError("permit lifetime is invalid or unbounded")
    if permit.max_pages != 1 or not 0 < permit.max_response_bytes <= MAX_RESPONSE_BYTES:
        raise ReadPermitError("permit must authorize one bounded page")


def authorize_request(permit, request, *, now_earliest_ms, now_latest_ms,
                      max_clock_uncertainty_ms, latest_revoke_position=None):
    """Return one opaque binding digest iff this caller may request this exact page.

    Times are conservative bounds supplied by the trusted host clock adapter. The adapter must
    fail closed if attestation is absent, stale, or outside its declared uncertainty.
    """
    _validate_permit(permit)
    if type(request) is not ReadRequest:
        raise ReadPermitError("invalid request")
    if not all(_reference(x) for x in (request.profile,request.data_domain,request.audience_ref,
                                       request.device_ref,request.query_ref,request.snapshot_ref,request.filter_ref)):
        raise ReadPermitError("invalid request binding")
    if type(now_earliest_ms) is not int or type(now_latest_ms) is not int or type(max_clock_uncertainty_ms) is not int:
        raise ReadPermitError("clock bounds must be integers")
    if min(now_earliest_ms, now_latest_ms, max_clock_uncertainty_ms) < 0 or now_earliest_ms > now_latest_ms:
        raise ReadPermitError("invalid clock interval")
    if now_latest_ms-now_earliest_ms > max_clock_uncertainty_ms:
        raise ReadPermitError("clock uncertainty exceeds policy")
    if now_earliest_ms < permit.issued_at_ms or now_latest_ms >= permit.expires_at_ms:
        raise ReadPermitError("permit is not safely within its validity interval")
    if latest_revoke_position is not None:
        if not _integer(latest_revoke_position):
            raise ReadPermitError("invalid revocation position")
        if permit.issuance_position >= latest_revoke_position:
            raise ReadPermitError("permit was issued after the observed revocation")
    expected=(permit.profile,permit.data_domain,permit.audience_ref,permit.device_ref,permit.query_ref,
              permit.snapshot_ref,permit.filter_ref)
    actual=(request.profile,request.data_domain,request.audience_ref,request.device_ref,request.query_ref,
            request.snapshot_ref,request.filter_ref)
    if actual != expected:
        raise ReadPermitError("permit does not cover this reader, page query or view")
    return _semantic_binding(permit)


def validate_response(permit, binding, response):
    """Require response to fit the one-page permit and preserve exact query scope."""
    _validate_permit(permit)
    if type(binding) is not str or len(binding) != 64 or any(c not in "0123456789abcdef" for c in binding):
        raise ReadPermitError("invalid permit binding")
    if not hmac.compare_digest(binding, _semantic_binding(permit)):
        raise ReadPermitError("permit binding does not match permit semantics")
    if type(response) is not ReadResponse:
        raise ReadPermitError("invalid response")
    if (response.permit_ref,response.query_ref,response.snapshot_ref,response.filter_ref) != (
            permit.permit_ref,permit.query_ref,permit.snapshot_ref,permit.filter_ref):
        raise ReadPermitError("response widened or changed permit scope")
    if type(response.page) is not int or response.page != 0:
        raise ReadPermitError("permit covers only its single page")
    if not _reference(response.content_ref) or type(response.byte_count) is not int or not 0 <= response.byte_count <= permit.max_response_bytes:
        raise ReadPermitError("response exceeds permit budget")
    return True
