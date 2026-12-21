"""Candidate logical call observations. Wire decoding and proof verification belong to adapters.

validate_result checks only structure and bindings. verify_result additionally delegates every
proof to a caller-supplied verifier. This module supplies no cryptographic implementation.
"""
from dataclasses import dataclass
import hashlib
import json
from typing import Callable, Optional, Tuple

CONTRACT = "wrp-call-observation/1-candidate"
OP_FIELDS = ("profile", "domain", "subject", "stream", "key", "body_ref")
STATUSES = ("locally_prepared", "request_refused", "accepted", "decided", "installed", "fulfilled", "rejected", "unknown")
RETRIES = ("none", "same_request", "query_original", "wait", "refresh_context")
ERRORS = ("UNSUPPORTED_PROFILE", "REQUIRED_CAPABILITY_MISSING", "UNKNOWN_ROOT", "HISTORY_GAP",
          "STALE_CONFIG", "STALE_AUTH", "KEY_CONFLICT", "VERSION_CONFLICT", "NO_QUORUM",
          "STORAGE_FULL", "RATE_LIMITED", "PROOF_UNAVAILABLE", "CONTENT_UNAVAILABLE",
          "CONFLICTING_FINALITY", "DEADLINE_EXCEEDED", "TRANSPORT_FAILED", "ACCESS_DENIED")
EVIDENCE_KINDS = ("admission", "decision", "installation", "fulfillment")
PROOF_FAMILIES = ("domain-cft/1", "executor/1")
ALLOWED_FAMILY_BY_KIND = {"admission": "domain-cft/1", "decision": "domain-cft/1",
                          "installation": "domain-cft/1", "fulfillment": "executor/1"}


@dataclass(frozen=True)
class VerifiedDecision:
    """Semantics extracted and authenticated by the host-selected decision verifier."""
    semantic: dict


@dataclass(frozen=True)
class VerificationContext:
    """Trusted host-selected operation, roots, and read floor for one verification."""
    expected_operation: Tuple[str, ...]
    trusted_roots: Tuple[Tuple[str, str, str], ...]
    minimum_position: Optional[int] = None
    expected_history_id: Optional[str] = None
    expected_config_ref: Optional[str] = None

    def validate(self):
        if len(self.expected_operation) != len(OP_FIELDS) or not all(_text(v) for v in self.expected_operation):
            raise ContractError("invalid expected operation context")
        if not self.trusted_roots or any(type(binding) is not tuple or len(binding) != 3
                or not _text(binding[0]) or binding[1] not in PROOF_FAMILIES or not _text(binding[2])
                for binding in self.trusted_roots):
            raise ContractError("domain-scoped trusted root registry is empty or invalid")
        if len(set(self.trusted_roots)) != len(self.trusted_roots):
            raise ContractError("duplicate trusted root binding")
        if self.minimum_position is not None and not _position(self.minimum_position):
            raise ContractError("invalid minimum history position")
        for label, value in (("history", self.expected_history_id), ("configuration", self.expected_config_ref)):
            if value is not None and not _text(value):
                raise ContractError("invalid expected " + label + " reference")


class ContractError(ValueError):
    pass


def bounded_tree(value):
    """Bound already decoded, JSON-shaped internal data. This is not an ingress parser."""
    pending = [(value, 0)]
    nodes = size = 0
    while pending:
        item, depth = pending.pop()
        nodes += 1
        if nodes > 4096 or depth > 16:
            return ["input exceeds structural budget"]
        if type(item) is str:
            try:
                length = len(item.encode("utf-8"))
            except UnicodeError:
                return ["invalid Unicode string"]
            if length > 4096:
                return ["string exceeds budget"]
            size += length
        elif type(item) is dict:
            if len(item) > 128 or any(type(k) is not str for k in item):
                return ["invalid object keys or object budget"]
            pending.extend((k, depth + 1) for k in item)
            pending.extend((v, depth + 1) for v in item.values())
            size += 2 + 2 * len(item)
        elif type(item) is list:
            if len(item) > 256:
                return ["array exceeds budget"]
            pending.extend((v, depth + 1) for v in item)
            size += 2 + len(item)
        elif type(item) is int:
            if not -(2 ** 63) <= item < 2 ** 63:
                return ["integer outside signed 64-bit range"]
            size += 20
        elif item is None or type(item) is bool:
            size += 5
        else:
            return ["unsupported internal value type"]
        if size > 65536:
            return ["input exceeds byte accounting budget"]
    return []


def _shape(value, fields):
    return type(value) is dict and set(value) == set(fields)


def _text(value):
    if type(value) is not str or not value.strip() or len(value) > 1024:
        return False
    try:
        return len(value.encode("utf-8")) <= 4096
    except UnicodeError:
        return False


def _position(value):
    return type(value) is int and 0 <= value < 2 ** 63


def validate_result(value):
    """Return structural errors. Empty errors alone never authorize a state change."""
    errors = bounded_tree(value)
    if errors:
        return errors
    if not _shape(value, ("contract", "operation", "status", "retry", "error", "rejection_scope", "evidence")):
        return ["invalid result fields"]
    if value["contract"] != CONTRACT:
        errors.append("unsupported logical contract")
    operation = value["operation"]
    if not _shape(operation, OP_FIELDS) or not all(_text(v) for v in operation.values()):
        return errors + ["invalid operation binding"]
    status, retry = value["status"], value["retry"]
    rejection_scope = value["rejection_scope"]
    if (status == "request_refused" and rejection_scope != "request") or (status == "rejected" and rejection_scope != "ordered") or (status not in ("request_refused", "rejected") and rejection_scope is not None):
        errors.append("rejection scope contradicts status")
    if status not in STATUSES or retry not in RETRIES:
        return errors + ["invalid status or retry"]
    error = value["error"]
    if error is not None:
        if not _shape(error, ("code", "retry_after_ms")) or error["code"] not in ERRORS:
            errors.append("invalid error")
        elif error["retry_after_ms"] is not None and not _position(error["retry_after_ms"]):
            errors.append("invalid retry delay")
    if status in ("request_refused", "rejected") and error is None:
        errors.append("refusal needs an explicit reason")
    if status in ("request_refused", "accepted", "unknown") and retry not in ("none", "query_original", "wait"):
        errors.append("uncertain work permits only query or wait")
    if status == "locally_prepared" and retry not in ("none", "same_request"):
        errors.append("local preparation permits only original submission")
    if status == "request_refused" and retry not in ("query_original", "wait"):
        errors.append("request refusal does not establish operation finality")
    if status in ("decided", "installed", "fulfilled") and retry != "none":
        errors.append("decided observation must not recommend resubmission")
    proofs = value["evidence"]
    if type(proofs) is not list or len(proofs) > 32:
        return errors + ["invalid evidence collection"]
    by_kind = {kind: [] for kind in EVIDENCE_KINDS}
    refs = set()
    for proof in proofs:
        if not _shape(proof, ("kind", "ref", "operation", "position", "decision_ref", "node", "outcome", "proof_family", "root_ref")):
            errors.append("invalid evidence fields")
            continue
        kind = proof["kind"]
        if kind not in EVIDENCE_KINDS or not _text(proof["ref"]):
            errors.append("invalid evidence kind or reference")
            continue
        if proof["proof_family"] not in PROOF_FAMILIES or not _text(proof["root_ref"]):
            errors.append("invalid proof family or root binding")
        if proof["ref"] in refs:
            errors.append("duplicate evidence reference")
        refs.add(proof["ref"])
        by_kind[kind].append(proof)
        if proof["operation"] != operation:
            errors.append("evidence belongs to a different operation")
        if kind == "admission":
            if not _text(proof["node"]) or any(proof[k] is not None for k in ("position", "decision_ref", "outcome")):
                errors.append("invalid durable admission")
        elif kind == "decision":
            if not _position(proof["position"]) or proof["outcome"] not in ("committed", "rejected"):
                errors.append("invalid decision")
            if proof["decision_ref"] is not None or proof["node"] is not None:
                errors.append("decision has extraneous installation fields")
        else:
            if not _position(proof["position"]) or not _text(proof["decision_ref"]) or not _text(proof["node"]):
                errors.append("invalid installation or fulfillment binding")
            if proof["outcome"] is not None:
                errors.append("only decision evidence carries business outcome")
    decisions = by_kind["decision"]
    if len(decisions) > 1:
        errors.append("at most one decision reference per observation")
    decision = decisions[0] if len(decisions) == 1 else None
    if status in ("decided", "installed", "fulfilled") and decision is None:
        errors.append("confirmed status requires decision evidence")
    if status == "accepted" and not by_kind["admission"]:
        errors.append("accepted requires durable admission evidence")
    if status in ("locally_prepared", "unknown") and proofs:
        errors.append("unknown or local observation cannot carry confirmed evidence")
    if status == "accepted" and any(by_kind[k] for k in ("decision", "installation", "fulfillment")):
        errors.append("accepted observation understates included final evidence")
    if decision:
        expected = "rejected" if status == "rejected" else "committed"
        if decision["outcome"] != expected:
            errors.append("decision outcome contradicts status")
    if status == "rejected" and (by_kind["admission"] or by_kind["installation"] or by_kind["fulfillment"]):
        errors.append("ordered rejection cannot claim installation or fulfillment")
    if status == "request_refused" and proofs:
        errors.append("request refusal is not operation-final evidence")
    if status == "rejected" and decision is None:
        errors.append("ordered rejection requires decision evidence")
    for kind in ("installation", "fulfillment"):
        for proof in by_kind[kind]:
            if not decision or proof["decision_ref"] != decision["ref"] or proof["position"] != decision["position"]:
                errors.append("effect evidence is not bound to the included decision")
    if status == "installed" and not by_kind["installation"]:
        errors.append("installed requires named-node evidence")
    if status == "fulfilled" and not by_kind["fulfillment"]:
        errors.append("fulfilled requires execution evidence")
    if status == "decided" and (by_kind["installation"] or by_kind["fulfillment"]):
        errors.append("decided observation understates effect evidence")
    if status == "installed" and by_kind["fulfillment"]:
        errors.append("installed observation understates fulfillment evidence")
    return errors


DECISION_FIELDS = ("profile", "domain", "history_id", "config_ref", "position",
                   "operation_ref", "outcome", "effect_ref", "state_root", "rules_ref")


def operation_reference(value):
    """Create a domain-separated reference to the complete logical operation."""
    if type(value) is not dict or set(value) != set(OP_FIELDS) or not all(_text(value[k]) for k in OP_FIELDS):
        raise ContractError("invalid operation reference fields")
    try:
        encoded=json.dumps({k:value[k] for k in OP_FIELDS},sort_keys=True,
                           ensure_ascii=False,separators=(",",":"),allow_nan=False).encode("utf-8")
    except (UnicodeError, ValueError) as exc:
        raise ContractError("operation fields cannot be canonically encoded") from exc
    return hashlib.sha256(b"WRP-OPERATION-REF-1\x00"+encoded).hexdigest()


def decision_reference(value):
    """Stable semantic identifier. Certificate/vote bytes are deliberately excluded."""
    if type(value) is not dict or set(value) != set(DECISION_FIELDS):
        raise ContractError("invalid semantic decision fields")
    for key in DECISION_FIELDS:
        item=value[key]
        if key == "position":
            if not _position(item):
                raise ContractError("invalid decision position")
        elif not _text(item):
            raise ContractError("invalid decision field " + key)
    try:
        encoded=json.dumps({k:value[k] for k in DECISION_FIELDS},sort_keys=True,
                           ensure_ascii=False,separators=(",",":"),allow_nan=False).encode("utf-8")
    except (UnicodeError, ValueError) as exc:
        raise ContractError("decision fields cannot be canonically encoded") from exc
    return hashlib.sha256(b"WRP-DECISION-REF-1\x00"+encoded).hexdigest()


@dataclass(frozen=True)
class Observation:
    operation: Tuple[str, ...]
    decision_ref: Optional[str] = None
    outcome: Optional[str] = None
    position: Optional[int] = None
    admitted_nodes: Tuple[str, ...] = ()
    installed_nodes: Tuple[str, ...] = ()
    fulfillment_refs: Tuple[str, ...] = ()
    last_query_status: str = "unknown"

    @property
    def effective_status(self):
        """Monotone business status. Diagnostic query outcomes cannot erase learned finality."""
        if self.outcome == "rejected":
            return "rejected"
        if self.fulfillment_refs:
            return "fulfilled"
        if self.installed_nodes:
            return "installed"
        if self.decision_ref:
            return "decided"
        if self.admitted_nodes:
            return "accepted"
        if self.last_query_status == "locally_prepared":
            return "locally_prepared"
        return "unknown"

    @property
    def decision_committed(self):
        return self.outcome == "committed"

    @property
    def fulfillment_confirmed(self):
        return self.outcome == "committed" and bool(self.fulfillment_refs)

    @property
    def confirmed_rejection(self):
        return self.outcome == "rejected"

    def merge(self, newer):
        """Keep learned finality when a later query is unavailable or loses read permission."""
        if type(newer) is not Observation or self.operation != newer.operation:
            raise ContractError("observations concern different operations")
        if self.decision_ref and newer.decision_ref and (self.decision_ref, self.outcome, self.position) != (newer.decision_ref, newer.outcome, newer.position):
            raise ContractError("conflicting finality requires isolation")
        decided = self if self.decision_ref else newer
        union = lambda a, b: tuple(sorted(set(a) | set(b)))
        return Observation(self.operation, decided.decision_ref, decided.outcome, decided.position,
                           union(self.admitted_nodes, newer.admitted_nodes),
                           union(self.installed_nodes, newer.installed_nodes),
                           union(self.fulfillment_refs, newer.fulfillment_refs), newer.last_query_status)


def verify_result(value, verifier: Callable[[dict, VerificationContext], bool],
                  context: VerificationContext):
    """Check shape then delegate all proofs. The verifier must validate original profile bytes.

    Calling code owns trusted verifier selection. Observation is a convenience value, not a
    sandbox boundary, and must never be accepted as authority from an untrusted plugin.
    """
    import copy
    if not callable(verifier) or type(context) is not VerificationContext:
        raise ContractError("host-selected verifier and verification context are required")
    context.validate()
    # Isolate caller and verifier mutations from validation and the returned immutable view.
    errors = validate_result(value)
    if errors:
        raise ContractError("; ".join(errors))
    frozen_input = copy.deepcopy(value)
    context = copy.deepcopy(context)
    expected = dict(zip(OP_FIELDS, context.expected_operation))
    if frozen_input["operation"] != expected:
        raise ContractError("operation differs from trusted host context")
    errors = validate_result(frozen_input)
    if errors:
        raise ContractError("; ".join(errors))
    trusted_roots = set(context.trusted_roots)
    verified_decision = None
    for proof in frozen_input["evidence"]:
        if (proof["operation"]["domain"], proof["proof_family"], proof["root_ref"]) not in trusted_roots:
            raise ContractError("proof family or trust root is not configured")
        if proof["proof_family"] != ALLOWED_FAMILY_BY_KIND[proof["kind"]]:
            raise ContractError("proof family is incompatible with evidence kind")
        if proof["position"] is not None and context.minimum_position is not None and proof["position"] < context.minimum_position:
            raise ContractError("proof is below the trusted read floor")
        try:
            accepted = verifier(copy.deepcopy(proof), context)
        except Exception as exc:
            raise ContractError("evidence verifier failed closed") from exc
        if proof["kind"] == "decision":
            if type(accepted) is not VerifiedDecision or type(accepted.semantic) is not dict:
                raise ContractError("decision verifier must return authenticated semantic fields")
            semantic = copy.deepcopy(accepted.semantic)
            if semantic.get("profile") != proof["operation"]["profile"] or semantic.get("domain") != proof["operation"]["domain"]:
                raise ContractError("verified decision scope differs from operation")
            if semantic.get("position") != proof["position"] or semantic.get("outcome") != proof["outcome"]:
                raise ContractError("verified decision fields differ from evidence")
            if semantic.get("operation_ref") != operation_reference(proof["operation"]):
                raise ContractError("verified decision does not bind the complete operation")
            if context.expected_history_id is None or context.expected_config_ref is None:
                raise ContractError("trusted history and configuration are required for a decision")
            if semantic.get("history_id") != context.expected_history_id or semantic.get("config_ref") != context.expected_config_ref:
                raise ContractError("verified decision differs from trusted history or configuration")
            verified_decision = decision_reference(semantic)
        elif accepted is not True:
            raise ContractError("evidence verification refused")
    proofs = frozen_input["evidence"]
    decision = next((p for p in proofs if p["kind"] == "decision"), None)
    return Observation(tuple(frozen_input["operation"][k] for k in OP_FIELDS),
                       verified_decision if decision else None,
                       decision["outcome"] if decision else None,
                       decision["position"] if decision else None,
                       tuple(sorted({p["node"] for p in proofs if p["kind"] == "admission"})),
                       tuple(sorted({p["node"] for p in proofs if p["kind"] == "installation"})),
                       tuple(sorted({p["ref"] for p in proofs if p["kind"] == "fulfillment"})),
                       frozen_input["status"])
