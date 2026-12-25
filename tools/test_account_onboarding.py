"""Independent conformance checks for the account onboarding candidate profile."""

from __future__ import annotations

import copy
import hashlib
import json
from pathlib import Path
import unicodedata

import cbor2
import pytest
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from jsonschema import Draft202012Validator

ROOT = Path(__file__).resolve().parents[1]
SPEC = ROOT / "specs/identity/account-onboarding-v1-candidate.json"
SCHEMA = ROOT / "specs/identity/account-onboarding-v1-candidate.schema.json"
POSITIVE = ROOT / "specs/identity/account-onboarding-v1-vectors.json"
NEGATIVE = ROOT / "specs/identity/account-onboarding-v1-negative-vectors.json"
DEVICE_POSITIVE = ROOT / "specs/identity/device-enrollment-v1-vectors.json"
DEVICE_NEGATIVE = ROOT / "specs/identity/device-enrollment-v1-negative-vectors.json"
PROFILE = "wrp.identity.account-registration/1.0.0"
KEY_PREFIX = b"wrp.identity.key-id/1\x00\x01"


def read_json(path: Path):
    return json.loads(path.read_text(encoding="utf-8"))


def key_id(public_key: bytes) -> bytes:
    if len(public_key) != 32:
        raise ValueError("Ed25519 public key must be 32 bytes")
    return hashlib.sha256(KEY_PREFIX + public_key).digest()


def subject_values(subject: dict) -> list:
    recovery = [
        [bytes.fromhex(member["key_id"]), bytes.fromhex(member["public_key"])]
        for member in subject["recovery_members"]
    ]
    return [
        PROFILE,
        bytes.fromhex(subject["domain_id"]),
        bytes.fromhex(subject["operation_id"]),
        bytes.fromhex(subject["account_id"]),
        subject["expected_policy_epoch"],
        bytes.fromhex(subject["admission_policy_digest"]),
        bytes.fromhex(subject["controller_key_id"]),
        bytes.fromhex(subject["controller_public_key"]),
        subject["recovery_threshold"],
        recovery,
        bytes.fromhex(subject["initial_device_id"]),
        bytes.fromhex(subject["initial_device_key_id"]),
        bytes.fromhex(subject["initial_device_public_key"]),
        subject["initial_device_capabilities"],
        subject["initial_device_expires_at_unix"],
    ]


def validate_shape(values: list, now_unix: int) -> None:
    if len(values) != 15 or values[0] != PROFILE:
        raise ValueError("profile or shape")
    domain, operation, account = values[1], values[2], values[3]
    policy_digest, controller_id, controller_key = values[5], values[6], values[7]
    recovery_threshold, recovery = values[8], values[9]
    device, device_id, device_key, capabilities, expires = values[10:]
    if any(not isinstance(value, bytes) or len(value) != size for value, size in [
        (domain, 32), (operation, 16), (account, 32), (policy_digest, 32),
        (controller_id, 32), (controller_key, 32), (device, 32),
        (device_id, 32), (device_key, 32),
    ]):
        raise ValueError("identifier length")
    if any(value == bytes(len(value)) for value in [domain, operation, account, policy_digest, controller_id, controller_key, device, device_id, device_key]):
        raise ValueError("zero identifier or key")
    if controller_id != key_id(controller_key) or device_id != key_id(device_key):
        raise ValueError("key-id mismatch")
    if type(recovery_threshold) is not int or not isinstance(recovery, list) or not 1 <= recovery_threshold <= len(recovery) <= 32:
        raise ValueError("recovery threshold or size")
    recovery_ids = [member[0] for member in recovery]
    if recovery_ids != sorted(set(recovery_ids)):
        raise ValueError("recovery members must be unique and sorted")
    if controller_id in recovery_ids:
        raise ValueError("controller cannot be its own recovery member")
    if any(len(member) != 2 or len(member[0]) != 32 or len(member[1]) != 32 or member[0] != key_id(member[1]) for member in recovery):
        raise ValueError("invalid recovery key binding")
    if device_id == controller_id or device_id in recovery_ids:
        raise ValueError("initial device key must be independent from authority keys")
    if not isinstance(capabilities, list) or not capabilities or len(capabilities) > 64:
        raise ValueError("capability shape")
    if any(not isinstance(value, str) for value in capabilities):
        raise ValueError("capability must be text")
    encoded_capabilities = [value.encode("utf-8") for value in capabilities]
    if encoded_capabilities != sorted(set(encoded_capabilities)) or any(
        not value or len(value) > 128 or any(unicodedata.category(char) == "Cc" for char in text)
        for text, value in zip(capabilities, encoded_capabilities)
    ):
        raise ValueError("capabilities must be unique, bounded and sorted")
    if type(values[4]) is not int or values[4] < 0:
        raise ValueError("policy epoch")
    if type(expires) is not int or expires <= now_unix:
        raise ValueError("device expiry")


def verify_registration(values: list, proofs: dict, now_unix: int) -> bytes:
    validate_shape(values, now_unix)
    encoded = cbor2.dumps(values, canonical=True)
    controller_key = Ed25519PublicKey.from_public_bytes(values[7])
    controller_key.verify(bytes.fromhex(proofs["controller_signature_hex"]), encoded)
    recovery_proofs = proofs["recovery_signatures_hex"]
    expected_ids = {member[0].hex() for member in values[9]}
    if set(recovery_proofs) != expected_ids or list(recovery_proofs) != sorted(recovery_proofs):
        raise ValueError("missing or extra recovery proof")
    for key_id_bytes, public_key in values[9]:
        Ed25519PublicKey.from_public_bytes(public_key).verify(
            bytes.fromhex(recovery_proofs[key_id_bytes.hex()]), encoded
        )
    Ed25519PublicKey.from_public_bytes(values[12]).verify(
        bytes.fromhex(proofs["initial_device_signature_hex"]), encoded
    )
    return hashlib.sha256(encoded).digest()


def device_subject_values(subject: dict) -> list:
    return [
        "wrp.identity.device-enrollment/1.0.0",
        bytes.fromhex(subject["domain_id"]),
        bytes.fromhex(subject["account_id"]),
        bytes.fromhex(subject["operation_id"]),
        subject["expected_control_epoch"],
        subject["expected_account_revision"],
        bytes.fromhex(subject["device_id"]),
        bytes.fromhex(subject["device_key_id"]),
        bytes.fromhex(subject["device_public_key"]),
        subject["capabilities"],
        subject["expires_at_unix"],
    ]


def verify_device_grant(values: list, context: dict, proofs: dict, now_unix: int) -> bytes:
    if len(values) != 11 or values[0] != "wrp.identity.device-enrollment/1.0.0":
        raise ValueError("device profile or shape")
    if any(not isinstance(value, bytes) or len(value) != size for value, size in [
        (values[1], 32), (values[2], 32), (values[3], 16), (values[6], 32),
        (values[7], 32), (values[8], 32),
    ]):
        raise ValueError("device identifier length")
    if any(value == bytes(len(value)) for value in [values[1], values[2], values[3], values[6], values[7], values[8]]):
        raise ValueError("zero device identifier or key")
    if key_id(values[8]) != values[7]:
        raise ValueError("device key-id mismatch")
    if context["current_domain_id"] != values[1].hex() or context["current_account_id"] != values[2].hex():
        raise ValueError("device grant account scope mismatch")
    if type(context["current_control_epoch"]) is not int or values[4] != context["current_control_epoch"]:
        raise ValueError("stale control epoch")
    if type(context["current_account_revision"]) is not int or values[5] != context["current_account_revision"]:
        raise ValueError("stale account revision")
    capabilities = values[9]
    if not isinstance(capabilities, list) or not capabilities or len(capabilities) > 64 or any(not isinstance(value, str) for value in capabilities):
        raise ValueError("device capability shape")
    encoded_capabilities = [value.encode("utf-8") for value in capabilities]
    if encoded_capabilities != sorted(set(encoded_capabilities)) or any(
        not value or len(value) > 128 or any(unicodedata.category(char) == "Cc" for char in text)
        for text, value in zip(capabilities, encoded_capabilities)
    ):
        raise ValueError("device capabilities must be unique and sorted")
    if type(values[4]) is not int or values[4] < 0 or type(values[5]) is not int or values[5] < 0:
        raise ValueError("device epoch or revision")
    if type(values[10]) is not int or values[10] <= now_unix:
        raise ValueError("device expiry")

    encoded = cbor2.dumps(values, canonical=True)
    controller_signature = proofs.get("controller_signature_hex")
    recovery_signatures = proofs.get("recovery_signatures_hex", {})
    recovery_members = context["recovery_members"]
    recovery_ids = [member["key_id"] for member in recovery_members]
    if type(context["recovery_threshold"]) is not int or not 1 <= context["recovery_threshold"] <= len(recovery_members) <= 32:
        raise ValueError("invalid recovery threshold")
    if recovery_ids != sorted(set(recovery_ids)) or any(
        member["key_id"] != key_id(bytes.fromhex(member["public_key"])).hex()
        for member in recovery_members
    ):
        raise ValueError("invalid current recovery binding")
    controller_public_key = bytes.fromhex(context["controller_public_key"])
    controller_key_id = key_id(controller_public_key).hex()
    if controller_key_id in recovery_ids:
        raise ValueError("controller cannot also be a recovery key")
    if values[7].hex() == controller_key_id or values[7].hex() in recovery_ids:
        raise ValueError("device key must be independent from authority keys")
    if controller_signature is not None:
        if recovery_signatures:
            raise ValueError("controller and recovery proof paths cannot be mixed")
        Ed25519PublicKey.from_public_bytes(bytes.fromhex(context["controller_public_key"])).verify(
            bytes.fromhex(controller_signature), encoded
        )
    else:
        recovery = {member["key_id"]: member["public_key"] for member in recovery_members}
        signature_ids = list(recovery_signatures)
        if signature_ids != sorted(set(signature_ids)):
            raise ValueError("recovery proofs must be unique and sorted")
        if len(recovery_signatures) < context["recovery_threshold"] or not set(recovery_signatures) <= set(recovery):
            raise ValueError("recovery threshold not met")
        for key, signature in recovery_signatures.items():
            Ed25519PublicKey.from_public_bytes(bytes.fromhex(recovery[key])).verify(
                bytes.fromhex(signature), encoded
            )

    Ed25519PublicKey.from_public_bytes(values[8]).verify(
        bytes.fromhex(proofs["new_device_signature_hex"]), encoded
    )
    return hashlib.sha256(encoded).digest()


def test_candidate_schema_and_profile_refs_are_valid():
    profile = read_json(SPEC)
    Draft202012Validator(read_json(SCHEMA)).validate(profile)
    assert profile["status"] == "candidate"
    assert profile["authority_model"]["global_registry"] is False
    assert profile["anti_abuse_and_connectivity"]["global_sybil_solution"] is False
    assert profile["registration"]["profile"] == PROFILE
    assert len(profile["registration"]["signed_subject"]["fields_in_order"]) == 15
    for rel in profile["conformance"].values():
        if isinstance(rel, str) and rel.startswith("specs/"):
            assert (ROOT / rel).is_file(), rel


def test_deterministic_key_id_and_positive_cross_key_proofs():
    vector = read_json(POSITIVE)["cases"][0]
    assert vector["profile"] == PROFILE
    subject = vector["subject"]
    values = subject_values(subject)
    assert key_id(values[7]).hex() == subject["controller_key_id"]
    assert key_id(values[12]).hex() == subject["initial_device_key_id"]
    encoded = cbor2.dumps(values, canonical=True)
    assert encoded.hex() == vector["canonical_cbor_hex"]
    assert hashlib.sha256(encoded).hexdigest() == vector["request_digest_sha256"]
    assert verify_registration(values, vector["proofs"], now_unix=1_900_000_000) == hashlib.sha256(encoded).digest()


def test_negative_vectors_reject_signature_mutation_and_malformed_keys():
    vector = read_json(POSITIVE)["cases"][0]
    good = subject_values(vector["subject"])
    proofs = vector["proofs"]
    negative_ids = {case["id"] for case in read_json(NEGATIVE)["cases"]}
    assert len(negative_ids) == 16

    mutations = {
        "wrong-domain": (1, bytes([0xEE]) * 32),
        "wrong-policy-digest": (5, bytes([0xEF]) * 32),
        "wrong-account-id": (3, bytes([0xFE]) * 32),
        "changed-device-capability": (13, ["social.read", "world.interact", "world.write"]),
        "wrong-device-key-id": (11, bytes([0x01]) * 32),
    }
    for name, (index, replacement) in mutations.items():
        altered = copy.deepcopy(good)
        altered[index] = replacement
        with pytest.raises((ValueError, InvalidSignature)):
            verify_registration(altered, proofs, now_unix=1_900_000_000)

    altered_key_id = copy.deepcopy(good)
    altered_key_id[6] = bytes([0x01]) * 32
    with pytest.raises(ValueError, match="key-id mismatch"):
        validate_shape(altered_key_id, now_unix=1_900_000_000)

    altered_proofs = copy.deepcopy(proofs)
    damaged = bytearray.fromhex(altered_proofs["controller_signature_hex"])
    damaged[0] ^= 0x01
    altered_proofs["controller_signature_hex"] = bytes(damaged).hex()
    with pytest.raises(InvalidSignature):
        verify_registration(good, altered_proofs, now_unix=1_900_000_000)

    altered_proofs = copy.deepcopy(proofs)
    guardian_ids = list(altered_proofs["recovery_signatures_hex"])
    altered_proofs["recovery_signatures_hex"][guardian_ids[0]] = altered_proofs["recovery_signatures_hex"][guardian_ids[1]]
    with pytest.raises(InvalidSignature):
        verify_registration(good, altered_proofs, now_unix=1_900_000_000)

    altered_proofs = copy.deepcopy(proofs)
    del altered_proofs["recovery_signatures_hex"][guardian_ids[0]]
    with pytest.raises(ValueError, match="recovery proof"):
        verify_registration(good, altered_proofs, now_unix=1_900_000_000)

    duplicate = copy.deepcopy(good)
    duplicate[9][1] = duplicate[9][0]
    with pytest.raises(ValueError, match="unique and sorted"):
        validate_shape(duplicate, 1_900_000_000)

    unsorted = copy.deepcopy(good)
    unsorted[9].reverse()
    with pytest.raises(ValueError, match="unique and sorted"):
        validate_shape(unsorted, 1_900_000_000)

    controller_recovery = copy.deepcopy(good)
    controller_recovery[9][0] = [controller_recovery[6], controller_recovery[7]]
    controller_recovery[9].sort(key=lambda member: member[0])
    with pytest.raises(ValueError, match="controller cannot"):
        validate_shape(controller_recovery, 1_900_000_000)

    aliased_device_key = copy.deepcopy(good)
    aliased_device_key[11] = aliased_device_key[6]
    aliased_device_key[12] = aliased_device_key[7]
    with pytest.raises(ValueError, match="independent from authority"):
        validate_shape(aliased_device_key, 1_900_000_000)

    boolean_threshold = copy.deepcopy(good)
    boolean_threshold[8] = True
    with pytest.raises(ValueError, match="recovery threshold"):
        validate_shape(boolean_threshold, 1_900_000_000)

    zero_operation = copy.deepcopy(good)
    zero_operation[2] = bytes(16)
    with pytest.raises(ValueError, match="zero"):
        validate_shape(zero_operation, 1_900_000_000)


def test_device_negative_vectors_are_registered_and_expected():
    vectors = read_json(DEVICE_NEGATIVE)
    assert vectors["schema"] == "wrp-identity-device-enrollment-negative-vectors/1"
    assert vectors["profile"] == "wrp.identity.device-enrollment/1.0.0"
    ids = {case["id"] for case in vectors["cases"]}
    assert len(ids) == len(vectors["cases"])
    assert {"wrong-domain", "stale-epoch", "stale-revision", "insufficient-recovery-threshold", "new-device-proof-missing", "minority-enrollment"} <= ids
    assert all(case.get("expect") and case.get("mutation") for case in vectors["cases"])


def test_expired_device_proof_and_unknown_profile_fail_closed():
    vector = read_json(POSITIVE)["cases"][0]
    subject = subject_values(vector["subject"])
    with pytest.raises(ValueError, match="expiry"):
        validate_shape(subject, now_unix=subject[14])
    unknown = copy.deepcopy(subject)
    unknown[0] = "wrp.identity.account-registration/2.0.0"
    with pytest.raises(ValueError, match="profile"):
        validate_shape(unknown, now_unix=1_900_000_000)


def test_operation_idempotency_never_changes_registration_owner():
    vector = read_json(POSITIVE)["cases"][0]
    values = subject_values(vector["subject"])
    digest = verify_registration(values, vector["proofs"], now_unix=1_900_000_000)
    operations = {}
    accounts = {}

    def commit(operation, actor, account, request_digest):
        previous = operations.get(operation)
        current = (actor, request_digest)
        if previous is not None:
            if previous != current:
                raise ValueError("operation conflict")
            return "replayed"
        if account in accounts:
            raise ValueError("existing authority conflict")
        operations[operation] = current
        accounts[account] = actor
        return "committed"

    operation, account, actor = values[2], values[3], values[6]
    assert commit(operation, actor, account, digest) == "committed"
    assert commit(operation, actor, account, digest) == "replayed"
    with pytest.raises(ValueError, match="operation conflict"):
        commit(operation, actor, account, bytes([0xA5]) * 32)
    with pytest.raises(ValueError, match="existing authority"):
        commit(bytes([0xAA]) * 16, bytes([0xBB]) * 32, account, digest)


def test_device_enrollment_canonical_vectors_verify_controller_or_threshold_path():
    vectors = read_json(DEVICE_POSITIVE)
    assert len(vectors["cases"]) == 2
    for vector in vectors["cases"]:
        values = device_subject_values(vector["subject"])
        encoded = cbor2.dumps(values, canonical=True)
        assert encoded.hex() == vector["canonical_cbor_hex"]
        assert hashlib.sha256(encoded).hexdigest() == vector["request_digest_sha256"]
        assert verify_device_grant(values, vector["account_context"], vector["proofs"], 1_900_000_000) == hashlib.sha256(encoded).digest()
    assert vectors["cases"][0]["proofs"]["controller_signature_hex"] is not None
    assert vectors["cases"][1]["proofs"]["controller_signature_hex"] is None
    assert len(vectors["cases"][1]["proofs"]["recovery_signatures_hex"]) == 2


def test_device_enrollment_rejects_binding_changes_missing_authority_and_expiry():
    vector = read_json(DEVICE_POSITIVE)["cases"][0]
    values = device_subject_values(vector["subject"])
    context = vector["account_context"]
    proofs = vector["proofs"]

    for index, replacement in [(1, bytes([0xEE]) * 32), (2, bytes([0xEF]) * 32), (9, ["social.read", "world.write"])]:
        changed = copy.deepcopy(values)
        changed[index] = replacement
        with pytest.raises((ValueError, InvalidSignature)):
            verify_device_grant(changed, context, proofs, 1_900_000_000)

    missing = copy.deepcopy(proofs)
    missing["controller_signature_hex"] = None
    missing["recovery_signatures_hex"] = {}
    with pytest.raises(ValueError, match="threshold"):
        verify_device_grant(values, context, missing, 1_900_000_000)

    no_device_proof = copy.deepcopy(proofs)
    no_device_proof["new_device_signature_hex"] = bytes(64).hex()
    with pytest.raises(InvalidSignature):
        verify_device_grant(values, context, no_device_proof, 1_900_000_000)

    with pytest.raises(ValueError, match="expiry"):
        verify_device_grant(values, context, proofs, values[10])


def test_device_enrollment_requires_the_exact_current_committed_context():
    vector = read_json(DEVICE_POSITIVE)["cases"][0]
    values = device_subject_values(vector["subject"])
    context = vector["account_context"]
    proofs = vector["proofs"]

    stale_epoch = copy.deepcopy(context)
    stale_epoch["current_control_epoch"] += 1
    with pytest.raises(ValueError, match="stale control epoch"):
        verify_device_grant(values, stale_epoch, proofs, 1_900_000_000)

    stale_revision = copy.deepcopy(context)
    stale_revision["current_account_revision"] += 1
    with pytest.raises(ValueError, match="stale account revision"):
        verify_device_grant(values, stale_revision, proofs, 1_900_000_000)

    wrong_domain = copy.deepcopy(context)
    wrong_domain["current_domain_id"] = bytes([0xEE]) * 32
    with pytest.raises(ValueError, match="scope mismatch"):
        verify_device_grant(values, wrong_domain, proofs, 1_900_000_000)

    overlapping_authority = copy.deepcopy(context)
    overlapping_authority["recovery_members"].append({
        "key_id": key_id(bytes.fromhex(context["controller_public_key"])).hex(),
        "public_key": context["controller_public_key"],
    })
    overlapping_authority["recovery_members"].sort(key=lambda member: member["key_id"])
    with pytest.raises(ValueError, match="controller cannot also be a recovery key"):
        verify_device_grant(values, overlapping_authority, proofs, 1_900_000_000)

    aliased_device_key = copy.deepcopy(values)
    aliased_device_key[7] = key_id(bytes.fromhex(context["controller_public_key"]))
    aliased_device_key[8] = bytes.fromhex(context["controller_public_key"])
    with pytest.raises(ValueError, match="independent from authority"):
        verify_device_grant(aliased_device_key, context, proofs, 1_900_000_000)
