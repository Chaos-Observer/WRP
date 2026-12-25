"""Negative and positive tests for the WRP standard baseline validator."""
from __future__ import annotations

import copy
import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
from verify_standard_baseline import Failure, load_json, validate_registry  # noqa: E402

REGISTRY = ROOT / "specs" / "standards" / "WRP-1.0-extension-registry.json"


def base() -> dict:
    return load_json(REGISTRY)


def rejects(mutator) -> None:
    value = base()
    mutator(value)
    try:
        validate_registry(value)
    except Failure:
        return
    raise AssertionError("mutated registry was accepted")


def test_baseline_is_valid() -> None:
    profiles = validate_registry(base())
    # The registry is intentionally extensible. Keep a lower bound so adding a
    # candidate profile does not make this validator stale again, while the
    # profile-specific checks below ensure the current identity additions are
    # actually registered.
    assert len(profiles) >= 11
    ids = {item["id"] for item in base()["profiles"]}
    assert {
        "wrp.identity.account-document/1.0.0",
        "wrp.identity.control-migration/1.0.0",
        "wrp.identity.control-migration.receipt/1.0.0",
    } <= ids


def test_duplicate_profile_rejected() -> None:
    rejects(lambda value: value["profiles"].append(copy.deepcopy(value["profiles"][0])))


def test_missing_namespace_rejected() -> None:
    rejects(lambda value: value["namespaces"].clear())


def test_missing_negative_vector_rejected() -> None:
    rejects(lambda value: value["profiles"][0].update(negative_vectors=[]))


def test_missing_positive_vector_rejected() -> None:
    rejects(lambda value: value["profiles"][0].update(positive_vectors=[]))


def test_invalid_profile_id_rejected() -> None:
    rejects(lambda value: value["profiles"][0].update(id="unscoped-profile/1"))


def test_unknown_error_in_vector_rejected() -> None:
    def mutate(value):
        value["error_codes"] = [item for item in value["error_codes"] if item["id"] != "WRP-ERR-UNKNOWN_REQUIRED"]
    rejects(mutate)


def test_required_capability_has_failure_policy() -> None:
    def mutate(value):
        value["capabilities"][0].pop("failure")
    rejects(mutate)


def test_conditional_capability_requires_condition() -> None:
    def mutate(value):
        next(item for item in value["capabilities"] if item["class"] == "conditional").pop("condition")
    rejects(mutate)


def test_missing_migration_rejected() -> None:
    rejects(lambda value: value["profiles"][0].pop("migration"))


def test_layer_order_rejected() -> None:
    rejects(lambda value: value["architecture_layers"].reverse())


def test_account_profile_registered() -> None:
    assert any(item["id"] == "wrp.identity.account-authorization/1.0.0" for item in base()["profiles"])


def test_account_crud_contract_complete() -> None:
    contract = load_json(ROOT / "specs/identity/account-authorization-v1-candidate.json")
    names = {item["operation"] for item in contract["crud_contract"]}
    assert {"CreateAccount", "ReadAccount", "UpdateAccount", "DeleteAccount"} <= names


def test_account_onboarding_profile_registered_and_scoped() -> None:
    contract = load_json(ROOT / "specs/identity/account-onboarding-v1-candidate.json")
    registry = base()
    profile = next(item for item in registry["profiles"] if item["id"] == "wrp.identity.account-onboarding/1.0.0")
    assert profile["status"] == "candidate"
    assert contract["authority_model"]["global_registry"] is False
    assert contract["anti_abuse_and_connectivity"]["global_sybil_solution"] is False
    assert (ROOT / "tools/test_account_onboarding.py").is_file()


def test_account_permissions_do_not_inherit_across_domains() -> None:
    contract = load_json(ROOT / "specs/identity/account-authorization-v1-candidate.json")
    authorization = contract["authorization_model"]
    assert authorization["role_inheritance"].startswith("none by default")
    assert "never imply authority in another DomainId" in authorization["cross_domain"]


def test_cli_passes() -> None:
    result = subprocess.run([sys.executable, str(ROOT / "tools/verify_standard_baseline.py"), "--json"], cwd=ROOT, text=True, capture_output=True, check=False)
    assert result.returncode == 0, result.stdout + result.stderr
    assert json.loads(result.stdout)["status"] == "PASS"


if __name__ == "__main__":
    tests = [name for name in globals() if name.startswith("test_")]
    for name in tests:
        globals()[name]()
    print(f"PASS: {len(tests)} standard baseline checks")
