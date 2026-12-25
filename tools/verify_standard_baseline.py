"""Validate the WRP 1.0 standard baseline and extension registry.

This check is deliberately independent of Rust and network access. It verifies the
machine contract that every implementation can use before a profile is promoted.
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
REGISTRY = ROOT / "specs" / "standards" / "WRP-1.0-extension-registry.json"
SCHEMA = ROOT / "specs" / "standards" / "WRP-1.0-extension-registry.schema.json"
BASELINE = ROOT / "specs" / "standards" / "WRP-1.0-baseline.md"
SEMVER = re.compile(r"^[0-9]+\.[0-9]+\.[0-9]+(?:-[0-9A-Za-z.-]+)?$")
PROFILE = re.compile(r"^(wrp(?:\.experimental|\.private)?|org\.[A-Za-z0-9_.-]+)(?:\.[a-z0-9-]+)+/[0-9]+(?:\.[0-9]+){0,2}$")
ERROR = re.compile(r"^[A-Z][A-Z0-9_-]+$")


class Failure(Exception):
    pass


def load_json(path: Path) -> Any:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except Exception as exc:
        raise Failure(f"invalid JSON {path.relative_to(ROOT)}: {exc}") from exc


def require(condition: bool, message: str) -> None:
    if not condition:
        raise Failure(message)


def check_unique(items: list[dict[str, Any]], field: str, label: str) -> None:
    values = [item.get(field) for item in items]
    require(all(isinstance(value, str) and value for value in values), f"{label} has an empty {field}")
    duplicates = sorted({value for value in values if values.count(value) > 1})
    require(not duplicates, f"{label} contains duplicate {field}: {duplicates}")


def check_file_list(profile: dict[str, Any], field: str, require_nonempty: bool = True) -> None:
    values = profile.get(field)
    require(isinstance(values, list), f"{profile['id']} must declare {field}")
    if require_nonempty:
        require(values, f"{profile['id']} must declare at least one {field}")
    for value in values:
        require(isinstance(value, str) and value, f"{profile['id']} has invalid {field} entry")
        target = ROOT / value
        require(target.is_file(), f"{profile['id']} references missing {field} file {value}")
        if value.endswith(".json"):
            load_json(target)


def validate_registry(registry: dict[str, Any]) -> list[str]:
    require(registry.get("schema") == "wrp-standard-extension-registry/1", "registry schema mismatch")
    require(SEMVER.fullmatch(registry.get("standard_version", "")), "standard_version must be semver")
    require(registry.get("release_channel") in {"experimental", "preview", "stable"}, "invalid release channel")
    for required in ("namespaces", "profiles", "capabilities", "error_codes", "evidence_types", "storage_migrations", "transport_profiles", "conformance_levels", "release_gates", "unknown_policy"):
        require(required in registry, f"registry missing {required}")

    namespaces = registry["namespaces"]
    check_unique(namespaces, "id", "namespaces")
    namespace_ids = {item["id"] for item in namespaces}
    require("wrp" in namespace_ids, "reserved wrp namespace is missing")
    for namespace in namespaces:
        require(namespace.get("kind") in {"reserved", "experimental", "private"}, f"invalid namespace kind for {namespace.get('id')}")

    profiles = registry["profiles"]
    check_unique(profiles, "id", "profiles")
    profile_ids = {item["id"] for item in profiles}
    for profile in profiles:
        identifier = profile.get("id", "")
        require(PROFILE.fullmatch(identifier), f"invalid profile id {identifier}")
        require(profile.get("status") in {"normative", "candidate", "experimental", "deprecated"}, f"invalid status for {identifier}")
        require(profile.get("kind"), f"{identifier} has no kind")
        check_file_list(profile, "positive_vectors")
        check_file_list(profile, "negative_vectors")
        require(profile.get("migration"), f"{identifier} has no migration policy")
        namespace = identifier.split("/", 1)[0].rsplit(".", 1)[0] if identifier.startswith("wrp.") else identifier.split("/", 1)[0]
        if identifier.startswith("wrp.experimental."):
            require("wrp.experimental" in namespace_ids, f"experimental profile {identifier} has no namespace")
        elif identifier.startswith("wrp.private."):
            require("wrp.private" in namespace_ids, f"private profile {identifier} has no namespace")
        elif identifier.startswith("wrp."):
            require("wrp" in namespace_ids, f"profile {identifier} has no reserved namespace")
        if profile.get("schema") is not None:
            target = ROOT / profile["schema"]
            require(target.is_file(), f"{identifier} references missing schema {profile['schema']}")
            load_json(target)
        for impl in profile.get("implementations", []):
            require((ROOT / impl).exists(), f"{identifier} references missing implementation {impl}")

    capabilities = registry["capabilities"]
    check_unique(capabilities, "id", "capabilities")
    for item in capabilities:
        require(item.get("id", "").startswith("wrp.capability."), f"invalid capability namespace {item.get('id')}")
        require(item.get("class") in {"required", "optional", "conditional"}, f"invalid capability class {item.get('id')}")
        require(item.get("failure"), f"capability {item.get('id')} has no failure behavior")
        if item.get("class") == "conditional":
            require(item.get("condition"), f"conditional capability {item.get('id')} has no condition")

    errors = registry["error_codes"]
    check_unique(errors, "id", "error_codes")
    error_ids = {item["id"] for item in errors}
    for item in errors:
        require(ERROR.fullmatch(item.get("id", "")), f"invalid error code {item.get('id')}")
        require(isinstance(item.get("retryable"), bool), f"error {item.get('id')} retryable must be boolean")
        require(item.get("meaning"), f"error {item.get('id')} has no meaning")

    for collection, label in ((registry["evidence_types"], "evidence_types"), (registry["storage_migrations"], "storage_migrations"), (registry["transport_profiles"], "transport_profiles"), (registry["conformance_levels"], "conformance_levels"), (registry["release_gates"], "release_gates")):
        check_unique(collection, "id", label)
        for item in collection:
            require(item.get("id"), f"{label} has an empty id")

    for vector_path in (ROOT / "specs" / "standards" / "vectors").glob("*.json"):
        vector = load_json(vector_path)
        require(isinstance(vector.get("cases"), list) and vector["cases"], f"{vector_path.name} has no cases")
        for case in vector["cases"]:
            require(case.get("class") in {"positive", "negative"}, f"{vector_path.name} has invalid case class")
            if case["class"] == "negative":
                require(case.get("expect") in error_ids, f"{vector_path.name} references unknown error {case.get('expect')}")

    account_contract_path = ROOT / "specs/identity/account-authorization-v1-candidate.json"
    account_schema_path = ROOT / "specs/identity/account-authorization-v1-candidate.schema.json"
    account_contract = load_json(account_contract_path)
    account_schema = load_json(account_schema_path)
    require(account_contract.get("schema") == "wrp-identity-account-authorization/1-candidate", "account authorization contract schema mismatch")
    require(account_schema.get("properties", {}).get("schema", {}).get("const") == account_contract["schema"], "account authorization schema does not bind its contract")
    crud = {item.get("operation"): item for item in account_contract.get("crud_contract", [])}
    require({"CreateAccount", "ReadAccount", "UpdateAccount", "DeleteAccount"} <= set(crud), "account CRUD contract must specify create, read, update and delete")
    for operation in ("CreateAccount", "ReadAccount", "UpdateAccount", "DeleteAccount"):
        require(crud[operation].get("authority") and crud[operation].get("current_status") and crud[operation].get("gap"), f"{operation} must declare authority, implementation status and gap")
    authorization = account_contract.get("authorization_model", {})
    require(len(authorization.get("layers", [])) >= 5, "account authorization layers are incomplete")
    require(len(authorization.get("role_catalog", [])) >= 8, "account role catalog is incomplete")
    require(authorization.get("role_inheritance") == "none by default; delegation must name each permission, scope and expiry", "role inheritance policy must deny implicit inheritance")
    require(len(account_contract.get("required_invariants", [])) >= 9, "account authorization invariants are incomplete")
    account_vectors = account_contract.get("conformance", {})
    for key in ("positive_vectors", "negative_vectors"):
        target = ROOT / account_vectors.get(key, "")
        require(target.is_file(), f"account contract missing {key}")
        vector = load_json(target)
        require(vector.get("cases"), f"account {key} has no cases")
    registered_account = next((item for item in profiles if item["id"] == "wrp.identity.account-authorization/1.0.0"), None)
    require(registered_account is not None, "account authorization profile is not registered")
    require(registered_account.get("schema") == "specs/identity/account-authorization-v1-candidate.schema.json", "account profile schema mismatch")

    onboarding_path = ROOT / "specs/identity/account-onboarding-v1-candidate.json"
    onboarding_schema_path = ROOT / "specs/identity/account-onboarding-v1-candidate.schema.json"
    onboarding = load_json(onboarding_path)
    onboarding_schema = load_json(onboarding_schema_path)
    require(onboarding.get("schema") == "wrp-identity-account-onboarding/1-candidate", "account onboarding contract schema mismatch")
    require(onboarding_schema.get("properties", {}).get("schema", {}).get("const") == onboarding["schema"], "account onboarding schema does not bind its contract")
    require(onboarding.get("authority_model", {}).get("global_registry") is False, "account onboarding must not require a global registry")
    require(onboarding.get("anti_abuse_and_connectivity", {}).get("global_sybil_solution") is False, "domain admission must not be misrepresented as global Sybil resistance")
    onboarding_profile = next((item for item in profiles if item["id"] == "wrp.identity.account-onboarding/1.0.0"), None)
    require(onboarding_profile is not None, "account onboarding profile is not registered")
    require(onboarding_profile.get("schema") == "specs/identity/account-onboarding-v1-candidate.schema.json", "account onboarding profile schema mismatch")
    for key in ("positive_vectors", "negative_vectors", "device_positive_vectors", "device_negative_vectors"):
        target = ROOT / onboarding.get("conformance", {}).get(key, "")
        require(target.is_file(), f"account onboarding missing {key}")
        vector = load_json(target)
        require(vector.get("cases"), f"account onboarding {key} has no cases")
    require((ROOT / "tools/test_account_onboarding.py").is_file(), "account onboarding independent verifier is missing")

    module_catalog = registry.get("module_catalog", {})
    catalog_path = ROOT / module_catalog.get("source", "")
    require(catalog_path.is_file(), "module catalog source is missing")
    catalog = load_json(catalog_path)
    catalog_ids = {item.get("id") for item in catalog.get("components", [])}
    expected = set(module_catalog.get("required_modules", []))
    require(expected <= catalog_ids, f"module catalog misses required modules {sorted(expected - catalog_ids)}")
    require(len(catalog_ids) == len(catalog.get("components", [])), "module catalog contains duplicate ids")
    layers = registry.get("architecture_layers", [])
    require([item.get("id") for item in layers] == ["L0-standard", "L1-framework", "L2-runtime", "L3-node", "L4-domain", "L5-replica", "L6-platform"], "architecture layer order is not stable")

    gates = {item["id"] for item in registry["release_gates"]}
    required_gates = {"G01-registry", "G02-wire", "G03-state", "G04-security", "G07-evolution", "G09-release"}
    require(required_gates <= gates, f"missing mandatory release gates {sorted(required_gates - gates)}")
    require(registry["unknown_policy"].get("unknown_field"), "unknown field policy is missing")
    require(registry["unknown_policy"].get("unknown_capability"), "unknown capability policy is missing")
    require(BASELINE.is_file(), "standard baseline markdown is missing")
    require(SCHEMA.is_file(), "registry schema is missing")
    return sorted(profile_ids)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--json", action="store_true", help="emit machine-readable result")
    args = parser.parse_args()
    try:
        registry = load_json(REGISTRY)
        profiles = validate_registry(registry)
    except Failure as exc:
        result = {"status": "FAIL", "error": str(exc)}
        if args.json:
            print(json.dumps(result, ensure_ascii=False))
        else:
            print(f"FAIL: {exc}")
        return 1
    result = {"status": "PASS", "standard_version": registry["standard_version"], "release_channel": registry["release_channel"], "profiles": len(profiles), "modules": len(registry["module_catalog"]["required_modules"]), "gates": len(registry["release_gates"])}
    if args.json:
        print(json.dumps(result, ensure_ascii=False))
    else:
        print(f"PASS: WRP standard baseline {result['standard_version']} with {result['profiles']} profiles, {result['modules']} modules and {result['gates']} release gates")
    return 0


if __name__ == "__main__":
    sys.exit(main())
