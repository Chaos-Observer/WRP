"""Validate internal asset proposals and the public asset service contract.

Requires jsonschema supplied by the validation environment. Does not install it.
"""
import argparse
from copy import deepcopy
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def main():
    from jsonschema import Draft202012Validator
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--output", type=Path)
    mode.add_argument("--check-only", action="store_true", help="Do not create an evidence directory")
    args = parser.parse_args()
    output = args.output.resolve() if args.output else None
    if output is not None:
        if (ROOT / "artifacts").resolve() not in output.parents:
            parser.error("output must be a new directory inside artifacts")
        output.mkdir(parents=True, exist_ok=False)
    paths = [ROOT / "specs/assets/proposal.schema.json", ROOT / "specs/assets/vectors.json",
             ROOT / "specs/assets/public-proposal.schema.json", ROOT / "specs/assets/public-vectors.json",
             ROOT / "specs/assets/recovery.schema.json", ROOT / "specs/assets/recovery-vectors.json",
             Path(__file__).resolve()]
    def inventory():
        return {p.relative_to(ROOT).as_posix(): hashlib.sha256(p.read_bytes()).hexdigest() for p in paths}
    before = inventory()
    schema, vectors, public_schema, public_vectors, recovery_schema, recovery_vectors = [
        json.loads(p.read_text(encoding="utf-8")) for p in paths[:-1]]
    Draft202012Validator.check_schema(schema)
    validator = Draft202012Validator(schema)
    checks = []
    def check(name, value, accepted):
        actual = validator.is_valid(value)
        checks.append({"name": name, "expected_structurally_valid": accepted, "passed": actual == accepted})
    for step in vectors["steps"]:
        check(step["name"], step["proposal"], True)
    original = vectors["steps"][1]["proposal"]
    invalid = []
    value = deepcopy(original); value["Submit"]["intent"]["operation"] = [0] * 15; invalid.append(value)
    value = deepcopy(original); value["Submit"]["actor"][0] = 256; invalid.append(value)
    value = deepcopy(original); value["Submit"]["intent"]["expected_revision"] = -1; invalid.append(value)
    value = deepcopy(original); value["Submit"]["intent"]["command"]["Issue"]["quantity"] = 2 ** 64; invalid.append(value)
    value = deepcopy(original); value["Submit"]["extra"] = True; invalid.append(value)
    value = deepcopy(original); value["Submit"]["intent"]["command"]["Issue"]["item"] = ""; invalid.append(value)
    invalid.extend([{"Initialize": {"issuers": []}}, {"Initialize": {"issuers": [[1] * 32] * 2}}, {"TickTo": 1}])
    for index, value in enumerate(invalid):
        check(f"invalid-structure-{index}", value, False)

    # Public wire schema and reply schema are independently checked Draft 2020-12 documents.
    reply_schema = public_schema["$defs"]["publicReply"]
    Draft202012Validator.check_schema(public_schema)
    Draft202012Validator.check_schema(reply_schema)
    public_validator = Draft202012Validator(public_schema)
    reply_validator = Draft202012Validator(reply_schema)
    public_checks = []
    def public_check(name, passed, detail=None):
        public_checks.append({"name": name, "passed": bool(passed), **({"detail": detail} if detail else {})})

    for vector in public_vectors["valid"]:
        request = vector["request"]
        reply = vector["reply"]
        public_check(vector["name"] + "-request-schema", public_validator.is_valid(request))
        public_check(vector["name"] + "-reply-schema", reply_validator.is_valid(reply))
        operation = request.get("Submit", {}).get("operation") if isinstance(request, dict) else None
        public_check(vector["name"] + "-frame-key", operation is None or operation == vector["frame_operation"])
        intent = request.get("Submit", request.get("LookupIntent", {})) if isinstance(request, dict) else {}
        if isinstance(request, dict) and "LookupIntent" in request:
            decision = reply.get("Found")
            if decision:
                public_check(vector["name"] + "-exact-replay", decision["operation"] == intent["operation"]
                             and decision["replayed"] is True
                             and int(decision["revision"]) == int(intent["expected_revision"]) + 1)
        for field in ("expected_revision",):
            value = intent.get(field)
            if value is not None:
                public_check(vector["name"] + "-u64-" + field, value.isdigit() and int(value) <= 2**64 - 1)
        action = intent.get("action", {})
        for variant in ("Issue", "Transfer", "Reserve", "Release"):
            if variant in action:
                quantity = action[variant].get("quantity", "")
                public_check(vector["name"] + "-u64-quantity", quantity.isdigit() and int(quantity) <= 2**64 - 1)
        if vector.get("semantic") == "lookup-owner-mismatch":
            public_check(vector["name"] + "-actor-scoped", vector["actor"] != vector["lookup_owner"] and reply == {"Found": None})

    structural_reasons = {"additionalProperties", "unsupported-variant", "decimal-pattern"}
    semantic_reasons = {"u64-range", "frame-key-mismatch", "item-utf8-byte-limit", "item-control-character"}
    for vector in public_vectors["reject"]:
        request = vector["request"]
        structurally_valid = public_validator.is_valid(request)
        reason = vector["reason"]
        if reason in structural_reasons:
            public_check(vector["name"] + "-rejected-structurally", not structurally_valid)
        elif reason in semantic_reasons:
            public_check(vector["name"] + "-well-formed-before-semantic-rejection", structurally_valid)
            if reason == "u64-range":
                intent = request.get("Submit", request.get("LookupIntent", {}))
                numerics = [intent["expected_revision"], *(a["quantity"] for a in intent["action"].values())]
                public_check(vector["name"] + "-rejected-by-u64-bound", any(int(n) > 2**64 - 1 for n in numerics))
            elif reason == "frame-key-mismatch":
                public_check(vector["name"] + "-rejected-by-frame-binding", request["Submit"]["operation"] != vector["frame_operation"] and vector["expected_reply"] == "Invalid")
            elif reason == "item-utf8-byte-limit":
                name = request["Balance"]["item"]
                public_check(vector["name"] + "-rejected-by-utf8-byte-limit", len(name.encode("utf-8")) > 96)
            elif reason == "item-control-character":
                name = request["Balance"]["item"]
                public_check(vector["name"] + "-rejected-by-control-character", any(ord(char) < 32 or 127 <= ord(char) <= 159 for char in name))
        else:
            public_check(vector["name"] + "-known-rejection-reason", False, reason)
    Draft202012Validator.check_schema(recovery_schema)
    recovery = Draft202012Validator(recovery_schema)
    for key in ("identity", "submission"):
        public_check("recovery-shares-public-" + key,
                     recovery_schema["$defs"][key] == public_schema["$defs"][key])
    public_check("recovery-version", recovery_vectors["profile"] == "wrp-asset-recovery-vectors/1")
    public_check("recovery-covers-every-action", {
        next(iter(v["file"]["request"]["Submit"]["action"])) for v in recovery_vectors["valid"]
    } == {"Issue", "Transfer", "Reserve", "Release"})
    public_check("recovery-rejection-stages", {v["stage"] for v in recovery_vectors["reject"]} == {"schema", "semantic"})

    def recovery_semantics(file):
        intent = file["request"]["Submit"]
        action = next(iter(intent["action"].values()))
        name = action["item"]
        return (
            all(number.isascii() and number.isdecimal() and int(number) <= 2**64 - 1
                for number in (intent["expected_revision"], action["quantity"]))
            and name == name.strip()
            and len(name.encode("utf8")) <= 96
            and not any(ord(c) < 32 or 127 <= ord(c) <= 159 for c in name)
            and len(json.dumps(file, ensure_ascii=False, separators=(",", ":")).encode("utf8")) <= 8192
        )

    for accepted, group in ((True, "valid"), (False, "reject")):
        for vector in recovery_vectors[group]:
            file = vector["file"]
            structural = recovery.is_valid(file)
            expected_schema = accepted or vector.get("stage") == "semantic"
            public_check("recovery-" + vector["name"], structural == expected_schema
                         and (structural and recovery_semantics(file)) == accepted)
    checks.extend(public_checks)
    after = inventory()
    report = {"schema": "wrp-asset-contract-evidence/2", "finished_utc": datetime.now(timezone.utc).isoformat(),
              "checks": checks, "source_before": before, "source_after": after,
              "changed_inputs": [p for p in before if before[p] != after[p]],
              "scope": "Independent internal proposal and public request/reply schema checks, plus shared vector semantic checks for u64 range, UTF-8 byte and control limits, frame operation binding, actor-scoped lookup and credential-free recovery envelopes. Runtime authorization and replicated state semantics remain covered by Rust service tests."}
    report["passed"] = all(check["passed"] for check in checks) and not report["changed_inputs"]
    if output is not None:
        (output / "verification.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(json.dumps({"passed": report["passed"], "checks": len(checks)}))
    return 0 if report["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
