"""Candidate call observations, false-success refusal, bounded data and immutable merge."""
from copy import deepcopy
from itertools import permutations
import json
from pathlib import Path
from jsonschema import Draft202012Validator
import sys
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from wrp_runtime.call_contract import (CONTRACT, OP_FIELDS, STATUSES, RETRIES, ERRORS,
    EVIDENCE_KINDS, PROOF_FAMILIES, ContractError, Observation, VerificationContext,
    decision_reference, operation_reference, VerifiedDecision, validate_result,
    verify_result as verify_operation_result)

ROOT = Path(__file__).resolve().parents[1]


def refused(callback):
    try:
        callback()
    except ContractError:
        return
    raise AssertionError("invalid contract was accepted")


OPERATION = ("example-profile/1", "example-domain", "example-person", "inventory", "operation-0001", "example-original-body")
CONTEXT = VerificationContext(OPERATION, (("example-domain", "domain-cft/1", "root-domain-A"),
    ("example-domain", "executor/1", "root-executor-A")), 0, "history-A", "config-2")


def verify_result(value, verifier=None, context=CONTEXT):
    if verifier is None:
        verifier = lambda proof, ctx: True
    return verify_operation_result(value, verifier, context)


def main():
    manifest = json.loads((ROOT / "specs/architecture/call-observation-1.json").read_text(encoding="utf-8"))
    schema = json.loads((ROOT / "specs/architecture/call-observation-1.schema.json").read_text(encoding="utf-8"))
    Draft202012Validator.check_schema(schema)
    schema_validator = Draft202012Validator(schema)
    for key, expected in (("contract", CONTRACT), ("operation_fields", list(OP_FIELDS)),
                          ("statuses", list(STATUSES)), ("retry_actions", list(RETRIES)),
                          ("errors", list(ERRORS)), ("evidence_kinds", list(EVIDENCE_KINDS))):
        assert manifest[key] == expected, key
    assert schema["properties"]["status"]["enum"] == list(STATUSES)
    assert schema["properties"]["rejection_scope"]["enum"] == [None, "request", "ordered"]
    assert schema["properties"]["retry"]["enum"] == list(RETRIES)
    assert schema["$defs"]["operation"]["required"] == list(OP_FIELDS)
    assert schema["$defs"]["evidence"]["properties"]["kind"]["enum"] == list(EVIDENCE_KINDS)
    assert schema["$defs"]["evidence"]["properties"]["proof_family"]["enum"] == list(PROOF_FAMILIES)
    assert schema["$defs"]["operation"]["properties"]["key"]["maxLength"] == 1024
    assert schema["$defs"]["operation"]["properties"]["key"]["x-maxUtf8Bytes"] == 4096
    assert manifest["scope"].startswith("logical views")
    stable_vectors=manifest["decision_reference_vectors"]
    assert len(stable_vectors)==1
    stable_vector=stable_vectors[0]
    assert len(stable_vector["proof_locators"])==2 and stable_vector["proof_sets"][0]!=stable_vector["proof_sets"][1]
    assert decision_reference(stable_vector["semantic"])==stable_vector["expected_reference"]
    fixtures = {v["id"]: v["value"] for v in manifest["valid"]}
    # Fixture verifier only. Real adapters must verify original bytes, root and configuration.
    seen = []
    def fixture_semantic(p, **changes):
        semantic=dict(profile=p["operation"]["profile"],domain=p["operation"]["domain"],
            history_id="history-A",config_ref="config-2",position=p["position"],
            operation_ref=operation_reference(p["operation"]),outcome=p["outcome"],
            effect_ref="effect-1",state_root="state-3",rules_ref="rules-9")
        semantic.update(changes)
        return semantic
    def fixture_verifier(p, ctx):
        seen.append(p["ref"])
        if p["kind"] == "decision":
            return VerifiedDecision(fixture_semantic(p))
        return True
    for v in fixtures.values():
        assert schema_validator.is_valid(v), (v, list(schema_validator.iter_errors(v)))
        assert not validate_result(v), validate_result(v)
        result = verify_result(v, fixture_verifier)
        assert result.decision_committed == (v["status"] in ("decided", "installed", "fulfilled"))
        assert result.fulfillment_confirmed == (v["status"] == "fulfilled")
        assert result.confirmed_rejection == (v["status"] == "rejected" and bool(v["evidence"]))
    schema_negatives = []
    def schema_bad(name, fixture, mutation):
        candidate = deepcopy(fixtures[fixture]); mutation(candidate)
        if schema_validator.is_valid(candidate):
            raise AssertionError("JSON Schema accepted " + name)
        schema_negatives.append(name)
    schema_bad("top-level extra field", "local", lambda v: v.update(unlisted=True))
    schema_bad("missing operation member", "local", lambda v: v["operation"].pop("key"))
    schema_bad("unknown status", "local", lambda v: v.update(status="success"))
    schema_bad("overlong operation key", "local", lambda v: v["operation"].update(key="x"*1025))
    schema_bad("too many evidence entries", "decision", lambda v: v.update(evidence=v["evidence"]*33))
    schema_bad("extra nested evidence field", "decision", lambda v: v["evidence"][0].update(extra=True))
    schema_bad("negative decision position", "decision", lambda v: v["evidence"][0].update(position=-1))
    schema_bad("invalid error object", "unknown", lambda v: v["error"].update(message="leak"))
    tests = []
    def bad(name, fixture, mutation):
        candidate = deepcopy(fixtures[fixture])
        mutation(candidate)
        if not validate_result(candidate):
            raise AssertionError(name)
        refused(lambda: verify_result(candidate, fixture_verifier))
        tests.append(name)
    bad("unknown fields", "local", lambda v: v.update(silent_success=True))
    bad("contract", "local", lambda v: v.update(contract="other"))
    bad("missing rejection scope", "request-refused-without-finality", lambda v: v.update(rejection_scope=None))
    bad("ordered rejection cannot be implicit", "ordered-rejection", lambda v: v.update(rejection_scope="request"))
    bad("request refusal cannot claim finality", "request-refused-without-finality", lambda v: v.update(rejection_scope="ordered"))
    bad("missing evidence", "decision", lambda v: v.update(evidence=[]))
    bad("accepted is not decided", "accepted", lambda v: v.update(status="decided", retry="none"))
    bad("admission mandatory", "accepted", lambda v: v.update(evidence=[]))
    bad("unsafe unknown retry", "unknown", lambda v: v.update(retry="same_request"))
    bad("unsafe accepted retry", "accepted", lambda v: v.update(retry="refresh_context"))
    bad("decided replay", "decision", lambda v: v.update(retry="same_request"))
    bad("local retry", "local", lambda v: v.update(retry="query_original"))
    bad("rejection reason", "preflight-rejection", lambda v: v.update(error=None))
    bad("reason code", "unknown", lambda v: v["error"].update(code="new implicit success"))
    bad("negative delay", "unknown", lambda v: v["error"].update(retry_after_ms=-1))
    bad("bool delay", "unknown", lambda v: v["error"].update(retry_after_ms=True))
    bad("error fields", "unknown", lambda v: v["error"].update(message="implicit"))
    bad("error type", "unknown", lambda v: v.update(error=[]))
    bad("unknown state", "unknown", lambda v: v.update(status="success"))
    bad("retry type", "unknown", lambda v: v.update(retry=[]))
    bad("status type", "unknown", lambda v: v.update(status=[]))
    bad("proof unknown kind", "decision", lambda v: v["evidence"][0].update(kind="health"))
    bad("proof root malformed", "decision", lambda v: v["evidence"][0].update(root_ref=[]))
    bad("proof kind type", "decision", lambda v: v["evidence"][0].update(kind=[]))
    bad("proof missing fields", "decision", lambda v: v["evidence"][0].pop("ref"))
    bad("proof empty ref", "decision", lambda v: v["evidence"][0].update(ref=""))
    bad("duplicate proof", "decision", lambda v: v["evidence"].append(deepcopy(v["evidence"][0])))
    bad("bool position", "decision", lambda v: v["evidence"][0].update(position=True))
    bad("negative position", "decision", lambda v: v["evidence"][0].update(position=-1))
    bad("oversized position", "decision", lambda v: v["evidence"][0].update(position=2**63))
    bad("false committed rejection", "ordered-rejection", lambda v: v["evidence"][0].update(outcome="committed"))
    bad("false successful decision", "decision", lambda v: v["evidence"][0].update(outcome="rejected"))
    bad("proof attached to unknown", "decision", lambda v: v.update(status="unknown", retry="query_original"))
    bad("effect lacking decision", "installed", lambda v: v["evidence"].pop(0))
    bad("no installation", "installed", lambda v: v["evidence"].pop())
    bad("wrong installation decision", "installed", lambda v: v["evidence"][1].update(decision_ref="other"))
    bad("wrong install position", "installed", lambda v: v["evidence"][1].update(position=4))
    bad("install node absent", "installed", lambda v: v["evidence"][1].update(node=None))
    bad("fulfill lacking decision", "fulfilled", lambda v: v["evidence"].pop(0))
    bad("no fulfillment", "fulfilled", lambda v: v["evidence"].pop())
    bad("wrong executor decision", "fulfilled", lambda v: v["evidence"][1].update(decision_ref="other"))
    bad("admission claims order", "accepted", lambda v: v["evidence"][0].update(position=3))
    bad("admission lacks node", "accepted", lambda v: v["evidence"][0].update(node=None))
    bad("decision claims node", "decision", lambda v: v["evidence"][0].update(node="a"))
    bad("decision claims effect parent", "decision", lambda v: v["evidence"][0].update(decision_ref="other"))
    bad("effect claims outcome", "fulfilled", lambda v: v["evidence"][1].update(outcome="committed"))
    bad("decided understates installation", "installed", lambda v: v.update(status="decided"))
    bad("installed understates fulfillment", "fulfilled-with-install", lambda v: v.update(status="installed"))
    bad("accepted understates decision", "decision", lambda v: v.update(status="accepted", retry="query_original"))
    bad("rejection claims install", "installed", lambda v: (v.update(status="rejected", error={"code":"VERSION_CONFLICT","retry_after_ms":None}), v["evidence"][0].update(outcome="rejected")))
    bad("too many proofs", "decision", lambda v: v.update(evidence=v["evidence"]*33))
    for field in OP_FIELDS:
        bad("swapped " + field, "decision", lambda v, f=field: v["evidence"][0]["operation"].update({f:"other"}))
        bad("empty " + field, "local", lambda v, f=field: v["operation"].update({f:" "}))
    bad("invalid unicode", "local", lambda v: v["operation"].update(key="\ud800"))
    bad("oversized string", "local", lambda v: v["operation"].update(key="a"*4097))
    bad("float", "local", lambda v: v["operation"].update(key=1.2))
    bad("nonstring object key", "local", lambda v: v["operation"].update({1:"value"}))
    nested = []
    for _ in range(20): nested = [nested]
    bad("depth", "local", lambda v: v.update(evidence=nested))
    cycle=[];cycle.append(cycle)
    assert validate_result(cycle)
    refused(lambda: verify_result(cycle, fixture_verifier))
    assert validate_result(None)
    assert validate_result({"a": ["a" * 4000]*30})
    assert validate_result({"a": list(range(257))})
    # The candidate schema counts Unicode code points. The validator applies an explicit UTF-8 byte budget.
    unicode_value=deepcopy(fixtures["local"]);unicode_value["operation"]["key"]="界"*1024
    assert not validate_result(unicode_value)
    unicode_op=tuple(unicode_value["operation"][k] for k in OP_FIELDS)
    unicode_context=VerificationContext(unicode_op,CONTEXT.trusted_roots,0)
    assert not verify_result(unicode_value,context=unicode_context).decision_committed
    over_unicode=deepcopy(fixtures["local"]);over_unicode["operation"]["key"]="界"*1025
    assert validate_result(over_unicode)
    wrong_context=VerificationContext(tuple(list(CONTEXT.expected_operation[:4])+["other"]+list(CONTEXT.expected_operation[5:])),CONTEXT.trusted_roots,0)
    refused(lambda: verify_result(fixtures["decision"],context=wrong_context))
    wrong_root=VerificationContext(CONTEXT.expected_operation,(("example-domain","domain-cft/1","different-root"),),0,"history-A","config-2")
    refused(lambda: verify_result(fixtures["decision"],context=wrong_root))
    wrong_family=deepcopy(fixtures["decision"]);wrong_family["evidence"][0].update(proof_family="executor/1",root_ref="root-executor-A")
    assert not validate_result(wrong_family)
    refused(lambda: verify_result(wrong_family))
    wrong_domain_root=VerificationContext(CONTEXT.expected_operation,
        (("other-domain","domain-cft/1","root-domain-A"),("example-domain","executor/1","root-executor-A")),0,"history-A","config-2")
    refused(lambda: verify_result(fixtures["decision"],fixture_verifier,wrong_domain_root))
    stale_floor=VerificationContext(CONTEXT.expected_operation,CONTEXT.trusted_roots,4,"history-A","config-2")
    refused(lambda: verify_result(fixtures["decision"],context=stale_floor))
    stale_config=VerificationContext(CONTEXT.expected_operation,CONTEXT.trusted_roots,0,"history-A","config-3")
    refused(lambda: verify_result(fixtures["decision"],fixture_verifier,stale_config))
    stale_history=VerificationContext(CONTEXT.expected_operation,CONTEXT.trusted_roots,0,"history-old","config-2")
    refused(lambda: verify_result(fixtures["decision"],fixture_verifier,stale_history))
    try:VerificationContext(CONTEXT.expected_operation,(),0,"history-A","config-2").validate()
    except ContractError:pass
    else:raise AssertionError("empty trusted root set accepted")
    # Same semantic decision produces the same reference regardless of certificate bytes or signer set.
    op=fixtures["local"]["operation"]
    semantic=dict(profile=op["profile"],domain=op["domain"],history_id="history-A",config_ref="config-2",position=3,
                  operation_ref=operation_reference(op),outcome="committed",effect_ref="effect-1",state_root="state-3",rules_ref="rules-9")
    stable=decision_reference(semantic)
    cert_left=["vote-a","vote-b"];cert_right=["vote-b","vote-c"]
    assert decision_reference(semantic)==stable and cert_left!=cert_right
    for field,value in (("history_id","history-B"),("config_ref","config-3"),("operation_ref","operation-other"),
                        ("outcome","rejected"),("effect_ref","effect-2"),("state_root","state-4"),("rules_ref","rules-10")):
        assert decision_reference(dict(semantic,**{field:value})) != stable, field
    for bad_input in ({k:v for k,v in semantic.items() if k!="state_root"},dict(semantic,position=True),dict(semantic,domain="\ud800")):
        refused(lambda v=bad_input: decision_reference(v))
    # Missing, nonboolean, failing and mutating verifiers cannot manufacture an outcome.
    refused(lambda: verify_operation_result(fixtures["decision"], None, CONTEXT))
    refused(lambda: verify_result(fixtures["decision"], lambda p, ctx: False))
    refused(lambda: verify_result(fixtures["decision"], lambda p, ctx: 1))
    refused(lambda: verify_result(fixtures["decision"], lambda p, ctx: True))
    def raises(p, ctx): raise RuntimeError("bad proof")
    refused(lambda: verify_result(fixtures["decision"], raises))
    before=deepcopy(fixtures["installed"])
    def mutate(p, ctx):
        semantic=fixture_semantic(p) if p["kind"] == "decision" else None
        p["operation"]["key"]="different"
        return VerifiedDecision(semantic) if semantic is not None else True
    value=verify_result(fixtures["installed"], mutate)
    assert value.operation[4] == before["operation"]["key"] and fixtures["installed"]==before
    # All delivery orders preserve finality and named-node facts. New local denial never erases it.
    observations=[verify_result(fixtures[k], fixture_verifier) for k in
                  ("local","accepted","decision","installed","fulfilled","unknown","preflight-rejection")]
    deliveries=0
    for ordered in permutations(observations):
        current=ordered[0]
        for v in ordered[1:]: current=current.merge(v)
        assert current.decision_committed and current.fulfillment_confirmed and current.effective_status=="fulfilled" and current.installed_nodes==("node-a",)
        assert current.fulfillment_refs==("execution-1",) and current.position==3
        assert current.merge(current)==current
        deliveries+=1
    rejected=verify_result(fixtures["ordered-rejection"],fixture_verifier)
    refused(lambda: value.merge(rejected))
    same=deepcopy(fixtures["decision"]);same["evidence"][0]["ref"]="decision-alt-proof"
    same_observation=verify_result(same,fixture_verifier)
    original_observation=verify_result(fixtures["decision"],fixture_verifier)
    assert same_observation.decision_ref == original_observation.decision_ref
    assert same_observation.merge(original_observation).decision_committed
    other=deepcopy(fixtures["decision"]);other["evidence"][0]["ref"]="decision-2"
    def changed_semantics(p, ctx):
        if p["kind"] == "decision": return VerifiedDecision(fixture_semantic(p,state_root="state-other"))
        return True
    refused(lambda: original_observation.merge(verify_result(other,changed_semantics)))
    other=deepcopy(fixtures["unknown"]);other["operation"]["key"]="different"
    refused(lambda: value.merge(verify_result(other,fixture_verifier)))
    preflight=verify_result(fixtures["preflight-rejection"], fixture_verifier)
    assert not preflight.confirmed_rejection and preflight.effective_status=="unknown"
    assert value.merge(preflight).decision_committed and value.merge(preflight).effective_status=="installed"
    assert not value.merge(preflight).fulfillment_confirmed
    print(f"PASS {len(fixtures)} schema+logical vectors, {len(schema_negatives)} schema rejects, {len(tests)} semantic rejects, {deliveries} delivery orders, trust-context floors, stable decision references and monotone merge")


if __name__ == "__main__":
    main()
