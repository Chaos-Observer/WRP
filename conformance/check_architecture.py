"""Architecture coverage and rejection tests. No functional acceptance is implied."""
from copy import deepcopy
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
from verify_architecture import validate, MANIFEST


def main():
    baseline = json.loads((ROOT / MANIFEST).read_text(encoding="utf-8"))
    errors = validate(baseline)
    if errors:
        raise AssertionError(errors)
    mutations = [
        lambda m: m["requirements"].append(deepcopy(m["requirements"][0])),
        lambda m: m["requirements"][0]["scenarios"].append("A99"),
        lambda m: m["scenarios"][0].update(failure_criteria=[]),
        lambda m: m["requirements"][0]["components"].append("C99"),
        lambda m: m["components"][0]["dependencies"].append("C03"),
        lambda m: m["milestones"][0]["dependencies"].append("M06"),
        lambda m: m["requirements"][0].update(document="../outside.md"),
        lambda m: m["requirements"][0].update(document="C:/Windows/win.ini"),
        lambda m: m["requirements"][0].update(document="docs/project/missing.md"),
        lambda m: m["requirements"][0]["current_evidence"][0].update(path="artifacts/missing-result.json"),
        lambda m: m["requirements"][0].update(status="accepted"),
        lambda m: m["requirements"].pop(),
        lambda m: [x.update(interfaces=[i for i in x["interfaces"] if i != "I16"]) for x in m["requirements"]],
        lambda m: m["scenarios"][0].update(status="passed"),
        lambda m: m["scenarios"][0].update(required_evidence_level="L99"),
        lambda m: m["requirements"][0].update(owner="C16"),
        lambda m: m["requirements"][0].update(current_evidence=[]),
        lambda m: m["requirements"][0]["current_evidence"][0].update(proves_full_requirement=True),
        lambda m: m["requirements"][0]["current_evidence"][0].update(scope=" "),
        lambda m: m["requirements"][0].update(milestone="M99"),
        lambda m: m.update(design_version="1.2-frozen"),
        lambda m: m["scenarios"][0].update(legacy_acceptance=["D99"]),
        lambda m: m["components"][0].update(dependencies=["C99"]),
        lambda m: m["requirements"][0].update(current_evidence=["not an object"]),
        lambda m: m["requirements"][0].update(document="docs\\project\\architecture\\protocol.md"),
        lambda m: m["requirements"].append(None),
        lambda m: m["requirements"][0].update(id=["R01"]),
        lambda m: m.update(requirements=None),
        lambda m: m["requirements"][0].update(components=None),
        lambda m: m["requirements"][0].update(status=[]),
        lambda m: m["requirements"][0].update(milestone={}),
        lambda m: m["scenarios"][0].update(required_evidence_level=[]),
        lambda m: m["requirements"][0]["current_evidence"][0].update(kind=[]),
        lambda m: m["requirements"][0].update(title="changed mirror"),
        lambda m: m["scenarios"][0].update(steps=["changed mirror"]),
        lambda m: m["decisions"][0].update(scenarios=["A24"]),
        lambda m: m["decisions"][0].update(scenarios=[[]]),
        lambda m: m["decisions"][0].update(scenarios=None),
        lambda m: m["documents"].append({"bad":"path"}),
        lambda m: m["requirements"][0].update(document=[]),
        lambda m: m["requirements"][0].update(current_evidence=[{"path":[]}]),
        lambda m: m["scenarios"][0].update(steps=[{}]),
        lambda m: m.update(schemas=["../outside.json"]),
        lambda m: m.update(schemas=[]),
        lambda m: m["schemas"].append("specs/architecture/missing.schema.json"),
    ]
    before = json.dumps(baseline, sort_keys=True)
    for index, mutate in enumerate(mutations, 1):
        candidate = deepcopy(baseline)
        mutate(candidate)
        if not validate(candidate):
            raise AssertionError(f"mutation {index} was accepted")
    if validate(None) != ["manifest: expected object"]:
        raise AssertionError("non-object input not rejected")
    if json.dumps(baseline, sort_keys=True) != before:
        raise AssertionError("validation mutated input")
    print(f"PASS architecture catalog, {len(mutations)} rejected mutations and immutable input")


if __name__ == "__main__":
    main()
