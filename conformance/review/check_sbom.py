"""Deterministic SPDX source SBOM checks."""
import importlib.util
import hashlib
import json
from pathlib import Path
from tempfile import TemporaryDirectory

ROOT = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location("wrp_sbom", ROOT / "tools/release/create_sbom.py")
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)


def main():
    first = module.build(ROOT)
    second = module.build(ROOT)
    assert first == second
    assert first["spdxVersion"] == "SPDX-2.3"
    assert first["documentNamespace"].startswith("urn:uuid:")
    assert "wrp.online" not in first["documentNamespace"]
    assert first["packages"][0]["licenseDeclared"] == "Apache-2.0"
    assert first["creationInfo"]["created"] == "1970-01-01T00:00:00Z"
    names = [item["fileName"] for item in first["files"]]
    assert names == sorted(names) and len(names) == len(set(names))
    assert all(item["checksums"][0]["algorithm"] == "SHA256" for item in first["files"])
    assert not any("__pycache__" in item["fileName"] or item["fileName"].endswith((".pyc", ".pyo")) for item in first["files"])
    assert any(item["name"] == "cryptography" for item in first["packages"])
    assert all(item["downloadLocation"] == "NOASSERTION" for item in first["packages"])
    assert all(item["relationshipType"] in {"CONTAINS", "DEPENDS_ON", "DESCRIBES"} for item in first["relationships"])
    expected_code = hashlib.sha1("".join(sorted(
        hashlib.sha1((ROOT / item["fileName"]).read_bytes()).hexdigest()
        for item in first["files"])).encode("ascii")).hexdigest()
    assert first["packages"][0]["packageVerificationCode"]["packageVerificationCodeValue"] == expected_code
    assert all(item["filesAnalyzed"] is False for item in first["packages"][1:])
    assert all("versionInfo" not in item for item in first["packages"][1:])
    with TemporaryDirectory() as folder:
        path = Path(folder) / "sbom.json"
        path.write_text(json.dumps(first, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
        assert json.loads(path.read_text(encoding="utf-8")) == first
        fixture = Path(folder) / "source"
        fixture.mkdir()
        (fixture / "pyproject.toml").write_text("[project.optional-dependencies]\n", encoding="utf8")
        source = fixture / "README.md"
        source.write_text("one", encoding="utf8")
        before = module.build(fixture)
        source.write_text("two", encoding="utf8")
        after = module.build(fixture)
        assert before["documentNamespace"] != after["documentNamespace"]
    print("PASS deterministic SPDX 2.3 source SBOM, Apache-2.0 package declaration, SHA-256 inventory, dependency scope and excluded generated files")


if __name__ == "__main__":
    main()
