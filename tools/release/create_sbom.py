"""Create a deterministic SPDX 2.3 source SBOM for WRP conformance tooling.

The result describes repository files and dependencies declared by pyproject.toml.
It does not resolve, download, or claim a lockfile for third-party dependencies.
"""
import argparse
import hashlib
import json
from pathlib import Path
import re
from uuid import NAMESPACE_URL, uuid5

ROOT = Path(__file__).resolve().parents[2]
SPDX = "SPDX-2.3"


def sha256(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def source_files(root=ROOT):
    paths = []
    for folder in ("conformance", "tools", "specs", "docs", "crates", "experiments"):
        base = root / folder
        if not base.is_dir():
            continue
        paths.extend(p for p in base.rglob("*") if p.is_file() and "__pycache__" not in p.parts
                     and p.suffix not in (".pyc", ".pyo"))
    paths.extend(root / name for name in ("pyproject.toml", "LICENSE", "README.md", "AGENTS.md")
                 if (root / name).is_file())
    return sorted(set(paths), key=lambda item: item.relative_to(root).as_posix())


def declared_dependencies(pyproject):
    text = Path(pyproject).read_text(encoding="utf-8")
    values = []
    in_section = False
    for line in text.splitlines():
        if line.startswith("["):
            in_section = line.strip() == "[project.optional-dependencies]"
            continue
        if in_section:
            match = re.match(r"^(\w+)\s*=\s*\[(.*)\]$", line.strip())
            if match:
                for value in re.findall(r'"([^"]+)"', match.group(2)):
                    values.append((match.group(1), value))
    return sorted(set(values))


def build(root=ROOT):
    files = source_files(root)
    file_entries = []
    relationships = []
    root_ref = "SPDXRef-Package-wrp-conformance"
    verification_hashes = []
    for index, path in enumerate(files, 1):
        ref = f"SPDXRef-File-{index:05d}"
        # SHA-1 is mandated by the SPDX 2.3 package verification algorithm.
        # The inventory retains SHA-256 checksums for source integrity.
        verification_hash = hashlib.sha1(path.read_bytes()).hexdigest()
        verification_hashes.append(verification_hash)
        file_entries.append({"SPDXID": ref, "fileName": path.relative_to(root).as_posix(),
                             "checksums": [{"algorithm": "SHA256", "checksumValue": sha256(path)},
                                           {"algorithm": "SHA1", "checksumValue": verification_hash}],
                             "licenseConcluded": "NOASSERTION", "licenseInfoInFiles": ["NOASSERTION"],
                             "copyrightText": "NOASSERTION"})
        relationships.append({"spdxElementId": root_ref, "relationshipType": "CONTAINS", "relatedSpdxElement": ref})
    packages = []
    for index, (group, requirement) in enumerate(declared_dependencies(root / "pyproject.toml"), 1):
        name = requirement.split("<", 1)[0].split(">", 1)[0].split("=", 1)[0].strip()
        ref = f"SPDXRef-Package-dependency-{index:03d}"
        packages.append({"SPDXID": ref, "name": name, "filesAnalyzed": False,
                         "downloadLocation": "NOASSERTION", "licenseConcluded": "NOASSERTION",
                         "licenseDeclared": "NOASSERTION", "externalRefs": [{"referenceCategory": "PACKAGE-MANAGER",
                         "referenceType": "purl", "referenceLocator": f"pkg:pypi/{name}"}],
                         "comment": f"Declared requirement {requirement!r} in pyproject.toml optional-dependencies.{group}. Runtime resolution is outside this manifest."})
        relationships.append({"spdxElementId": root_ref, "relationshipType": "DEPENDS_ON", "relatedSpdxElement": ref})
    relationships.append({"spdxElementId": "SPDXRef-DOCUMENT", "relationshipType": "DESCRIBES",
                          "relatedSpdxElement": root_ref})
    package_verification_code = hashlib.sha1("".join(sorted(verification_hashes)).encode("ascii")).hexdigest()
    # The namespace is deterministic for this exact source inventory. It does not
    # rely on an unowned domain name and changes when any included source changes.
    inventory_digest = hashlib.sha256("\n".join(
        f"{path.relative_to(root).as_posix()}:{sha256(path)}" for path in files
    ).encode("utf-8")).hexdigest()
    return {"spdxVersion": SPDX, "dataLicense": "CC0-1.0", "SPDXID": "SPDXRef-DOCUMENT",
            "name": "wrp-conformance-source", "documentNamespace":
            "urn:uuid:" + str(uuid5(NAMESPACE_URL, "wrp-conformance-source:" + inventory_digest)),
            "creationInfo": {"created": "1970-01-01T00:00:00Z", "creators": ["Organization: WRP contributors"]},
            "packages": [{"SPDXID": root_ref, "name": "wrp-conformance", "versionInfo": "0.1.0a1",
                          "downloadLocation": "NOASSERTION", "licenseConcluded": "Apache-2.0",
                          "licenseDeclared": "Apache-2.0", "filesAnalyzed": True,
                          "licenseInfoFromFiles": ["NOASSERTION"], "copyrightText": "NOASSERTION",
                          "packageVerificationCode": {"packageVerificationCodeValue": package_verification_code}}] + packages,
            "files": file_entries, "relationships": relationships,
            "comment": "Deterministic source inventory. Declared dependencies are not a resolved lockfile or security guarantee."}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    output = args.output.resolve()
    if output.exists():
        parser.error("output already exists")
    if ROOT not in output.parents:
        parser.error("output must be under the workspace")
    output.parent.mkdir(parents=True, exist_ok=True)
    document = build(ROOT)
    with output.open("x", encoding="utf-8", newline="\n") as stream:
        json.dump(document, stream, ensure_ascii=False, indent=2)
        stream.write("\n")
    print(json.dumps({"passed": True, "files": len(document["files"]),
                      "declared_dependencies": len(document["packages"]) - 1,
                      "format": "SPDX-2.3", "output": str(output)}))


if __name__ == "__main__":
    main()
