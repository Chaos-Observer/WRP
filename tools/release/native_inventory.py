"""Collect locked, target-filtered Cargo dependencies and their license texts."""
from pathlib import Path
import json
import re
from uuid import NAMESPACE_URL, uuid5


def programs(metadata):
    members = set(metadata["workspace_members"])
    names = [
        t["name"] for pkg in metadata["packages"] if pkg["id"] in members
        for t in pkg["targets"] if "bin" in t["kind"]
    ]
    if len(set(names)) != len(names) or not {"wrp-trial", "wrp-world-replica", "wrp-world-client"} <= set(names):
        raise ValueError("incomplete native build")
    if not all(re.fullmatch(r"wrp-[a-z0-9-]+", name) for name in names):
        raise ValueError("unexpected binary name")
    return sorted(names)


def license_texts(package):
    root = Path(package["manifest_path"]).parent
    names = ("license", "licence", "copying", "notice", "unlicense", "copyright")
    files = [p for p in root.iterdir() if p.is_file() and p.name.lower().startswith(names)]
    declared = package.get("license_file")
    if declared:
        files.append(root / declared)
    for path in sorted(set(files)):
        if root.resolve() not in path.resolve().parents or path.stat().st_size > 1024 * 1024:
            raise ValueError("invalid license path")
        yield path.name, path.read_text(encoding="utf-8-sig").strip()


def inventory(meta, target, revision, created, lock_hash):
    """The resolved build graph includes build/dev tools, a superset of linked crates."""
    members = set(meta["workspace_members"])
    packages = sorted(meta["packages"], key=lambda p: (p["name"], p["version"]))
    refs = {p["id"]: f"SPDXRef-Crate-{i:03d}" for i, p in enumerate(packages)}
    scope = (
        "Locked Cargo resolution for " + target + ", including build and test dependencies. "
        "This inventory does not determine which code the linker retained. "
        "Review third-party terms before public distribution."
    )
    notes = ["WRP native dependencies", scope, "Source revision " + revision, "Cargo.lock SHA-256 " + lock_hash, ""]
    sections, entries, links = [], [], []
    for p in packages:
        ref = refs[p["id"]]
        local = p["id"] in members
        license_id = p["license"]
        if not license_id:
            raise ValueError("missing license declaration for " + p["name"])
        license_id = license_id.replace("MIT/Apache-2.0", "MIT OR Apache-2.0")
        entry = {
            "SPDXID": ref, "name": p["name"], "versionInfo": p["version"],
            "licenseDeclared": license_id, "licenseConcluded": "NOASSERTION",
            "copyrightText": "NOASSERTION", "filesAnalyzed": False,
            "downloadLocation": "NOASSERTION",
        }
        if local:
            links.append({"spdxElementId": "SPDXRef-DOCUMENT", "relationshipType": "DESCRIBES",
                          "relatedSpdxElement": ref})
        else:
            if p["source"] != "registry+https://github.com/rust-lang/crates.io-index":
                raise ValueError("review non-registry dependency " + p["name"])
            label = p["name"] + " " + p["version"]
            notes.append(f"{label}  |  {license_id}")
            sections.append("\n== " + label + " ==")
            texts = list(license_texts(p))
            if not texts:
                if "Apache-2.0" not in license_id.split(" OR "):
                    raise ValueError("review undelivered dependency license " + label)
                sections.append("No separate license file supplied in crate. Apache-2.0 option, see LICENSE.")
            for file_name, text in texts:
                sections.extend([file_name, text])
            entry["downloadLocation"] = f"https://crates.io/api/v1/crates/{p['name']}/{p['version']}/download"
            entry["externalRefs"] = [{
                "referenceCategory": "PACKAGE-MANAGER", "referenceType": "purl",
                "referenceLocator": f"pkg:cargo/{p['name']}@{p['version']}",
            }]
        entries.append(entry)
    for node in meta["resolve"]["nodes"]:
        for dep in node["dependencies"]:
            links.append({"spdxElementId": refs[node["id"]], "relationshipType": "DEPENDS_ON",
                          "relatedSpdxElement": refs[dep]})
    doc = {
        "spdxVersion": "SPDX-2.3", "dataLicense": "CC0-1.0", "SPDXID": "SPDXRef-DOCUMENT",
        "name": "wrp-cargo-" + target,
        "documentNamespace": "urn:uuid:" + str(uuid5(NAMESPACE_URL, revision + target + lock_hash)),
        "creationInfo": {"created": created, "creators": ["Tool: wrp-native-inventory-1"]},
        "comment": scope, "packages": entries,
        "relationships": sorted(links, key=lambda link: (link["spdxElementId"], link["relatedSpdxElement"])),
    }
    return {
        "THIRD-PARTY-NOTICES.txt": ("\n".join(notes + sections) + "\n").encode(),
        "sbom.spdx.json": (json.dumps(doc, sort_keys=True, indent=2) + "\n").encode(),
    }
