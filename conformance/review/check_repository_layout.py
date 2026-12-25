"""Verify repository-relative Markdown links in Git and exported source trees."""
from __future__ import annotations

import os
from pathlib import Path, PureWindowsPath
import posixpath
import re
import subprocess
from urllib.parse import unquote

ROOT = Path(__file__).resolve().parents[2]
# Also used without Git, from an archive containing only source inputs.
ROOT_DIRECTORIES = {
    "docs", "crates", "specs", "tools", "conformance", "experiments",
}
REQUIRED = {
    "README.md", "CONTRIBUTING.md", "Cargo.toml", "Cargo.lock",
    "docs/README.md", "docs/current/first-distributed-design.md",
    "docs/current/architecture/modules.md", "docs/current/architecture/module-index.md",
    "docs/current/architecture/module-functions.md",
    "docs/current/architecture/implementation-composition.md",
    "docs/current/release-design/README.md", "specs/README.md",
    "specs/architecture/module-map-v1.json", "specs/architecture/module-contracts-v2-candidate.json",
    "specs/architecture/module-contracts-v2-candidate.schema.json", "specs/release/v1-design-plan.json",
    "crates/wrp-node/README.md", "tools/README.md", "tools/verify.py",
    "crates/wrp-framework/Cargo.toml", "crates/wrp-framework/src/lib.rs",
    "crates/wrp-framework/src/lifecycle.rs", "crates/wrp-node/src/runtime/assembly.rs",
    "crates/wrp-node/src/runtime/host.rs", "crates/wrp-node/src/bin/wrp-trial/plan.rs",
    "crates/wrp-framework/src/operation.rs", "crates/wrp-framework/src/evolution.rs",
    "crates/wrp-node/src/runtime/host/calls.rs", "crates/wrp-node/src/runtime/group/services.rs",
    "crates/wrp-node/src/bin/wrp-trial/create.rs", "crates/wrp-node/src/services/creation/mod.rs",
    "crates/wrp-node/tests/assembly_cli.rs", "crates/wrp-node/tests/creation.rs",
    "crates/wrp-framework/src/workflow.rs", "crates/wrp-node/src/runtime/assembly/applications.rs",
    "crates/wrp-node/src/bin/wrp-trial/quorum.rs", "crates/wrp-node/src/bin/wrp-trial/cross.rs",
    "crates/wrp-node/tests/crossing.rs", "crates/wrp-node/src/bin/wrp-trial/cross/authority.rs",
    "specs/architecture/bilateral-transfer-v1-candidate-vectors.json",
    "specs/architecture/managed-seats-v1-candidate-vectors.json",
    "conformance/node/check_bilateral_transfer_v1.mjs", "conformance/node/check_managed_seats_v1.mjs",
    "tools/verify_module_contracts.py", "tools/test_module_contracts.py",
    "conformance/README.md", "experiments/wrp-link/Cargo.toml",
}
LINK = re.compile(r"\]\(([^)\s]+)(?:\s+[^)]*)?\)")
HEADER = re.compile(r"^#{1,6}\s+(.*?)(?:\s+#+)?\s*$")


def files(root: Path) -> set[str]:
    if (root / ".git").exists():
        data = subprocess.check_output(
            ["git", "ls-files", "--cached", "--others", "--exclude-standard", "-z"], cwd=root
        )
        return {name.decode("utf-8") for name in data.split(b"\0")
                if name and (root / name.decode("utf-8")).is_file()}
    found = {f.name for f in root.iterdir() if f.is_file()}
    for folder in ROOT_DIRECTORIES:
        for directory, children, names in os.walk(root / folder):
            children[:] = [name for name in children if name not in
                           {"target", "__pycache__", "node_modules", ".git", "artifacts"}]
            for name in names:
                found.add((Path(directory) / name).relative_to(root).as_posix())
    return found


def content_lines(markdown: str):
    fence = None
    for number, line in enumerate(markdown.splitlines(), 1):
        block = re.match(r"^ {0,3}(\x60{3,}|~{3,})", line)
        if block:
            token = block[1]
            if fence is None:
                fence = token
            elif token.startswith(fence):
                fence = None
        elif fence is None:
            yield number, line


def anchors(markdown: str) -> set[str]:
    result = set()
    for _, line in content_lines(markdown):
        if heading := HEADER.match(line):
            base = re.sub(r"[^\w -]", "", heading[1].lower()).strip().replace(" ", "-")
            suffix = 0
            name = base
            while name in result:
                suffix += 1
                name = f"{base}-{suffix}"
            result.add(name)
    return result


def target(source: str, link: str, paths: set[str], headings: dict[str, set[str]]):
    text, _, fragment = link.partition("#")
    text = unquote(text.partition("?")[0])
    if "\\" in text or PureWindowsPath(text).anchor or ":" in text:
        raise ValueError(f"absolute or host-specific path {link}")
    name = posixpath.normpath(posixpath.join(posixpath.dirname(source), text)) if text else source
    if name not in paths or name == ".." or name.startswith("../"):
        raise ValueError(f"untracked, wrong case or missing path {name}")
    if fragment and name in headings and unquote(fragment) not in headings[name]:
        raise ValueError(f"unknown heading {name}#{fragment}")
    return name


def verify(root: Path):
    inventory = files(root)
    missing = REQUIRED - inventory
    if missing:
        raise ValueError(f"missing repository entry points {sorted(missing)}")
    paths = inventory.copy()
    folded = {}
    for name in inventory:
        folded_name = name.casefold()
        if folded.setdefault(folded_name, name) != name:
            raise ValueError(f"case collision between {name} and {folded[folded_name]}")
        if not (root / name).is_file():
            raise ValueError(f"missing file {name}")
        paths.update(p.as_posix() for p in Path(name).parents)
    docs = {name: (root / name).read_text(encoding="utf-8")
            for name in inventory if name.endswith(".md")}
    headings = {name: anchors(body) for name, body in docs.items()}
    errors = []
    count = 0
    for source, body in sorted(docs.items()):
        for number, line in content_lines(body):
            for link in LINK.findall(line):
                if link.startswith(("https://", "http://", "mailto:")):
                    continue
                try:
                    target(source, link, paths, headings)
                    count += 1
                except ValueError as exc:
                    errors.append(f"{source}:{number} {exc}")
    if errors:
        raise ValueError("\n".join(errors))
    return len(docs), count


if __name__ == "__main__":
    for bad in ("Docs/README.md", "docs/no-such-file.md", "docs/README.md#absent",
                "../other-repo/README.md", "C:/local/a.md", "artifacts/report.json"):
        try:
            target("README.md", bad, {"docs/README.md"}, {"docs/README.md": {"about"}})
        except ValueError:
            continue
        raise AssertionError(f"invalid link accepted: {bad}")
    documents, references = verify(ROOT)
    print(f"PASS {documents} Markdown documents, {references} local references "
          "(paths, case and heading anchors only)")
