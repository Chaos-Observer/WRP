"""Check public evidence references in a source export, without Git or private logs."""
import json
from pathlib import Path, PureWindowsPath
import re
from urllib.parse import unquote

ROOT = Path(__file__).resolve().parents[2]
SUMMARIES = ROOT / "specs/validation/summaries"
LINK = re.compile(r"\]\(([^)\s]+)(?:\s+[^)]*)?\)")


def load(path):
    return json.loads(path.read_text(encoding="utf-8"))


def local(base, name):
    """Reject private archives even on a developer machine where they exist."""
    name = unquote(name)
    if not name or "\\" in name or PureWindowsPath(name).anchor or ":" in name:
        raise ValueError(f"non-portable reference {name!r}")
    path = (base / name).resolve()
    rel = path.relative_to(ROOT)
    if "artifacts" in (part.casefold() for part in rel.parts) or not path.exists():
        raise ValueError(f"missing or private reference {rel}")
    return path


def check_summary(summary):
    expected = {"schema", "source_sha256", "scope", "establishes_full_acceptance", "observations"}
    if (not isinstance(summary, dict) or set(summary) != expected
            or summary["schema"] != "wrp-archived-summary/1"
            or summary["establishes_full_acceptance"] is not False
            or not isinstance(summary["scope"], str) or not summary["scope"].strip()
            or not isinstance(summary["source_sha256"], str)
            or not re.fullmatch("[0-9a-f]{64}", summary["source_sha256"])
            or not isinstance(summary["observations"], dict) or not summary["observations"]):
        raise ValueError("invalid or unscoped archival summary")


def main():
    architecture = load(ROOT / "specs/architecture/v1.2.json")
    release = load(ROOT / "specs/release/v1-design-plan.json")
    refs = {item["path"] for row in architecture["requirements"] for item in row["current_evidence"]}
    refs.update(item for row in release["requirements"] for item in row["evidence"])
    refs.update(release["baseline"])
    paths = {local(ROOT, name) for name in refs}
    docs = [ROOT / "README.md", *sorted((ROOT / "docs/current/architecture").glob("*.md"))]
    for doc in docs:
        for target in LINK.findall(doc.read_text(encoding="utf-8")):
            name = target.split("#", 1)[0].split("?", 1)[0]
            if name and not name.startswith(("https://", "http://", "mailto:")):
                paths.add(local(doc.parent, name))
    summaries = sorted(SUMMARIES.glob("*.json"))
    if not summaries or not paths.intersection(summaries):
        raise AssertionError("public evidence summaries are missing or detached")
    for path in summaries:
        try:
            check_summary(load(path))
        except ValueError as exc:
            raise AssertionError(path.name) from exc
    example = load(summaries[0])
    for change in ({"scope": " "}, {"source_sha256": "bad"}, {"observations": {}},
                   {"establishes_full_acceptance": True}):
        try:
            check_summary({**example, **change})
        except ValueError:
            continue
        raise AssertionError(f"accepted invalid summary: {change}")
    print(f"PASS portable catalogs, {len(refs)} references, {len(docs)} documents, "
          f"{len(summaries)} scoped summaries. Raw reports are not verified here.")


if __name__ == "__main__":
    main()
