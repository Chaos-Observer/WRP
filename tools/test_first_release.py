"""Small offline fixtures for the three-target preview verifier."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
import stat
from tempfile import TemporaryDirectory
import unittest
from zipfile import ZipFile, ZipInfo

if __package__:
    from .release.check_preview import BASIC, SUITE_PROGRAMS, TARGETS, TRIAL_PROFILES, WEB_FILES
    from .release.controlled import PAGES, check_release
    from .verify_nonpublic_readiness import PLAN, validate
else:
    from release.check_preview import BASIC, SUITE_PROGRAMS, TARGETS, TRIAL_PROFILES, WEB_FILES
    from release.controlled import PAGES, check_release
    from verify_nonpublic_readiness import PLAN, validate

VERSION = "0.1.0-alpha.14"
CORE, PORTAL = "a" * 40, "b" * 40
SOURCES = {"WRP": CORE, "WRP-Platform": PORTAL}


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def inventory(files):
    return [{"path": name, "bytes": len(data), "sha256": digest(data)}
            for name, data in files.items()]


def sums(files):
    return "".join(f"{digest(data)}  {name}\n" for name, data in sorted(files.items())).encode()


def archive(path, names, meta, web=False):
    files = {name: b"synthetic component" for name in sorted(names)}
    info = {**meta, "signed": False, "version": VERSION, "files": inventory(files)}
    files["release-manifest.json" if web else "preview.json"] = json.dumps(info).encode()
    if not web:
        files["SHA256SUMS.txt"] = sums(files)
    with ZipFile(path, "w") as bundle:
        for name, data in files.items():
            entry = ZipInfo(name)
            entry.external_attr = (stat.S_IFREG | 0o644) << 16
            bundle.writestr(entry, data)


class ControlledPreview(unittest.TestCase):
    def setUp(self):
        temp = TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.parent = Path(temp.name)
        self.root = self.parent / VERSION
        self.native = self.root / "native"
        self.native.mkdir(parents=True)
        (self.root / "web").mkdir()
        for name in ("README.md", "release-notes.md", "native/README.md"):
            (self.root / name).write_bytes(b"synthetic notes")
        self.site = f"web/WRP-Platform-{VERSION}-controlled-preview-unsigned-web.zip"
        archive(self.root / self.site, PAGES | WEB_FILES, {
            "schema": "wrp-static-web-release/1", "sources": SOURCES,
            "sourceState": {repo: "clean" for repo in SOURCES}, "trialProfiles": TRIAL_PROFILES,
        }, web=True)
        for target, label in TARGETS.items():
            programs = sorted(SUITE_PROGRAMS)
            suffix = ".exe" if label == "win-x64" else ""
            names = BASIC | {"bin/" + name + suffix for name in programs}
            if suffix:
                names.update({"Check.cmd", "Verify.ps1"})
            archive(self.native / f"WRP-{VERSION}-controlled-preview-unsigned-{label}-native.zip",
                    names, {"schema": "wrp-preview/1", "channel": "controlled-preview",
                            "profile": "release", "programs": programs, "revision": CORE,
                            "public_reachability_tested": False, "target": target, "web": None,
                            "cargo_lock_sha256": "c" * 64})
        self.data = {
            "schema": "wrp-controlled-preview/3", "version": VERSION, "signed": False,
            "production_ready": False, "independent_operators": False, "public_reachability_tested": False,
            "portal": {"source_repository": "WRP-Platform", "source_version": VERSION,
                       "built_from_dist": True, "source_commits": dict(SOURCES),
                       "archive": self.site, "routes": len(PAGES)},
            "native_payload": {"version": VERSION},
        }
        self.rehash()

    def rehash(self):
        self.files = {path.relative_to(self.root).as_posix(): path.read_bytes()
                      for path in self.root.rglob("*") if path.is_file()
                      and path.name not in ("verification.json", "SHA256SUMS.txt")}
        self.data["files"] = inventory(self.files)
        self.save()

    def save(self):
        data = json.dumps(self.data).encode()
        (self.root / "verification.json").write_bytes(data)
        (self.root / "SHA256SUMS.txt").write_bytes(sums({**self.files, "verification.json": data}))

    def test_exact_sources_and_clean_version_required_separately(self):
        result = check_release(self.parent)
        self.assertEqual(check_release(self.root), result)
        result.require_current(CORE, PORTAL, VERSION)
        for args in ((PORTAL, PORTAL, VERSION), (CORE, CORE, VERSION), (CORE, PORTAL, "other")):
            with self.subTest(args=args), self.assertRaises(ValueError):
                result.require_current(*args)

    def test_missing_directory_and_incomplete_newer_candidate(self):
        latest = self.parent / "0.1.0-alpha.20"
        with self.assertRaises(ValueError):
            check_release(latest)
        latest.mkdir()
        with self.assertRaisesRegex(ValueError, "outer metadata"):
            check_release(self.parent)

    def test_explicit_scope_required(self):
        for key in ("signed", "production_ready", "independent_operators", "public_reachability_tested"):
            for value in (True, None, 0):
                self.data[key] = value
                self.save()
                with self.subTest(key=key, value=value), self.assertRaisesRegex(ValueError, key):
                    check_release(self.root)
            self.data[key] = False

    def test_empty_duplicate_and_out_of_scope_entries_rejected(self):
        original = self.data["files"]
        for rows in ([], original[1:], [original[0]] * len(original),
                     [*original[1:], {**original[0], "path": "../elsewhere"}]):
            self.data["files"] = rows
            self.save()
            with self.assertRaises(ValueError):
                check_release(self.root)

    def test_release_notes_and_outer_hashes_checked(self):
        (self.root / "release-notes.md").write_bytes(b"changed")
        with self.assertRaisesRegex(ValueError, "digest mismatch"):
            check_release(self.root)
        self.rehash()
        (self.root / "SHA256SUMS.txt").write_bytes(b"")
        with self.assertRaisesRegex(ValueError, "checksum"):
            check_release(self.root)

    def test_extra_or_missing_payload_rejected_even_with_updated_sums(self):
        extra = self.root / "unexpected.txt"
        extra.write_bytes(b"extra")
        self.rehash()
        with self.assertRaisesRegex(ValueError, "missing or extra"):
            check_release(self.root)
        extra.unlink()
        next(self.native.glob("*.zip")).unlink()
        self.rehash()
        with self.assertRaisesRegex(ValueError, "missing or extra"):
            check_release(self.root)

    def test_outer_metadata_cannot_change_embedded_sources(self):
        self.data["portal"]["source_commits"]["WRP"] = "e" * 40
        self.save()
        with self.assertRaisesRegex(ValueError, "web source"):
            check_release(self.root)

    def test_relabeling_native_zip_is_detected(self):
        first, second = sorted(self.native.glob("*.zip"))[:2]
        first.write_bytes(second.read_bytes())
        self.rehash()
        with self.assertRaisesRegex(ValueError, "native binding"):
            check_release(self.root)


class ReadinessRegister(unittest.TestCase):
    def test_scope_and_sources_are_checked(self):
        plan = json.loads(PLAN.read_text(encoding="utf-8"))
        counts, external = validate(plan)
        self.assertEqual(len(plan["gates"]), sum(counts.values()))
        self.assertIn("WRP-Platform/src/worlds", external)
        first = plan["gates"][0]
        for field, value in (("id", ""), ("status", "done"), ("local_required", 1),
                             ("blocker_class", "unknown"), ("evidence", ["missing.rs"]),
                             ("evidence", ["../outside"]), ("evidence", ["Cargo.toml"] * 2)):
            with self.subTest(field=field, value=value), self.assertRaises(ValueError):
                validate({**plan, "gates": [{**first, field: value}, *plan["gates"][1:]]})


if __name__ == "__main__":
    unittest.main()
