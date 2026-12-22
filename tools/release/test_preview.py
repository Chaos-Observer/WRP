"""Synthetic archive tests. Test files must never be executed as programs."""
from datetime import datetime
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest
from unittest import mock
from zipfile import ZipFile

from check_preview import BASIC, check, safe_name, validate_web
from preview import pack


class PackageTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.bundle = self.root / "bundle"
        self.bundle.mkdir()
        self.info = {
            "schema": "wrp-preview/1", "version": "0.1.0-alpha.11", "signed": False,
            "revision": "a" * 40, "target": "x86_64-pc-windows-msvc", "web": None,
            "channel": "controlled-preview", "programs": ["wrp-trial", "wrp-world-client", "wrp-world-replica"],
        }
        files = {name: b"example" for name in BASIC | {"Verify.ps1", "Check.cmd"}}
        for name in self.info["programs"]:
            files["bin/" + name + ".exe"] = b"never execute"
        self.zip_path = self.root / "example.zip"
        pack(files, self.info, datetime(2026, 1, 1), self.zip_path)
        if os.name == "nt":
            subprocess.run(["tar", "-xf", str(self.zip_path), "-C", str(self.bundle)], check=True)
        else:
            with ZipFile(self.zip_path) as f:
                f.extractall(self.bundle)

    def test_exact_inventory_and_preservation(self):
        self.assertEqual(check(self.bundle)["programs"], 3)
        self.assertFalse(check(self.bundle)["smoke"])
        self.assertEqual(check(self.bundle)["revision"], self.info["revision"])
        (self.bundle / "NOTICE").unlink()
        with self.assertRaises(ValueError):
            check(self.bundle)

    def test_no_execution_if_hash_fails_or_payload_changes(self):
        with mock.patch("check_preview.subprocess.run") as launch:
            extra = self.bundle / "bin/other.exe"
            extra.write_bytes(b"unexpected")
            with self.assertRaises(ValueError):
                check(self.bundle, True)
            extra.unlink()
            (self.bundle / "bin/wrp-trial.exe").write_bytes(b"changed")
            with self.assertRaises(ValueError):
                check(self.bundle, True)
            launch.assert_not_called()

    def test_reject_unsafe_paths_and_checksum_rewrites(self):
        for name in ("../x", "/abs", "C:/abs", "a\\b", ".env", "a//b", "foo/..", "x:stream",
                     "reserved/NUL.txt", "a/con", "a/aux", "a/a.", "a/COM1.exe", "a/ "):
            self.assertFalse(safe_name(name))
        checks = self.bundle / "SHA256SUMS.txt"
        text = checks.read_text("ascii")
        for broken in [text + text.splitlines()[0] + "\n", text.replace("README.md", "../README.md"),
                       text.replace("NOTICE", "missing"), "", "\n".join(reversed(text.splitlines()))]:
            checks.write_text(broken, encoding="ascii")
            with self.assertRaises(ValueError):
                check(self.bundle)

    def test_web_release_bound_to_clean_matching_sources(self):
        web = self.root / "web"
        web.mkdir()
        data = b"web"
        manifest = {
            "schema": "wrp-static-web-release/1", "signed": False, "version": "0.1.0-alpha.3",
            "sources": {"WRP": self.info["revision"], "WRP-Platform": "b"*40},
            "sourceState": {"WRP": "clean", "WRP-Platform": "clean"},
            "files": [],
        }
        names = ["index.html", "404.html", "world/helios/index.html", "sbom.cdx.json",
                 "static/main-01234567.js", "THIRD-PARTY-NOTICES.txt"]
        paths = {name: web/name for name in names}
        for name in names:
            paths[name].parent.mkdir(parents=True, exist_ok=True)
            paths[name].write_bytes(data)
            manifest["files"].append({"path": name, "bytes": len(data), "sha256": hashlib.sha256(data).hexdigest()})
        target = web/"release-manifest.json"
        paths[target.name] = target
        target.write_text(json.dumps(manifest), encoding="ascii")
        self.assertEqual(validate_web(paths, "a"*40)["revision"], "b"*40)
        with self.assertRaises(ValueError):
            validate_web(paths, "c"*40)
        manifest["sourceState"]["WRP-Platform"] = "modified"
        target.write_text(json.dumps(manifest), encoding="ascii")
        with self.assertRaises(ValueError):
            validate_web(paths, "a"*40)

    @unittest.skipUnless(shutil.which("pwsh"), "PowerShell Core not installed")
    def test_powershell_inventory_and_failure_exit(self):
        script = Path(__file__).with_name("verify_pilot_release.ps1")
        args = ["pwsh", "-NoProfile", "-File", str(script), "-ReleaseDirectory", str(self.bundle)]
        accepted = subprocess.run(args, capture_output=True, timeout=30)
        self.assertEqual(accepted.returncode, 0, accepted.stderr)
        (self.bundle / "bin/untracked.exe").write_bytes(b"unexpected")
        rejected = subprocess.run(args, capture_output=True, timeout=30)
        self.assertNotEqual(rejected.returncode, 0)


if __name__ == "__main__":
    unittest.main()
