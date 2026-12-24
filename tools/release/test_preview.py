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

from catalog import audit, compare_pair
from check_preview import BASIC, SUITE_PAGES, TRIAL_PROFILES, check, digest_reader, safe_name, validate_web
from preview_ci import parse_tag, VERSION
from verify_target import inventory_roundtrip, launch_error
from preview import build_paths, check_build_paths, pack, prepare_variant, remap_flags, variants


class PackageTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.bundle = self.root / "bundle"
        self.bundle.mkdir()
        self.info = {
            "schema": "wrp-preview/1", "version": VERSION, "signed": False,
            "revision": "a" * 40, "target": "x86_64-pc-windows-msvc", "web": None,
            "profile": "release", "public_reachability_tested": False,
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

    def powershell_inventory(self, shell, folder):
        # Read logical source bytes before handing the verifier to either PowerShell engine.
        script = self.root / "verify-pilot.bin"
        script.write_bytes(Path(__file__).with_name("verify_pilot_release.ps1").read_bytes())
        quote = lambda value: "'" + str(value).replace("'", "''") + "'"
        command = ("& ([scriptblock]::Create([IO.File]::ReadAllText(" + quote(script)
                   + "))) -ReleaseDirectory " + quote(folder))
        return subprocess.run([shell, "-NoProfile", "-NonInteractive", "-Command", command],
                              capture_output=True, timeout=30)

    def test_file_verification_streams_and_counts_bytes(self):
        class Input:
            def __init__(self):
                self.blocks = iter([b"a" * 128, b"b" * 65536, b"c" * 3, b""])

            def read(self, size):
                if not 0 < size <= 256 * 1024:
                    raise AssertionError("unbounded read")
                return next(self.blocks)

        data = b"a"*128 + b"b"*65536 + b"c"*3
        self.assertEqual(digest_reader(Input(), len(data)), (len(data), hashlib.sha256(data).hexdigest()))
        with self.assertRaisesRegex(ValueError, "exceeds verification limit"):
            digest_reader(Input(), len(data) - 1)

    def test_preview_requires_an_annotated_tag_matching_branch_head_and_one_portal_commit(self):
        core, portal = "a"*40, "b"*40
        name = "wrp-preview-v" + VERSION
        headers = f"object {core}\ntype commit\ntag {name}\ntagger Fixture <local@example.test> 0 +0000"
        body = "WRP-Platform " + portal
        tag = headers + "\n\n" + body + "\n"
        self.assertEqual(parse_tag(name, tag, core, core), portal)
        for args in [(name, tag, core, portal), (name, tag, portal, portal),
                     (name + "0", tag, core, core), (name, body, core, core),
                     (name, tag.replace("type commit", "type tag"), core, core),
                     (name, tag.replace(portal, "main"), core, core),
                     (name, tag + body, core, core), (name, tag.replace(name, "other"), core, core)]:
            with self.subTest(args=args), self.assertRaises(ValueError):
                parse_tag(*args)

    def test_launcher_errors_are_bounded_and_redacted(self):
        safe = b"Trial stopped (replica_port_in_use). Extra local paths must not escape."
        self.assertEqual(launch_error(safe), "launcher did not become ready (replica_port_in_use)")
        for data in [b"", b"Trial stopped (private_data).", b"untrusted " + safe, b"x"*8192 + b"\n" + safe]:
            self.assertEqual(launch_error(data), "launcher did not become ready")

    def test_native_inventory_gate_requires_independent_devices_and_enforced_issuance(self):
        def echo(view):
            def request(command):
                if "Inventory" in command:
                    return {"Inventory": {"account": view["actor"], "revision": "0", "items": [], "next": None}}
                return {"Confirmed": command}
            return request

        first = {"actor": [1]*32, "world": [3]*32, "enrollment_policy": [4]*32, "grant": {}}
        second = {**first, "actor": [2]*32}
        for other in [first, {**second, "world": [8]*32}, {**second, "enrollment_policy": [5]*32}]:
            with self.assertRaisesRegex(ValueError, "domain mismatch"):
                inventory_roundtrip([(first, echo(first)), (other, echo(other))])
        with self.assertRaisesRegex(ValueError, "issue without grant"):
            inventory_roundtrip([(first, echo(first)), (second, echo(second))])

    def test_cargo_flags_keep_arguments_and_remap_more_specific_prefixes_last(self):
        folder = self.root / "build with spaces"
        env = {"RUSTFLAGS": "-C ignored", "CARGO_ENCODED_RUSTFLAGS": "--cfg\x1fpath=\"two words\"",
               "CARGO_HOME": str(folder / "cargo home")}
        paths = build_paths(folder, None, env)
        remap_flags(env, paths)
        self.assertNotIn("RUSTFLAGS", env)
        flags = env["CARGO_ENCODED_RUSTFLAGS"].split("\x1f")
        self.assertEqual(flags[:2], ["--cfg", 'path="two words"'])
        root = f"--remap-path-prefix={folder.resolve()}=/wrp/source"
        cargo = f"--remap-path-prefix={(folder / 'cargo home').resolve()}=/wrp/cargo"
        self.assertLess(flags.index(root), flags.index(cargo))
        env = {"RUSTFLAGS": "-C debuginfo=0"}
        remap_flags(env, paths)
        self.assertEqual(env["CARGO_ENCODED_RUSTFLAGS"].split("\x1f")[:2], ["-C", "debuginfo=0"])

    def test_rejects_residual_build_paths_in_binary_bytes(self):
        folder = self.root.resolve() / "Example User"
        paths = [(folder, "/wrp/home")]
        for encoding in ("utf-8", "utf-16le"):
            for name in (folder.as_posix() + "/lib.rs", str(folder).upper() + "\\src\\lib.rs"):
                with self.subTest(encoding=encoding), self.assertRaisesRegex(ValueError, "build path"):
                    check_build_paths(b"MZ" + name.encode(encoding), paths, "program")
        check_build_paths(b"MZ/wrp/home/src/lib.rs", paths, "program")

    def test_both_variants_are_planned_before_compilation(self):
        args = self.root, self.info["version"], self.info["target"]
        with self.assertRaises(ValueError):
            variants(*args, None, True)
        both = variants(*args, self.root, True)
        self.assertEqual(both, variants(*args, self.root, False) + variants(*args, None, False))
        both[1][1][1].write_bytes(b"keep")
        with self.assertRaisesRegex(ValueError, "new output"):
            variants(*args, self.root, True)
        self.assertEqual(both[1][1][1].read_bytes(), b"keep")
        self.assertFalse(both[0][1][0].exists())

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
        # Verify both output inventories from one synthetic set of binaries.
        files = {p.relative_to(self.bundle).as_posix(): p.read_bytes()
                 for p in self.bundle.rglob("*") if p.is_file() and p.name not in ("preview.json", "SHA256SUMS.txt")}
        planned = variants(self.root, self.info["version"], self.info["target"], web, True)
        website = {"web/" + name: path.read_bytes() for name, path in paths.items()}
        with mock.patch("preview.host_target", return_value=None):
            for includes_web, out in planned:
                config = dict(self.info, web=validate_web(paths, "a"*40) if includes_web else None)
                _, archive, checked = prepare_variant(self.root, out, datetime(2026, 1, 1), files, config,
                                                       website if includes_web else {})
                self.assertTrue(checked["integrity"])
                with ZipFile(archive) as zipped:
                    self.assertEqual("Play.cmd" in zipped.namelist(), includes_web)
                    self.assertEqual(zipped.read("bin/wrp-trial.exe"), b"never execute")
        self.assertNotIn("Play.cmd", files)
        site = manifest, {name: hashlib.sha256(path.read_bytes()).hexdigest()
                          for name, path in paths.items()}
        native = audit(planned[1][1][0])
        combined = audit(planned[0][1][0])
        args = site, self.info["target"], self.info["version"]
        self.assertEqual(len(compare_pair(native, combined, *args)), 3)
        for name in ("web/index.html", "bin/wrp-trial.exe", "NOTICE"):
            corrupted = combined[0], {**combined[1], name: "f" * 64}
            with self.subTest(name=name), self.assertRaises(ValueError):
                compare_pair(native, corrupted, *args)
        with self.assertRaises(ValueError):
            validate_web(paths, "c"*40)
        manifest["sourceState"]["WRP-Platform"] = "modified"
        target.write_text(json.dumps(manifest), encoding="ascii")
        with self.assertRaises(ValueError):
            validate_web(paths, "a"*40)

    def test_suite_manifest_needs_all_routes_programs_and_windows_launcher(self):
        folder = self.root / "site"
        folder.mkdir()
        web = {}
        manifest = {"schema": "wrp-static-web-release/1", "signed": False, "version": "0.1.0-alpha.4",
                    "sources": {"WRP": self.info["revision"], "WRP-Platform": "b"*40},
                    "sourceState": {"WRP": "clean", "WRP-Platform": "clean"},
                    "trialProfiles": TRIAL_PROFILES, "files": []}
        for name in sorted(SUITE_PAGES | {"index.html", "404.html", "sbom.cdx.json", "THIRD-PARTY-NOTICES.txt"}):
            data = name.encode()
            path = folder / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(data)
            web[name] = path
            manifest["files"].append({"path": name, "bytes": len(data), "sha256": hashlib.sha256(data).hexdigest()})
        target = folder / "release-manifest.json"
        web[target.name] = target
        target.write_text(json.dumps(manifest), "ascii")
        info = validate_web(web, self.info["revision"])
        self.assertEqual(info["trial_profiles"], TRIAL_PROFILES)
        manifest["trialProfiles"] = ["wrp-local-trial/1", "wrp-local-suite/1"]
        target.write_text(json.dumps(manifest), "ascii")
        with self.assertRaises(ValueError):
            validate_web(web, self.info["revision"])
        manifest["trialProfiles"] = TRIAL_PROFILES
        target.write_text(json.dumps(manifest), "ascii")
        files = {p.relative_to(self.bundle).as_posix(): p.read_bytes()
                 for p in self.bundle.rglob("*") if p.is_file() and p.name not in ("preview.json", "SHA256SUMS.txt")}
        website = {"web/" + name: p.read_bytes() for name, p in web.items()}
        planned = variants(self.root, self.info["version"], self.info["target"], folder, False)
        config = dict(self.info, web=info)
        services = ("world", "alpine", "account", "account-assets", "social")
        config["programs"] = sorted(["wrp-trial", *(f"wrp-{s}-{r}" for s in services for r in ("client", "replica"))])
        files.update({"bin/" + name + ".exe": b"never execute" for name in config["programs"]})
        with mock.patch("preview.host_target", return_value=None):
            _, archive, result = prepare_variant(self.root, planned[0][1], datetime(2026, 1, 1), files, config, website)
        self.assertEqual(result["programs"], 11)
        with ZipFile(archive) as zipped:
            self.assertIn(b"-Mode Suite", zipped.read("Suite.cmd"))
        # Use both supported Windows engines when present. No synthetic program may execute.
        for shell in ("pwsh", "powershell"):
            if not shutil.which(shell):
                continue
            result = self.powershell_inventory(shell, self.root / "verify-web")
            self.assertEqual(result.returncode, 0, result.stderr)
            missing = self.root / ("missing-" + shell)
            missing.mkdir()
            incomplete = dict(files, **website, **{"Play.cmd": b"invalid", "Suite.cmd": b"invalid"})
            del incomplete["bin/wrp-account-assets-client.exe"]
            config_bad = dict(config, programs=[n for n in config["programs"] if n != "wrp-account-assets-client"])
            with ZipFile(archive) as zipped:
                incomplete["Verify.ps1"] = zipped.read("Verify.ps1")
            sample = missing.with_suffix(".zip")
            pack(incomplete, config_bad, datetime(2026, 1, 1), sample)
            with ZipFile(sample) as zipped:
                zipped.extractall(missing)
            with self.assertRaisesRegex(ValueError, "missing suite programs"):
                check(missing)
            result = self.powershell_inventory(shell, missing)
            self.assertNotEqual(result.returncode, 0, result.stdout)
        (self.root / "verify-web/Suite.cmd").unlink()
        with self.assertRaisesRegex(ValueError, "file set mismatch"):
            check(self.root / "verify-web")

    @unittest.skipUnless(shutil.which("pwsh"), "PowerShell Core not installed")
    def test_powershell_inventory_and_failure_exit(self):
        accepted = self.powershell_inventory("pwsh", self.bundle)
        self.assertEqual(accepted.returncode, 0, accepted.stderr)
        (self.bundle / "bin/untracked.exe").write_bytes(b"unexpected")
        rejected = self.powershell_inventory("pwsh", self.bundle)
        self.assertNotEqual(rejected.returncode, 0)


if __name__ == "__main__":
    unittest.main()
