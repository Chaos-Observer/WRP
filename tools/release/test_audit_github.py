"""Offline GitHub preview audit tests. No executable or credential is used."""
import copy
import io
import json
import stat
from types import SimpleNamespace
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import audit_github as audit
from check_preview import TARGETS, sha


VERSION = "0.1.0-alpha.13"
TAG = "wrp-preview-v" + VERSION
SOURCES = {"WRP": "a" * 40, "WRP-Platform": "b" * 40}
OID = "c" * 40
IDENTITY = {"repository_id": "12345", "owner_id": "67890"}


def fixture():
    files = [f"WRP-{VERSION}-controlled-preview-unsigned-{target}{variant}.zip"
             for target in TARGETS.values() for variant in ("", "-native")]
    files.append("WRP-Platform-0.1.0-alpha.7-controlled-preview-unsigned-web.zip")
    files += [name + ".sha256" for name in files] + ["SHA256SUMS.txt", "verification.json"]
    return {
        "draft": False, "prerelease": True, "id": 123, "published_at": "2026-12-24T00:00:00Z",
        "tag_name": TAG, "html_url": audit.URL + "/releases/tag/" + TAG,
        "assets": [{"name": name, "state": "uploaded", "size": len(name), "digest": "sha256:" + sha(name.encode()),
                    "browser_download_url": audit.URL + "/releases/download/" + TAG + "/" + name}
                   for name in files],
    }


def certificate(name, row):
    signer = "https://github.com/" + audit.WORKFLOW + "@refs/tags/" + TAG
    return [{"verificationResult": {
        "signature": {"certificate": {
            "issuer": audit.ISSUER, "subjectAlternativeName": signer,
            "buildSignerURI": signer, "buildSignerDigest": SOURCES["WRP"],
            "runnerEnvironment": "github-hosted", "sourceRepositoryURI": audit.URL,
            "sourceRepositoryDigest": SOURCES["WRP"], "sourceRepositoryRef": "refs/tags/" + TAG,
            "sourceRepositoryIdentifier": IDENTITY["repository_id"],
            "sourceRepositoryOwnerURI": "https://github.com/Chaos-Observer",
            "sourceRepositoryOwnerIdentifier": IDENTITY["owner_id"],
            "sourceRepositoryVisibilityAtSigning": "public",
        }},
        "verifiedTimestamps": [{"type": "Tlog", "timestamp": "2026-12-24T02:26:46Z"}],
        "statement": {"predicateType": audit.PREDICATE,
                      "subject": [{"name": name, "digest": {"sha256": row["sha256"]}}]},
    }}]


def write_assets(folder, tag, rows):
    folder.mkdir()
    for name in rows:
        (folder / name).write_bytes(name.encode())


class AuditTests(unittest.TestCase):
    def test_inventory_cannot_select_unreviewed_names_hosts_or_channels(self):
        original = fixture()
        self.assertEqual(len(audit.inventory(original, VERSION)), 16)
        for field, value in [("name", "../client.zip"), ("state", "new"), ("size", True),
                             ("size", audit.LIMIT + 1), ("digest", None),
                             ("browser_download_url", "https://example.invalid/client.zip")]:
            changed = copy.deepcopy(original)
            changed["assets"][0][field] = value
            with self.subTest(field=field), self.assertRaises(ValueError):
                audit.inventory(changed, VERSION)
        for field, value in [("draft", True), ("prerelease", False), ("tag_name", "another"),
                             ("assets", original["assets"][:-1]),
                             ("assets", [original["assets"][1]] + original["assets"][1:])]:
            with self.subTest(field=field), self.assertRaises(ValueError):
                audit.inventory({**original, field: value}, VERSION)

    def test_tag_must_bind_reviewed_commit_and_portal_directly(self):
        ref = {"ref": "refs/tags/" + TAG, "object": {"type": "tag", "sha": OID}}
        tag = {"sha": OID, "tag": TAG, "object": {"type": "commit", "sha": SOURCES["WRP"]},
               "message": "WRP-Platform " + SOURCES["WRP-Platform"] + "\n"}
        with patch.object(audit, "api", side_effect=[ref, tag]):
            self.assertEqual(audit.tag_object(TAG, SOURCES), OID)
        for bad in [{"message": tag["message"] + "more"}, {"sha": "d" * 40},
                    {"object": {"type": "tag", "sha": SOURCES["WRP"]}}]:
            with patch.object(audit, "api", side_effect=[ref, {**tag, **bad}]), self.assertRaises(ValueError):
                audit.tag_object(TAG, SOURCES)

    def test_repository_identity_must_be_public_and_match_names(self):
        data = {"full_name": audit.REPO, "html_url": audit.URL, "private": False, "id": 12345,
                "owner": {"login": "Chaos-Observer", "id": 67890}}
        with patch.object(audit, "api", return_value=data):
            self.assertEqual(audit.identity(), IDENTITY)
        for bad in [{"id": True}, {"private": True}, {"full_name": "someone/WRP"},
                    {"owner": {"login": "someone", "id": 67890}}]:
            with patch.object(audit, "api", return_value={**data, **bad}), self.assertRaises(ValueError):
                audit.identity()

    def test_attestation_policy_binds_immutable_ids_and_each_authenticated_certificate_field(self):
        name, row = next(iter(audit.inventory(fixture(), VERSION).items()))
        valid = certificate(name, row)
        audit.certificate_policy(valid, name, row, TAG, SOURCES["WRP"], IDENTITY)
        for field in valid[0]["verificationResult"]["signature"]["certificate"]:
            bad = copy.deepcopy(valid)
            bad[0]["verificationResult"]["signature"]["certificate"][field] = "changed"
            with self.subTest(field=field), self.assertRaises(ValueError):
                audit.certificate_policy(bad, name, row, TAG, SOURCES["WRP"], IDENTITY)
        for field, value in [("verifiedTimestamps", []),
                             ("statement", {"predicateType": audit.PREDICATE, "subject": []}),
                             ("statement", {"predicateType": "other", "subject": []})]:
            bad = copy.deepcopy(valid)
            bad[0]["verificationResult"][field] = value
            with self.subTest(field=field), self.assertRaises(ValueError):
                audit.certificate_policy(bad, name, row, TAG, SOURCES["WRP"], IDENTITY)
        with self.assertRaises(ValueError):
            audit.certificate_policy([], name, row, TAG, SOURCES["WRP"], IDENTITY)

    @patch("builtins.print")
    def test_offline_bundle_policy_and_logical_staging_are_applied_for_every_asset(self, _print):
        rows = audit.inventory(fixture(), VERSION)
        with tempfile.TemporaryDirectory() as root:
            folder = Path(root) / "assets"
            write_assets(folder, TAG, rows)
            results = []

            def verifier(*args):
                self.assertEqual(args[:2], ("attestation", "verify"))
                artifact = Path(args[2])
                self.assertEqual(artifact.suffix, ".bin")
                name = artifact.read_bytes().decode()
                self.assertEqual(args[args.index("--source-ref") + 1], "refs/tags/" + TAG)
                self.assertEqual(args[args.index("--source-digest") + 1], SOURCES["WRP"])
                self.assertEqual(args[args.index("--signer-digest") + 1], SOURCES["WRP"])
                self.assertEqual(args[args.index("--signer-workflow") + 1], audit.WORKFLOW)
                self.assertEqual(args[args.index("--cert-oidc-issuer") + 1], audit.ISSUER)
                self.assertIn("--deny-self-hosted-runners", args)
                self.assertNotIn("--cert-identity", args)
                bundle = Path(args[args.index("--bundle") + 1])
                self.assertEqual(json.loads(bundle.read_text()), {"test": True})
                results.append(name)
                return json.dumps(certificate(name, rows[name])).encode()

            with patch.object(audit, "github", side_effect=verifier), \
                    patch.object(audit, "api", return_value={"attestations": [{"bundle": {"test": True}}]}) as api:
                audit.verify_sources(folder, rows, TAG, SOURCES["WRP"], IDENTITY)
                self.assertEqual(len(results), 16)
                self.assertEqual(api.call_count, 16)
                for call in api.call_args_list:
                    self.assertRegex(call.args[0], r"^attestations/sha256:[a-f0-9]{64}\?per_page=30$")
            (folder / "SHA256SUMS.txt").write_bytes(b"changed")
            with patch.object(audit, "github") as gh, self.assertRaises(ValueError):
                audit.verify_sources(folder, rows, TAG, SOURCES["WRP"], IDENTITY)
            gh.assert_not_called()

    def test_logical_size_and_hash_take_precedence_over_physical_stat_size(self):
        with tempfile.TemporaryDirectory() as root:
            path = Path(root) / "encrypted.txt"
            data = b"logical bytes"
            path.write_bytes(data)
            physical = SimpleNamespace(st_mode=stat.S_IFREG, st_file_attributes=0, st_size=len(data) + 4096)
            with patch.object(Path, "lstat", return_value=physical), \
                    patch.object(Path, "stat", side_effect=AssertionError("physical stat size is not a byte count")):
                self.assertTrue(audit.matches(path, {"bytes": len(data), "sha256": sha(data)}))
            self.assertFalse(audit.matches(path, {"bytes": len(data) + 1, "sha256": sha(data)}))

    @patch("builtins.print")
    def test_fetch_resumes_only_matching_assets_and_does_not_install_partial_downloads(self, _print):
        rows = {"SHA256SUMS.txt": {"bytes": 4, "sha256": sha(b"data")}}
        with tempfile.TemporaryDirectory() as root:
            folder = Path(root) / "assets"

            def truncated(url, stream, limit):
                stream.write(b"bad")

            with patch.object(audit, "download", side_effect=truncated), self.assertRaises(ValueError):
                audit.fetch(folder, TAG, rows)
            self.assertEqual(list(folder.iterdir()), [])
            (folder / "SHA256SUMS.txt").write_bytes(b"data")
            with patch.object(audit, "download") as download:
                audit.fetch(folder, TAG, rows)
            download.assert_not_called()
            (folder / "SHA256SUMS.txt").write_bytes(b"evil")
            with patch.object(audit, "download") as download, self.assertRaises(ValueError):
                audit.fetch(folder, TAG, rows)
            download.assert_not_called()
            (folder / "unrelated.bin").write_bytes(b"other")
            with self.assertRaises(ValueError):
                audit.fetch(folder, TAG, rows)

    def test_download_is_https_bounded_and_unauthenticated(self):
        for url in ["http://github.com/file", "https://github.com.evil.invalid/file",
                    "https://user:secret@github.com/file", "https://github.com:444/file",
                    "https://github.com/file#fragment", "file:///tmp/file"]:
            with self.subTest(url=url):
                self.assertFalse(audit.allowed_url(url))
        response = io.BytesIO(b"hello")
        response.url, response.status = audit.API, 200
        with patch.object(audit.urllib.request, "build_opener") as opener:
            opener.return_value.open.return_value = response
            output = io.BytesIO()
            audit.download(audit.API, output, 5)
            self.assertEqual(output.getvalue(), b"hello")
            request = opener.return_value.open.call_args.args[0]
            self.assertFalse(request.has_header("Authorization"))
        response = io.BytesIO(b"too long")
        response.url, response.status = audit.API, 200
        with patch.object(audit.urllib.request, "build_opener") as opener:
            opener.return_value.open.return_value = response
            output = io.BytesIO()
            with self.assertRaises(ValueError):
                audit.download(audit.API, output, 5)
            self.assertEqual(output.getvalue(), b"")
        with self.assertRaises(ValueError):
            audit.ReleaseRedirect().redirect_request(None, None, 302, "Found", {}, "http://example.invalid")

    def test_reparse_asset_and_asset_directory_are_rejected(self):
        with tempfile.TemporaryDirectory() as root:
            folder = Path(root)
            path = folder / "asset.bin"
            path.write_bytes(b"abc")
            row = {"bytes": 3, "sha256": sha(b"abc")}
            info = path.lstat()
            from types import SimpleNamespace
            fake = SimpleNamespace(st_mode=info.st_mode, st_file_attributes=0x400)
            with patch.object(Path, "lstat", return_value=fake):
                self.assertFalse(audit.matches(path, row))
                self.assertFalse(audit.physical(folder, directory=True))

    def test_duplicate_metadata_keys_are_rejected(self):
        def duplicate(url, output, maximum):
            output.write(b'{"id":1,"id":2}')
        with patch.object(audit, "download", side_effect=duplicate), self.assertRaises(ValueError):
            audit.api()

    @patch("builtins.print")
    def test_receipt_is_exclusive_and_all_final_sources_are_rechecked(self, _print):
        original = fixture()
        cases = ["success", "verification", "repository", "tag", "release", "inventory", "file"]
        for case in cases:
            with self.subTest(case=case), tempfile.TemporaryDirectory() as root:
                folder = Path(root)
                final = copy.deepcopy(original)
                if case == "release":
                    final["id"] += 1
                if case == "inventory":
                    final["assets"][0]["digest"] = "sha256:" + "e" * 64

                def catalog(*args):
                    if case == "file":
                        (folder / "assets" / "SHA256SUMS.txt").write_bytes(b"changed")

                with patch.object(audit, "identity", side_effect=[IDENTITY, {
                        **IDENTITY, "repository_id": "1"} if case == "repository" else IDENTITY]), \
                        patch.object(audit, "github", return_value=b"gh version 2.108.0 (2026-12-16)"), \
                        patch.object(audit, "tag_object", side_effect=[OID, "d" * 40 if case == "tag" else OID]), \
                        patch.object(audit, "api", side_effect=[original, final]), \
                        patch.object(audit, "fetch", side_effect=write_assets), \
                        patch.object(audit, "verify_sources", side_effect=ValueError if case == "verification" else None), \
                        patch.object(audit, "verify_catalog", side_effect=catalog):
                    if case == "success":
                        audit.audit(folder, VERSION, SOURCES)
                    else:
                        with self.assertRaises(ValueError):
                            audit.audit(folder, VERSION, SOURCES)
                output = folder / "audit.json"
                self.assertEqual(output.exists(), case == "success")
                if case == "success":
                    receipt = json.loads(output.read_text())
                    self.assertEqual(receipt["repository_identity"], IDENTITY)
                    self.assertEqual(receipt["assets"], audit.inventory(original, VERSION))
                    with self.assertRaises(ValueError):
                        audit.audit(folder, VERSION, SOURCES)


if __name__ == "__main__":
    unittest.main()
