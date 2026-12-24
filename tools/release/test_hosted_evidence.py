"""Offline mutations for hosted audit and per-target report consistency."""
from copy import deepcopy
import json
from pathlib import Path
import tempfile
import unittest

import hosted_evidence as evidence
from check_preview import TARGETS, TRIAL_PROFILES, sha
from evidence.trial import STEPS
from test_audit_github import fixture, SOURCES, TAG, OID, IDENTITY, VERSION


def receipt():
    rows = fixture()["assets"]
    return {"schema": "wrp-github-preview-audit/1", "version": VERSION, "tag": TAG, "tag_object": OID,
            "sources": SOURCES, "release": evidence.origin.URL + "/releases/tag/" + TAG,
            "workflow": evidence.origin.WORKFLOW, "application_signed": False,
            "github_build_provenance": True, "repository_identity": IDENTITY,
            "verifier": "gh version 2.108.0 (2026-12-16)",
            "assets": {row["name"]: {"bytes": row["size"], "sha256": row["digest"][7:]} for row in rows}}


def target_fixture(target, combined):
    web = {"revision": SOURCES["WRP-Platform"], "version": "0.1.0-alpha.7",
           "trial_profiles": TRIAL_PROFILES} if combined else None
    expected = {"digest": "c" * 64, "revision": SOURCES["WRP"], "target": target,
                "version": VERSION, "web": SOURCES["WRP-Platform"] if combined else None}
    trial = {"schema": "wrp-trial/1", "passed": True, "scope": "loopback", "cleaned": True,
             "stopped_at": None, "duration_ms": 100, "checks": list(STEPS), "family": "IPv6",
             "profile": "helios-raft-host/2", "replication": "wrp-raft-quic-alpha/2", "transport": "QUIC",
             "failure_model": "crash", "public_reachability_tested": False, "physical_hosts": 1,
             "operators": 1, "voters": 3, "portal_required": False, "source_revision": SOURCES["WRP"],
             "runtime_version": "0.1.0-alpha.1", "os": "windows" if target.endswith("msvc") else "linux",
             "arch": "aarch64" if target.startswith("aarch64") else "x86_64"}
    checked = {"schema": "wrp-preview-check/1", "integrity": True, "signed": False, "smoke": True,
               "programs": 26, "revision": SOURCES["WRP"], "target": target, "trial": trial}
    result = {"schema": "wrp-target-check/1", "check": checked, "web": web,
              "trials": {family: dict(trial, family=family) for family in ("IPv4", "IPv6")}}
    if combined:
        result.update(play={"cleaned": True, "routes": 6, "services": 1, "sessions": 2},
                      suite={"cleaned": True, "routes": 6, "services": 5, "sessions": 10,
                             "asset_conservation": True})
    report = {"schema": "wrp-target-lab/1", "source": "hosted", "host_test": "loopback",
              "input": expected, "private_directory_cleaned": True, "result": result,
              "tested_utc": "2026-12-24T03:00:00Z",
              "verifier_sha256": {key: "d" * 64 for key in evidence.VERIFIERS}}
    if target.endswith("msvc"):
        del report["private_directory_cleaned"]
    return report, deepcopy(expected), {f"program-{i}": "e" * 64 for i in range(26)}, deepcopy(web)


class HostedEvidenceTests(unittest.TestCase):
    def test_audit_requires_exact_release_inventory_and_source_pair(self):
        original = receipt()
        self.assertEqual(evidence.audit_receipt(original), (VERSION, SOURCES, original["assets"]))
        changes = [lambda r: r.update(tag="main"), lambda r: r.update(tag_object="main"),
                   lambda r: r.update(application_signed=True), lambda r: r.update(github_build_provenance=1),
                   lambda r: r.update(release="https://example.test/release"),
                   lambda r: r.update(workflow="other/repository/workflow.yml"),
                   lambda r: r["sources"].update(WRP="main"),
                   lambda r: r["sources"].update(extra="c"*40),
                   lambda r: r.update(verifier="gh version 2.107.0"),
                   lambda r: r["repository_identity"].update(owner_id="0"),
                   lambda r: r["assets"].pop("SHA256SUMS.txt"),
                   lambda r: r["assets"]["SHA256SUMS.txt"].update(bytes=True),
                   lambda r: r["assets"]["SHA256SUMS.txt"].update(sha256="invalid")]
        for change in changes:
            row = deepcopy(original)
            change(row)
            with self.subTest(change=change), self.assertRaises((ValueError, KeyError)):
                evidence.audit_receipt(row)
        self.assertEqual(original, receipt())

    def test_all_six_target_variants_are_checked_without_mutation(self):
        for target in TARGETS:
            for combined in (True, False):
                row, expected, programs, web = target_fixture(target, combined)
                before = deepcopy(row)
                result = evidence.target_report(row, expected, programs, web)
                self.assertEqual(row, before)
                self.assertEqual(result["variant"], "combined" if combined else "native")
                self.assertEqual(result["trials"]["IPv4"]["checks"], 12)
                self.assertEqual(result["trials"]["IPv6"]["checks"], 12)
                self.assertEqual(result["archive_sha256"], expected["digest"])
                self.assertNotIn("input", result)

    def test_incomplete_misplaced_and_changed_reports_are_rejected(self):
        row, expected, programs, web = target_fixture("x86_64-pc-windows-msvc", True)
        changes = [lambda r: r.update(source="local-build"), lambda r: r.update(host_test="public"),
                   lambda r: r.update(private_directory_cleaned=1), lambda r: r.update(secret="private"),
                   lambda r: r.update(tested_utc="2026-12-24T03:00:00"),
                   lambda r: r["input"].update(digest="f"*64),
                   lambda r: r["input"].update(revision="b"*40),
                   lambda r: r["input"].update(web="c"*40),
                   lambda r: r["verifier_sha256"].pop("catalog.py"),
                   lambda r: r["result"]["check"].update(programs=25),
                   lambda r: r["result"]["check"].update(integrity=1),
                   lambda r: r["result"]["check"].update(smoke=False),
                   lambda r: r["result"]["check"].update(signed=True),
                   lambda r: r["result"]["check"]["trial"].update(source_revision="b"*40),
                   lambda r: r["result"]["trials"].pop("IPv4"),
                   lambda r: r["result"]["trials"]["IPv4"].update(family="IPv6"),
                   lambda r: r["result"]["trials"]["IPv6"].update(public_reachability_tested=True),
                   lambda r: r["result"]["trials"]["IPv6"].update(physical_hosts=3),
                   lambda r: r["result"]["trials"]["IPv6"].update(passed=1),
                   lambda r: r["result"]["trials"]["IPv6"].update(arch="aarch64"),
                   lambda r: r["result"]["trials"]["IPv6"]["checks"].pop(),
                   lambda r: r["result"]["suite"].update(asset_conservation=False),
                   lambda r: r["result"]["suite"].update(sessions=2),
                   lambda r: r["result"]["play"].update(services=True),
                   lambda r: r["result"]["web"].update(revision="d"*40)]
        for change in changes:
            changed = deepcopy(row)
            change(changed)
            with self.subTest(change=change), self.assertRaises((ValueError, KeyError)):
                evidence.target_report(changed, expected, programs, web)
        native = target_fixture("aarch64-unknown-linux-musl", False)
        native[0]["result"]["suite"] = row["result"]["suite"]
        with self.assertRaises(ValueError):
            evidence.target_report(*native)

    def test_bounded_json_preserves_logical_bytes_and_rejects_duplicates(self):
        with tempfile.TemporaryDirectory() as root:
            path = Path(root) / "report.json"
            data = json.dumps(receipt()).encode("utf-8")
            path.write_bytes(data)
            self.assertEqual(sha(evidence.bounded(path)), sha(data))
            with self.assertRaises(ValueError):
                evidence.bounded(path, len(data)-1)
            with self.assertRaises(ValueError):
                evidence.decode(b'{"passed":true,"passed":false}')


if __name__ == "__main__":
    unittest.main()
