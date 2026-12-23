"""Public evidence never converts a prefix, changed input or private text into acceptance."""

from copy import deepcopy
import json
import unittest

if __package__:
    from . import replication_run as evidence
else:
    import replication_run as evidence


CONTRACT = {"schema": "wrp-replica-scenarios/1", "services": [
    {"service": "asset", "replica_profile": "wrp-assets-raft-quic-alpha/1", "checks": [
        "physical-voters-share-static-authorization-policy", "final-supply-and-reservation"]},
]}


def sample():
    return {
        "schema": "wrp-rust-process-replication/1", "passed": True,
        "services": ["asset"], "physical_hosts": 1, "voter_hosts": [1, 1, 1],
        "execution_mode": "local-processes", "source_before": {"crates/example.rs": "a" * 64},
        "source_after": {"crates/example.rs": "a" * 64}, "changed_inputs": [],
        "started_utc": "2026-12-23T00:00:00+00:00", "finished_utc": "2026-12-23T00:01:00+00:00",
        "archive_sha256": "b" * 64, "cleanup": [{"member": 1, "removed_temporary_directory": True}],
        "local_binaries": {f"wrp-asset-{role}.exe": "c" * 64 for role in ("client", "replica")},
        "remote_builds": [], "checks": [{"service": "asset", "passed": True, "name": name.replace("physical", "local-process")}
            for name in CONTRACT["services"][0]["checks"]],
        "asset": {"replica_profile": "wrp-assets-raft-quic-alpha/1", "initial_leader": 1,
                  "replacement_leader": 2, "restored_leader": 3},
    }


def summarize(report, read_log=None):
    return evidence.summarize(json.dumps(report).encode(), read_log, CONTRACT)


class EvidenceTests(unittest.TestCase):
    def test_complete_local_summary_has_explicit_scope(self):
        row = summarize(sample())
        self.assertTrue(row["passed"])
        self.assertEqual(row["checks_passed"], 2)
        self.assertEqual(row["input_before"], row["input_after"])
        self.assertEqual(row["groups"][0]["leaders"], [1, 2, 3])
        self.assertFalse(row["scope"]["public_network"])
        self.assertFalse(row["scope"]["release_acceptance"])

    def test_arbitrary_report_fields_do_not_appear_in_summary(self):
        report = sample()
        report.update(password="private-password", address="private-address", account="private-account")
        report["asset"]["enrollment_policy"] = "private-policy"
        serialized = json.dumps(summarize(report))
        self.assertNotIn("private-", serialized)

    def test_failed_prefix_keeps_failure_and_next_uncompleted_check(self):
        report = sample()
        report.update(passed=False, error="RuntimeError", error_context={"kind": "runtime-error", "code": "private-data"})
        report["checks"].pop()
        row = summarize(report)
        self.assertFalse(row["passed"])
        self.assertEqual(row["next_uncompleted"], ["asset", "final-supply-and-reservation"])
        self.assertEqual(row["failure"], {"exception": "RuntimeError", "context": {"kind": "runtime-error"}})
        self.assertNotIn("private build location", json.dumps(row))

    def test_old_unclassified_failure_is_preserved(self):
        report = sample()
        report.update(passed=False, error="RuntimeError")
        self.assertEqual(summarize(report)["failure"]["context"], {"kind": "unclassified"})

    def test_success_requires_full_ordered_checks_cleanup_and_unchanged_inputs(self):
        mutations = [
            lambda r: r["checks"].pop(),
            lambda r: r["checks"].reverse(),
            lambda r: r["checks"].append(r["checks"][0]),
            lambda r: r["cleanup"].clear(),
            lambda r: r.update(error="RuntimeError"),
            lambda r: r["source_after"].update({"crates/example.rs": "d" * 64}),
            lambda r: r.update(passed=1),
            lambda r: r.update(physical_hosts=True),
            lambda r: r.update(execution_mode="prebuilt-no-remote-tests"),
        ]
        for change in mutations:
            report = sample()
            change(report)
            with self.subTest(change=change), self.assertRaises(ValueError):
                summarize(report)

    def test_changed_failure_records_counts_without_paths(self):
        report = sample()
        report.update(passed=False, changed_inputs=["crates/example.rs"])
        report["source_after"]["crates/example.rs"] = "d" * 64
        row = summarize(report)
        self.assertEqual(row["changed_input_count"], 1)
        self.assertNotEqual(row["input_before"], row["input_after"])
        self.assertNotIn("crates/example.rs", json.dumps(row))

    def test_distributed_client_evidence_cannot_be_mislabeled_controller_only(self):
        for key, value in (("distributed_account_clients", True), ("account_relay_host", 3),
                           ("remote_prebuilt", [{"target": "aarch64"}])):
            report = sample()
            report[key] = value
            with self.subTest(key=key), self.assertRaises(ValueError):
                summarize(report)

    def test_remote_workspace_requires_both_architectures_and_both_phases(self):
        report = sample()
        report.update(schema="wrp-rust-physical-replication/1", physical_hosts=3, voter_hosts=[1, 2, 3],
                      execution_mode="remote-workspace")
        report["checks"][0]["name"] = CONTRACT["services"][0]["checks"][0]
        report["cleanup"] = [dict(architecture=a, removed_temporary_directory=True) for a in ("aarch64", "x86_64")] + report["cleanup"]
        with self.assertRaises(ValueError):
            summarize(report)
        logs = {}
        for arch in ("aarch64", "x86_64"):
            for prefix in ("rust", "bins"):
                name = f"{prefix}-{arch}.log"
                logs[name] = (("e" * 64 + "  target/debug/wrp-asset-replica\n").encode()
                              if prefix == "bins" else b"private build location and operator\n")
                report["remote_builds"].append(dict(architecture=arch, exit_code=0, log_file=name,
                                                   log_sha256=evidence.sha(logs[name])))
        row = summarize(report, logs.__getitem__)
        self.assertEqual(row["remote_builds"][-1]["programs"], {"wrp-asset-replica": "e" * 64})
        self.assertNotIn("private build location", json.dumps(row))
        logs["rust-aarch64.log"] += b"changed"
        with self.assertRaises(ValueError):
            summarize(report, logs.__getitem__)

    def test_fixed_election_context_drops_private_members_and_states(self):
        row = evidence.context({"kind": "leader-election-timeout", "address": "private", "members": [
            {"member": 1, "state": "no-quorum", "key": "private"},
            {"member": 2, "state": "private"}, {"member": 9, "state": "process-exited"},
        ]})
        self.assertEqual(row, {"kind": "leader-election-timeout", "members": [{"member": 1, "state": "no-quorum"}]})

    def test_journal_write_retry_is_rejected(self):
        report = sample()
        row = dict(command="Submit", read_only=False, attempts=2, outcome="success")
        report["asset"]["journal_observations"] = [row]
        with self.assertRaises(ValueError):
            summarize(report)
        row.update(read_only=True, private="secret")
        self.assertNotIn("secret", json.dumps(summarize(report)))

    def test_duplicate_keys_oversize_and_invalid_times_are_rejected(self):
        for raw in (b'{"passed":true,"passed":false}', b" " * (4 * 1024**2 + 1)):
            with self.assertRaises(ValueError):
                evidence.decode(raw)
        for value in ("2026-12-23T00:00:00", "2026-12-23T00:00:00+08:00", "private"):
            report = sample()
            report["started_utc"] = value
            with self.subTest(value=value), self.assertRaises(ValueError):
                summarize(report)


if __name__ == "__main__":
    unittest.main()
