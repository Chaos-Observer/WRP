"""Offline checks for concurrent service trials. No credentials or remote dependencies."""

from concurrent.futures import ThreadPoolExecutor
import copy
import json
from pathlib import Path
import tempfile
from threading import Barrier, BrokenBarrierError
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from evidence.distributed import NETWORK, checked_names, overlap
from multihost.account import clock_offsets, decision_class
from multihost.enrollment import enrolled
from multihost.window import SERVICES, Window, inventories
from network.verify_private_routes import CASES
from network.remote_roles import startup
from verify_distributed_preview import error_report, exercise


class AccountObservations(unittest.TestCase):
    def test_only_disclose_response_variants(self):
        for result in ("Denied", "Capacity"):
            self.assertEqual(decision_class({"Decision": result}), result)
        for tag in ("Controlled", "Applied", "Rejected"):
            self.assertEqual(decision_class({"Decision": {tag: {"private": 5}}}), tag)
        for value in ("Invalid", "Unavailable"):
            self.assertEqual(decision_class(value), value)
        self.assertEqual(decision_class({"Snapshot": {"private": 1}}), "Snapshot")
        for value in ("private", {"Decision": "private"}, {"private": 1},
                      {"Decision": {"Controlled": {}, "other": 1}}, {"Decision": "Denied", "private": 1}):
            self.assertEqual(decision_class(value), "Unexpected")

    def test_clock_measurement_is_an_interval_without_time_adjustment(self):
        remote = Mock()
        remote.command.return_value = (0, b"8030000001\n")
        with patch("multihost.account.time_ns", side_effect=[8_000_000_000, 8_015_000_000]):
            self.assertEqual(clock_offsets([remote]), [{"min_ms": 15, "max_ms": 31}])
        remote.command.assert_called_once_with("python3 -B -c 'import time; print(time.time_ns())'")
        with patch("multihost.account.time_ns", side_effect=[9, 8]):
            self.assertRaises(RuntimeError, clock_offsets, [remote])
        remote.command.return_value = (1, b"failed")
        self.assertRaises(RuntimeError, clock_offsets, [remote])


class ReadWindow(unittest.TestCase):
    def setUp(self):
        self.window = Window(timeout=5)
        self.probing = Barrier(7, timeout=3)
        self.groups = {
            name: SimpleNamespace(
                processes={i: Mock(running=Mock(return_value=True)) for i in (1, 2, 3)},
                leader=self.leader,
            )
            for name in SERVICES
        }

    def leader(self):
        self.probing.wait()
        # Every call has begun before the barrier releases the first response.
        # This makes overlap independent of thread scheduling and timer sleeps.
        return 1, {}

    def run_all(self):
        with ThreadPoolExecutor(max_workers=7) as pool:
            jobs = [pool.submit(self.window.ready, k, group) for k, group in self.groups.items()]
        return [f.exception() for f in jobs if f.exception()]

    def test_two_barriers_enclose_all_fresh_reads(self):
        self.assertFalse(self.run_all())
        self.assertEqual(set(self.window.evidence["quorum_reads"]), set(SERVICES))
        for group in self.groups.values():
            for proc in group.processes.values():
                self.assertEqual(proc.running.call_count, 2)

    def test_same_process_cannot_count_twice(self):
        self.groups["world"].processes[1] = self.groups["asset"].processes[1]
        self.assertEqual(len(self.run_all()), 7)
        self.assertIsNone(self.window.evidence)

    def test_death_during_read_fails_every_group(self):
        self.groups["account"].processes[2].running.side_effect = [True, False]
        self.assertEqual(len(self.run_all()), 7)
        self.assertIsNone(self.window.evidence)

    def test_failure_before_initial_read_aborts_waiters(self):
        self.window.abort()
        self.assertRaises(BrokenBarrierError, self.window.ready, "world", self.groups["world"])
        self.assertIsNone(self.window.evidence)

    def test_error_preserves_cleanup_and_drops_private_context(self):
        proc = Mock()
        group = {"checks": []}

        def fail(*_, processes, **kwargs):
            processes[2] = proc
            raise RuntimeError("private-value")

        with patch("verify_distributed_preview.cluster.run", side_effect=fail):
            exercise("world", Path("."), {}, [], group, self.window)
        self.assertFalse(group["completed"])
        self.assertTrue(group["local_removed"])
        proc.stop.assert_called_once_with()
        self.assertNotIn("private-value", json.dumps(group))
        self.assertNotIn("private-value", json.dumps(error_report(RuntimeError("private-value"))))


class PrivateInput(unittest.TestCase):
    def test_synthetic_material_is_absent_from_process_arguments(self):
        for role, command, flag in (("turn", "turn-server", "--user"),
                                    ("turn-host", "turn-host", "--password"),
                                    ("publisher", "node", "--signing-key"),
                                    ("withdraw", "node", "--signing-key")):
            item = "pilot=fixture" if role == "turn" else "fixture"
            source = [command, flag, item]
            args, data = startup(role, source, False)
            self.assertNotIn("fixture", str(args))
            self.assertIn(b"fixture", data)
            self.assertEqual(args[2], "--private-stdin")
            self.assertEqual(startup(role, source, True), (["./wrp-zeroconf", *source], None))
            self.assertRaises(ValueError, startup, role, source + [flag, item], False)


class Review(unittest.TestCase):
    def test_reject_bad_enrollment(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "input.json"
            hosts = [{"address": f"10.0.0.{i}", "architecture": arch, "ssh_host_key_sha256": "SHA256:" + str(i)*43}
                     for i, arch in enumerate(("aarch64", "x86_64"), 1)]
            path.write_text(json.dumps({"remote_hosts": hosts}))
            self.assertEqual(set(enrolled(path)), {"aarch64", "x86_64"})
            for key, value in (("address", "127.0.0.1"), ("address", "192.0.2.1"),
                               ("address", "10.0.0.2"), ("ssh_host_key_sha256", "invalid")):
                bad = copy.deepcopy(hosts)
                bad[0][key] = value
                path.write_text(json.dumps({"remote_hosts": bad}))
                self.assertRaises(ValueError, enrolled, path)

    def test_dropped_or_reordered_checks_are_rejected(self):
        records = [dict(name=name, passed=True) for name in CASES]
        self.assertEqual(checked_names(records, NETWORK), list(CASES))
        for bad in (records[:-1], records[::-1], records + records[:1]):
            self.assertRaises(ValueError, checked_names, bad, NETWORK)
        self.assertRaises(ValueError, inventories, {key: {"checks": []} for key in SERVICES}, True)

    def test_intersecting_intervals_and_complete_service_coverage_are_required(self):
        report = {"started_utc": "2026-12-01T01:00:00+00:00", "finished_utc": "2026-12-01T01:03:00+00:00"}
        stats = {
            "started_utc": "2026-12-01T01:00:01+00:00", "finished_utc": "2026-12-01T01:00:02+00:00",
            "duration_ns": 1000000000, "live_voters_at_both_barriers": 21,
            "quorum_reads": {k: dict(start_ns=10, end_ns=30, leader=1) for k in SERVICES},
        }
        self.assertEqual(overlap(stats, report)["common_read_interval_ns"], 20)
        for key, value in (("leader", True), ("start_ns", 30), ("end_ns", 1000000001)):
            bad = copy.deepcopy(stats)
            bad["quorum_reads"]["social"][key] = value
            self.assertRaises(ValueError, overlap, bad, report)
        stats["quorum_reads"]["world"].update(start_ns=31, end_ns=45)
        self.assertRaises(ValueError, overlap, stats, report)
        stats["quorum_reads"].pop("world")
        self.assertRaises(ValueError, overlap, stats, report)


if __name__ == "__main__":
    unittest.main()
