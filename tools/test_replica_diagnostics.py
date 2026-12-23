"""Fault-injected checks for bounded election probes and read-only journal retries."""

import json
from pathlib import Path
import subprocess
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from multihost.assets import AssetJournal
from multihost.clients import ClientFailure
from multihost.election import ElectionFailure, wait_for_quorum


class Timer:
    def __init__(self):
        self.now = 0.0
        self.sleeps = []

    def clock(self):
        return self.now

    def pause(self, seconds):
        self.sleeps.append(seconds)
        self.now += seconds


def result(code=0, value=None, error=None):
    return subprocess.CompletedProcess([], code,
        json.dumps(value).encode() if code == 0 else b"",
        json.dumps(error).encode() if error is not None else b"")


def intent(key=1, quantity="2"):
    return {"Submit": {"operation": [key] * 16, "expected_revision": "0",
                       "action": {"Release": {"item": "alloy", "quantity": quantity}}}}


class ElectionTests(unittest.TestCase):
    def setUp(self):
        self.timer = Timer()
        self.processes = {i: Mock(running=Mock(return_value=True)) for i in (1, 2, 3)}
        self.records = []

    def wait(self, snapshot, **kwargs):
        return wait_for_quorum(self.processes, snapshot,
            lambda value: value.get("Snapshot") if isinstance(value, dict) else None,
            timeout=kwargs.pop("timeout", 1), clock=self.timer.clock,
            pause=self.timer.pause, observe=self.records.append, **kwargs)

    def test_each_probe_uses_remaining_total_budget(self):
        calls = []
        def snapshot(member, *, timeout):
            calls.append((member, timeout))
            self.timer.now += timeout
            raise subprocess.TimeoutExpired("private", timeout)
        with self.assertRaises(ElectionFailure) as caught:
            self.wait(snapshot, timeout=2, probe_timeout=0.75)
        self.assertEqual([m for m, _ in calls], [1, 2, 3])
        self.assertEqual([round(t, 2) for _, t in calls], [0.75, 0.75, 0.5])
        self.assertEqual(self.timer.now, 2)
        self.assertEqual(caught.exception.record["probes"], 3)
        self.assertEqual(self.records[0]["elapsed_ms"], 2000)
        self.assertEqual(caught.exception.observed, dict.fromkeys((1, 2, 3), "request-timeout"))

    def test_quorum_success_records_elapsed_member_and_probe_states(self):
        def snapshot(member, *, timeout):
            self.timer.now += 0.05
            return "Unavailable" if member == 1 else {"Snapshot": {"revision": "7"}}
        self.assertEqual(self.wait(snapshot), (2, {"revision": "7"}))
        self.assertEqual(self.records[0], {
            "outcome": "quorum-readable", "elapsed_ms": 100, "budget_ms": 1000,
            "probes": 2, "member": 2, "members": [
                {"member": 1, "state": "no-quorum", "probes": 1, "last_duration_ms": 50},
                {"member": 2, "state": "quorum-readable", "probes": 1, "last_duration_ms": 50},
                {"member": 3, "state": "unobserved", "probes": 0, "last_duration_ms": 0},
            ],
        })

    def test_dead_process_is_never_probed(self):
        self.processes[1].running.return_value = False
        probe = Mock(return_value={"Snapshot": {}})
        self.assertEqual(self.wait(probe), (2, {}))
        self.assertEqual(probe.call_args.args, (2,))
        self.assertEqual(self.records[0]["members"][0]["state"], "process-exited")

    def test_late_quorum_reply_cannot_pass(self):
        def snapshot(member, *, timeout):
            self.timer.now += timeout + 0.1
            return {"Snapshot": {}}
        with self.assertRaises(ElectionFailure):
            self.wait(snapshot)
        self.assertEqual(self.records[0]["outcome"], "deadline")
        self.assertEqual(self.records[0]["elapsed_ms"], 1100)

    def test_all_fixed_client_failures_are_retained_without_payloads(self):
        failure = ClientFailure("direct", result(1, error={"error": "asset request timed out", "private": "secret"}))
        def snapshot(member, *, timeout):
            self.timer.now += min(0.2, timeout)
            raise failure
        with self.assertRaises(ElectionFailure) as caught:
            self.wait(snapshot)
        self.assertIn("request-deadline", caught.exception.observed.values())
        self.assertNotIn("secret", json.dumps(self.records))

    def test_pause_cannot_exceed_remaining_deadline(self):
        with self.assertRaises(ElectionFailure):
            self.wait(Mock(return_value="Unavailable"), timeout=0.025)
        self.assertEqual(self.timer.sleeps, [0.025])

    def test_unexpected_response_does_not_count_as_quorum(self):
        with self.assertRaises(ElectionFailure) as caught:
            self.wait(Mock(return_value={"Applied": {"private": "secret"}}), timeout=0.05)
        self.assertEqual(set(caught.exception.observed.values()), {"unexpected-response"})
        self.assertNotIn("secret", json.dumps(self.records))

    def test_rejects_invalid_budgets_and_member_identifiers(self):
        for value in (0, -1, True, float("inf"), float("nan"), "1"):
            with self.subTest(value=value), self.assertRaises(ValueError):
                self.wait(Mock(), timeout=value)
        self.processes = {True: Mock()}
        with self.assertRaises(ValueError):
            self.wait(Mock())


class JournalTests(unittest.TestCase):
    def setUp(self):
        self.trial = SimpleNamespace(client_binary=Path("client"), local=Path("fixture"), evidence={})
        self.journal = AssetJournal(self.trial)
        self.process = patch("multihost.assets.subprocess.run").start()
        self.addCleanup(patch.stopall)
        self.sleep = patch("multihost.assets.time.sleep").start()

    def prepare(self, command=None, actor=1):
        self.process.return_value = result(value={"Applied": {"revision": "1"}})
        self.journal(command or intent(), actor)
        self.process.reset_mock()

    def test_first_submit_is_never_retried(self):
        self.process.side_effect = subprocess.TimeoutExpired("private", 20)
        with self.assertRaises(ClientFailure) as caught:
            self.journal(intent())
        self.assertEqual(caught.exception.reason, "client-deadline")
        self.assertEqual(self.process.call_count, 1)
        self.assertEqual(self.journal.prepared, {})
        self.sleep.assert_not_called()

    def test_retry_flag_rejects_first_submit_without_starting_process(self):
        with self.assertRaises(ValueError):
            self.journal(intent(), retry_known_read=True)
        self.process.assert_not_called()

    def test_retry_flag_rejects_resend_even_after_preparation(self):
        self.prepare()
        with self.assertRaises(ValueError):
            self.journal({"Resend": {"operation": [1] * 16}}, retry_known_read=True)
        self.process.assert_not_called()

    def test_prepared_original_is_bound_to_actor_and_entire_intent(self):
        self.prepare()
        for command, actor in ((intent(quantity="3"), 1), (intent(), 2), (intent(key=2), 1)):
            with self.subTest(command=command, actor=actor), self.assertRaises(ValueError):
                self.journal(command, actor, retry_known_read=True)
        self.process.assert_not_called()

    def test_duplicate_submit_retries_only_fixed_transient_read_errors(self):
        self.prepare()
        self.process.side_effect = [
            result(1, error={"error": AssetJournal.QUORUM_ERROR}),
            result(1, error={"error": "asset request timed out"}),
            result(value={"Found": None}),
        ]
        self.assertEqual(self.journal(intent(), retry_known_read=True), {"Found": None})
        self.assertEqual(self.process.call_count, 3)
        self.assertEqual([c.args[0] for c in self.sleep.call_args_list], [0.15, 0.3])
        self.assertEqual(len({c.kwargs["input"] for c in self.process.call_args_list}), 1)
        self.assertEqual(self.trial.evidence["journal_observations"][-1], {
            "command": "Submit", "read_only": True, "attempts": 3, "outcome": "success"})

    def test_timeout_read_retries_are_bounded(self):
        self.prepare()
        self.process.side_effect = subprocess.TimeoutExpired("private input", 20)
        with self.assertRaises(ClientFailure):
            self.journal(intent(), retry_known_read=True)
        self.assertEqual(self.process.call_count, 3)
        self.assertEqual(self.sleep.call_count, 2)
        self.assertNotIn("private", json.dumps(self.trial.evidence))

    def test_unrecognized_client_error_is_not_retried_or_published(self):
        self.prepare()
        self.process.return_value = result(1, error={"error": "private endpoint and data", "outcome": "unknown_if_sent"})
        with self.assertRaises(ClientFailure):
            self.journal(intent(), retry_known_read=True)
        self.assertEqual(self.process.call_count, 1)
        self.assertNotIn("private", json.dumps(self.trial.evidence))

    def test_offline_submit_requires_exact_exit_and_error_before_remembering(self):
        self.process.return_value = result(2, error={"error": AssetJournal.QUORUM_ERROR})
        self.assertFalse(self.journal(intent(), offline=True))
        self.assertFalse(self.journal.prepared)
        self.process.return_value = result(1, error={"error": AssetJournal.QUORUM_ERROR})
        self.assertTrue(self.journal(intent(), offline=True))
        self.process.return_value = result(value={"Found": None})
        self.assertEqual(self.journal(intent(), retry_known_read=True), {"Found": None})

    def test_recover_is_read_only_without_prior_submit(self):
        self.process.side_effect = [result(1, error={"error": AssetJournal.QUORUM_ERROR}), result(value={"Found": None})]
        self.assertEqual(self.journal({"Recover": {"operation": [1] * 16}}, retry_known_read=True), {"Found": None})
        self.assertEqual(self.process.call_count, 2)

    def test_malformed_success_is_fixed_failure_without_retry(self):
        self.prepare()
        self.process.return_value = subprocess.CompletedProcess([], 0, b"private invalid json", b"")
        with self.assertRaises(ClientFailure) as caught:
            self.journal(intent(), retry_known_read=True)
        self.assertEqual(caught.exception.reason, "invalid-response")
        self.assertEqual(self.process.call_count, 1)
        self.assertNotIn("private", json.dumps(self.trial.evidence))

    def test_expected_rejection_does_not_replace_original_preparation(self):
        self.prepare()
        original = dict(self.journal.prepared)
        self.process.return_value = result(1, error={"error": "key already bound to original"})
        self.assertTrue(self.journal(intent(quantity="3"), expected_error="already bound"))
        self.assertEqual(self.journal.prepared, original)


if __name__ == "__main__":
    unittest.main()
