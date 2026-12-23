"""Regression tests for the strict, offline, loopback feedback reader."""
import json
from pathlib import Path
import tempfile
import unittest

if __package__:
    from . import trial
else:
    import trial


def raw(**changes):
    value = {k: v["const"] for k, v in trial.SCHEMA["properties"].items() if "const" in v}
    value.update(
        passed=True, runtime_version="0.1.0-alpha.1", source_revision=None,
        stopped_at=None, os="linux", arch="aarch64", family="IPv6",
        cleaned=True, duration_ms=1234, checks=list(trial.STEPS),
    )
    return json.dumps({**value, **changes}).encode()


class ReportTests(unittest.TestCase):
    def test_failures_must_agree_with_ordered_results(self):
        self.assertTrue(trial.read_report(raw())["passed"])
        for index, step in enumerate(trial.STEPS):
            report = raw(passed=False, checks=trial.STEPS[:index], stopped_at=step)
            self.assertFalse(trial.read_report(report)["passed"])
        trial.read_report(raw(passed=False, stopped_at="shutdown", cleaned=False))
        trial.read_report(raw(passed=False, checks=[], cleaned=False, stopped_at="loopback_unavailable",
                              family="unavailable"))

    def test_no_data_extensions_duplicates_or_broader_claims(self):
        for data in (
            raw(scope="internet"), raw(host="local"), raw(checks=[]), raw(passed=1),
            raw(physical_hosts=3), raw(cleaned=False), raw(duration_ms=1.2),
            raw(passed=False, stopped_at=trial.STEPS[2], checks=trial.STEPS[:1]),
            raw(passed=False, stopped_at="shutdown"), raw(family="unavailable"),
            raw(public_reachability_tested=True), raw(checks=trial.STEPS[::-1]),
            raw(source_revision="a"*40+"\n"), raw().replace(b"{", b'{"passed":true,', 1),
            b" "*(trial.LIMIT+1), raw(arch="unknown\n"),
        ):
            with self.assertRaises(ValueError):
                trial.read_report(data)

    def test_groups_by_build_and_family_without_host_claims(self):
        with tempfile.TemporaryDirectory() as folder:
            reports = [raw(), raw(), raw(family="IPv4"), raw(duration_ms=2034),
                       raw(source_revision="a"*40), raw(passed=False, stopped_at="shutdown", cleaned=False)]
            paths = [Path(folder) / f"input-{n}.json" for n in range(len(reports))]
            for path, data in zip(paths, reports):
                path.write_bytes(data)
            result = trial.summarize(paths)
            self.assertNotIn(folder, json.dumps(result))
            self.assertEqual(result["identical_content_ignored"], 1)
            self.assertEqual(result["distinct_reports"], 5)
            self.assertEqual(len(result["groups"]), 3)
            combined = next(g for g in result["groups"] if g["reports"] == 3)
            self.assertEqual(combined["pass_median_ms"], 1634)
            self.assertEqual(combined["stopped_at"], {"shutdown": 1})
            self.assertFalse(result["unique_machines_known"])


if __name__ == "__main__":
    unittest.main()
