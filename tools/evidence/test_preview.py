"""Check automatic relay evidence without any native clients, network or credentials."""
from copy import deepcopy
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from evidence.distributed import automatic_observations
from evidence.preview import check_run


def routes():
    def row(i, direct, ok):
        return {"index": i, "family": "ipv4", "adapter": "direct" if direct else "tunnel",
                "status": "quorum_read" if ok else "unavailable"}
    return {
        "paired": [row(i, i >= 2, i < 2) for i in range(4)],
        "standby": [row(i, i >= 1, i < 1) for i in range(3)],
        "isolated": [row(i, True, False) for i in range(2)],
        "direct": [row(i, True, i == 1) for i in range(2)],
    }


def physical():
    return {
        "physical_hosts": 3, "voter_hosts": [1, 2, 3], "passed": True, "changed_inputs": [],
        "started_utc": "2026-12-24T00:00:00+00:00", "finished_utc": "2026-12-24T00:00:01+00:00",
        "execution_mode": "prebuilt-no-remote-tests", "remote_builds": [], "prebuilt_linux_abi": "musl",
        "source_archive_uploaded": False, "source_before": {"a": "x"}, "source_after": {"a": "x"},
        "cleanup": [dict(architecture=arch, removed_temporary_directory=True)
                    for arch in ("aarch64", "x86_64")] + [dict(member=1, removed_temporary_directory=True)]
    }


class PreviewTests(unittest.TestCase):
    def test_only_the_replacement_can_read_after_isolation(self):
        phases = routes()
        observed = automatic_observations(phases, [1, 3, 2])
        self.assertEqual(observed["direct"], ["unavailable", "quorum_read"])
        with self.assertRaises(ValueError):
            automatic_observations(phases, [1, 2, 2])
        phases["direct"][0]["status"], phases["direct"][1]["status"] = "quorum_read", "unavailable"
        self.assertEqual(automatic_observations(phases, [1, 2, 2])["direct"][0], "quorum_read")

    def test_rejects_reordered_or_missing_routes_and_never_exports_extra_data(self):
        template = routes()
        for change in (
                lambda p: p["standby"].reverse(),
                lambda p: p["paired"].pop(),
                lambda p: p["paired"][0].update(index=False),
                lambda p: p["paired"][1].update(adapter="direct"),
                lambda p: p["isolated"][1].update(status="quorum_read"),
                lambda p: p["direct"][0].update(status="quorum_read"),
                lambda p: p["paired"][1].update(path="private")):
            item = deepcopy(template)
            change(item)
            with self.subTest(change=change), self.assertRaises(ValueError):
                automatic_observations(item, [1, 3, 2])

    def test_bound_prebuilt_deployment_and_cleanup(self):
        check_run(physical(), False)
        for changes in ({"voter_hosts": [1, 2, 2]}, {"voter_hosts": [True, 2, 3]},
                        {"cleanup": []}, {"source_after": {}}, {"changed_inputs": ["a"]},
                        {"passed": 1}, {"error": "failed"}, {"prebuilt_linux_abi": "gnu"},
                        {"source_archive_uploaded": True}, {"remote_builds": [{}]}):
            with self.subTest(changes=changes), self.assertRaises(ValueError):
                check_run({**physical(), **changes}, False)


if __name__ == "__main__":
    unittest.main()
