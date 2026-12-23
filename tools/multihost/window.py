"""Observe an overlapping readiness interval before any group injects faults."""

from datetime import datetime, timezone
from threading import Barrier, Lock
from time import perf_counter_ns

from evidence.replica import ACCOUNT_CASES_SHA256, PROFILES, SCHEMA, SIX_INVENTORIES, fingerprint


SERVICES = (*PROFILES, "account-assets")
MEMBERS = {1, 2, 3}


def utc():
    return datetime.now(timezone.utc).isoformat()


class Window:
    """Each worker holds its own three voters alive until the second rendezvous."""

    def __init__(self, timeout=180):
        self._lock = Lock()
        self._groups = {}
        self._probes = {}
        self._start = Barrier(len(SERVICES), action=self._open, timeout=timeout)
        self._finish = Barrier(len(SERVICES), action=self._close, timeout=timeout)
        self.evidence = None

    def abort(self):
        self._start.abort()
        self._finish.abort()

    def _require_live(self):
        if set(self._groups) != set(SERVICES):
            raise ValueError("missing expected domain")
        observed = set()
        for voters in self._groups.values():
            if set(voters) != MEMBERS:
                raise ValueError("expected three voter processes per service")
            for voter in voters.values():
                if not voter.running() or id(voter) in observed:
                    raise RuntimeError("a voter was absent or counted twice")
                observed.add(id(voter))
        return len(observed)

    def _open(self):
        self._require_live()
        self._opened = utc()
        self._begin = perf_counter_ns()

    def _close(self):
        live = self._require_live()
        if set(self._probes) != set(SERVICES):
            raise RuntimeError("missing fresh quorum read")
        if max(p["start_ns"] for p in self._probes.values()) >= min(
            p["end_ns"] for p in self._probes.values()
        ):
            raise RuntimeError("fresh read calls did not overlap")
        self.evidence = {
            "started_utc": self._opened,
            "finished_utc": utc(),
            "duration_ns": perf_counter_ns() - self._begin,
            "live_voters_at_both_barriers": live,
            "quorum_reads": dict(sorted(self._probes.items())),
        }

    def ready(self, service, trial):
        try:
            with self._lock:
                if service not in SERVICES or service in self._groups:
                    raise ValueError("unexpected service registration")
                self._groups[service] = trial.processes
            self._start.wait()
            start = perf_counter_ns()
            leader, _ = trial.leader()
            end = perf_counter_ns()
            if type(leader) is not int or leader not in MEMBERS:
                raise ValueError("expected a quorum-readable leader")
            with self._lock:
                self._probes[service] = {
                    "leader": leader, "start_ns": start - self._begin, "end_ns": end - self._begin
                }
            self._finish.wait()
        except BaseException:
            self.abort()
            raise


def inventories(groups, local):
    """Use the pre-existing ordered scenarios. A successful subset is insufficient."""
    if set(groups) != set(SERVICES):
        raise ValueError("incomplete services")
    normal = {}
    for service, group in groups.items():
        names = []
        for case in group["checks"]:
            name = case["name"]
            wrong_mode = "physical" if local else "local-process"
            if case["service"] != service or case["passed"] is not True or wrong_mode in name:
                raise ValueError("wrong result or placement")
            names.append(name.replace("local-process", "physical") if local else name)
        normal[service] = names
    six = {key: normal[key] for key in PROFILES}
    account = {"account-assets": normal["account-assets"]}
    summary = {}
    for label, values, expected in (
        ("six", six, SIX_INVENTORIES[SCHEMA]), ("account-assets", account, (74, ACCOUNT_CASES_SHA256))
    ):
        count = sum(map(len, values.values()))
        observed = fingerprint(values)
        if (count, observed) != expected:
            raise ValueError("ordered scenario inventory changed")
        summary[label] = {"passed": count, "sha256": observed}
    return summary
