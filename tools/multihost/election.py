"""Bounded, read-only quorum discovery with payload-free observations."""

import math
import subprocess
import time

from .clients import ClientFailure


class ElectionFailure(RuntimeError):
    """The fixed member states observed before one quorum-read deadline."""

    ALLOWED = ClientFailure.REASONS | frozenset({
        "process-exited", "request-timeout", "no-quorum", "quorum-readable",
        "unexpected-response", "unobserved",
    })

    def __init__(self, observed, record=None):
        self.observed = dict(observed)
        self.record = record
        super().__init__("no quorum-readable leader before deadline")


def wait_for_quorum(processes, snapshot, select, *, timeout=90, probe_timeout=15,
                    clock=time.monotonic, pause=time.sleep, observe=None):
    """Give every subprocess the remaining total budget. Never send a write.

    ``snapshot`` must honor its timeout argument. The controller measures wall
    time, which includes process startup and scheduling overhead. This is an
    acceptance deadline, with no protocol liveness claim.
    """
    if any(type(value) not in (int, float) or not math.isfinite(value) or value <= 0
           for value in (timeout, probe_timeout)):
        raise ValueError("positive finite quorum budgets required")
    if not processes or any(type(i) is not int or i not in (1, 2, 3) for i in processes):
        raise ValueError("expected one to three enrolled test members")
    started = clock()
    deadline = started + timeout
    states = {i: "unobserved" for i in processes}
    counts = dict.fromkeys(processes, 0)
    durations = dict.fromkeys(processes, 0)

    def record(outcome, member=None):
        result = {
            "outcome": outcome,
            "elapsed_ms": max(0, round((clock() - started) * 1000)),
            "budget_ms": round(timeout * 1000),
            "probes": sum(counts.values()),
            "members": [
                {"member": i, "state": states[i], "probes": counts[i],
                 "last_duration_ms": durations[i]}
                for i in sorted(states)
            ],
        }
        if member is not None:
            result["member"] = member
        if observe is not None:
            observe(result)
        return result

    while clock() < deadline:
        for member, process in list(processes.items()):
            remaining = deadline - clock()
            if remaining <= 0:
                break
            if not process.running():
                states[member] = "process-exited"
                continue
            before = clock()
            counts[member] += 1
            try:
                value = snapshot(member, timeout=min(probe_timeout, remaining))
            except ClientFailure as error:
                states[member] = error.reason if process.running() else "process-exited"
                continue
            except subprocess.TimeoutExpired:
                states[member] = "request-timeout" if process.running() else "process-exited"
                continue
            finally:
                durations[member] = max(0, round((clock() - before) * 1000))
            # A reply arriving after the acceptance deadline cannot turn it into
            # a passing observation. Its arrival is still visible in elapsed_ms.
            if clock() >= deadline:
                break
            if value == "Unavailable":
                states[member] = "no-quorum" if process.running() else "process-exited"
                continue
            selected = select(value)
            if selected is not None:
                states[member] = "quorum-readable"
                record("quorum-readable", member)
                return member, selected
            states[member] = "unexpected-response"
        remaining = deadline - clock()
        if remaining > 0:
            pause(min(0.1, remaining))
    raise ElectionFailure(states, record("deadline"))
