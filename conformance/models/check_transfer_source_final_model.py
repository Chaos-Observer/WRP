"""Finite single-transfer source-final candidate model. No cryptography or runtime claim."""
from collections import deque
from dataclasses import dataclass, replace
from datetime import datetime, timezone
import argparse
import json
from pathlib import Path

LOCKED, PREPARED, EXPORTED, ABORTED = 1, 2, 4, 8


@dataclass(frozen=True)
class State:
    source: str = "available"
    target: str = "empty"
    source_has_prepare: bool = False
    messages: int = 0
    source_up: bool = True
    target_up: bool = True
    target_cache: bool = False


def transitions(s):
    """Every edge represents one atomic persistent step or one lossy channel action."""
    yield "source restart" if not s.source_up else "source crash", replace(s, source_up=not s.source_up)
    yield "target restart" if not s.target_up else "target crash", replace(s, target_up=not s.target_up)
    if s.source_up:
        if s.source == "available":
            yield "source freeze", replace(s, source="locked")
        if s.source == "locked":
            yield "source announce lock", replace(s, messages=s.messages | LOCKED)
            yield "source cancel", replace(s, source="aborted")
            if s.source_has_prepare:
                yield "source export", replace(s, source="exported")
        if s.source == "exported":
            yield "source announce export", replace(s, messages=s.messages | EXPORTED)
        if s.source == "aborted":
            yield "source announce abort", replace(s, messages=s.messages | ABORTED)
        # A timeout has no authority to infer a final decision.
        yield "source local timeout", s
    if s.target_up:
        if s.target == "prepared":
            yield "target announce prepare", replace(s, messages=s.messages | PREPARED)
            yield "target cache load", replace(s, target_cache=True)
        yield "target cache reclaim", replace(s, target_cache=False)
        yield "target local timeout", s
    for bit, name in ((LOCKED, "lock"), (PREPARED, "prepare"), (EXPORTED, "export"), (ABORTED, "abort")):
        if not s.messages & bit:
            continue
        yield "drop " + name, replace(s, messages=s.messages & ~bit)
        # Keeping the message after delivery models arbitrary duplicate delivery.
        for keep in (False, True):
            base = replace(s, messages=s.messages if keep else s.messages & ~bit)
            if bit == PREPARED and s.source_up:
                yield "deliver prepare", replace(base, source_has_prepare=True) if s.source == "locked" else base
            if bit == LOCKED and s.target_up:
                # A durable cancellation tombstone prevents late lock resurrection.
                yield "deliver lock", replace(base, target="prepared") if s.target == "empty" else base
            if bit == EXPORTED and s.target_up:
                if s.target not in ("prepared", "active"):
                    raise AssertionError("export delivered without durable target preparation")
                yield "deliver export", replace(base, target="active")
            if bit == ABORTED and s.target_up:
                if s.target == "active":
                    raise AssertionError("abort delivered after activation")
                yield "deliver abort", replace(base, target="cancelled", target_cache=False)


def invariant(s):
    source_spendable = s.source in ("available", "aborted")
    if source_spendable and s.target == "active":
        raise AssertionError("two spendable rights")
    if s.target == "active" and s.source != "exported":
        raise AssertionError("target active without source export")
    if s.target == "cancelled" and s.source != "aborted":
        raise AssertionError("target cancellation lacks source abort")
    if s.source == "exported" and s.target not in ("prepared", "active"):
        raise AssertionError("durable target promise was lost")
    if s.messages & EXPORTED and s.source != "exported":
        raise AssertionError("export evidence lacks persistent source finality")
    if s.messages & ABORTED and s.source != "aborted":
        raise AssertionError("abort evidence lacks persistent source finality")


def terminal(s):
    return s.source_up and s.target_up and ((s.source == "exported" and s.target == "active")
                                            or (s.source == "aborted" and s.target == "cancelled"))


def explore():
    initial = State()
    queue, visited = deque([initial]), {initial}
    reverse = {initial: set()}
    edges, actions = 0, set()
    while queue:
        current = queue.popleft()
        invariant(current)
        for action, after in transitions(current):
            invariant(after)
            if current.source in ("exported", "aborted") and after.source != current.source:
                raise AssertionError("source finality changed")
            edges += 1
            actions.add(action)
            reverse.setdefault(after, set()).add(current)
            if after not in visited:
                visited.add(after)
                queue.append(after)
    # Existential recoverability only. Fair delivery is an explicit external assumption.
    complete = {s for s in visited if terminal(s)}
    queue, recoverable = deque(complete), set(complete)
    while queue:
        for before in reverse[queue.popleft()]:
            if before not in recoverable:
                recoverable.add(before)
                queue.append(before)
    if recoverable != visited:
        raise AssertionError(f"{len(visited - recoverable)} states have no completion path")
    # Negative controls ensure the safety predicates actually reject forbidden policies.
    negatives = [State(source="aborted", target="active"),
                 State(source="exported", target="empty"),
                 State(source="locked", target="cancelled"),
                 State(source="locked", messages=EXPORTED)]
    for candidate in negatives:
        try:
            invariant(candidate)
        except AssertionError:
            continue
        raise AssertionError("forbidden state accepted")
    return {"states": len(visited), "edges": edges, "actions": sorted(actions),
            "completion_states": len(complete), "all_states_have_completion_path": True,
            "negative_controls": len(negatives)}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--report", type=Path)
    args = parser.parse_args()
    result = explore()
    result.update(schema="wrp-source-final-model/1", passed=True,
                  created_utc=datetime.now(timezone.utc).isoformat(),
                  scope="single honest source and target, one transfer, durable crash recovery, lossy duplicate reorder channels",
                  exclusions=["proof verification", "Byzantine domains", "permanent storage loss", "multi-asset", "multi-hop", "runtime integration"],
                  liveness="existence of a completion path, no unconditional eventual delivery claim")
    if args.report:
        args.report.parent.mkdir(parents=True, exist_ok=True)
        with args.report.open("x", encoding="utf-8") as stream:
            json.dump(result, stream, ensure_ascii=False, indent=2)
            stream.write("\n")
    print(f"PASS source-final model: {result['states']} states, {result['edges']} edges, 4 negative controls")


if __name__ == "__main__":
    main()
