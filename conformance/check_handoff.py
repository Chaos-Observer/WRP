"""Bounded interleavings, WRP trial proposal. No networking or external effects."""
from itertools import permutations


def simulate(order):
    release, allowed, writer = 17, True, "old"
    cost, adopted, event_count = 0, None, 0
    result_seen = False
    for step in order:
        if step == "publish":
            release = 18
        elif step == "revoke":
            allowed = False
        elif step == "freeze":
            writer = None
        elif step == "resume":
            writer = "new"
        elif step.startswith("deliver"):
            if not result_seen:
                cost += 3
                result_seen = True
        elif step == writer and result_seen and allowed and release == 17 and adopted is None:
            adopted = step
            event_count += 1
        yield cost, adopted, event_count, bool(adopted and release == 17)


def main():
    counts = {"old": 0, "new": 0, None: 0}
    for order in permutations(("publish", "revoke", "freeze", "resume", "deliver1",
                               "deliver2", "old", "new")):
        pos = {name: i for i, name in enumerate(order)}
        if pos["freeze"] > pos["resume"]:
            continue
        # Independent interval oracle, first eligible attempt wins.
        first = min(pos["deliver1"], pos["deliver2"])
        end = min(pos["publish"], pos["revoke"])
        winner = None
        if first < pos["old"] < min(end, pos["freeze"]):
            winner = "old"
        elif max(first, pos["resume"]) < pos["new"] < end:
            winner = "new"
        for index, actual in enumerate(simulate(order)):
            decided = winner is not None and pos[winner] <= index
            expect = (3 if index >= first else 0, winner if decided else None,
                      int(decided), decided and index < pos["publish"])
            if expect != actual:
                raise AssertionError((order, index, expect, actual))
        counts[winner] += 1
    if sum(counts.values()) != 20160 or not all(counts.values()):
        raise AssertionError(counts)
    print("20160 orders, 161280 steps passed. Adoption outcomes:", counts)


if __name__ == "__main__":
    main()
