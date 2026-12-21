"""WRP 0.4 offline examples, Python 3.10+. No network or filesystem writes."""
import itertools
import json
from pathlib import Path
import re

ROOT = Path(__file__).resolve().parents[1] / "specs" / "v0.4"


def read(name):
    def unique(pairs):
        data = dict(pairs)
        if len(data) != len(pairs):
            raise ValueError("duplicate key")
        return data
    return json.loads((ROOT / name).read_text(encoding="utf-8"), object_pairs_hook=unique)


SCHEMA = read("reserve.schema.json")


def valid(cmd):
    """Only the decoded fixture subset, not a general JSON Schema validator."""
    if type(cmd) is not dict or set(cmd) != set(SCHEMA["required"]):
        return False
    for k, rule in SCHEMA["properties"].items():
        value = cmd[k]
        if "const" in rule:
            if value != rule["const"]:
                return False
        elif rule["type"] == "integer":
            if type(value) is not int or not rule["minimum"] <= value <= rule["maximum"]:
                return False
        elif rule["type"] == "string":
            if type(value) is not str or not re.fullmatch(rule["pattern"], value):
                return False
        else:
            raise ValueError(rule)
    return True


class Slot:
    def __init__(self):
        self.version = self.reserved = 0
        self.owner = None
        self.history = {}

    def apply(self, cmd, ctx):
        def result(code):
            return [code, self.version, self.reserved]

        if not valid(cmd):
            return result("INVALID")
        actor = ctx.get("actor", "alice")
        if (cmd["actor"] != actor or not ctx.get("read", True)
                or (cmd["world"], cmd["domain"]) != ("lab", "slots")):
            return result("DENIED")
        key = (cmd["world"], cmd["domain"], actor, cmd["operation"])
        if key in self.history:
            original, decision = self.history[key]
            return decision if cmd == original else result("ID_CONFLICT")
        if not ctx.get("online", True):
            return result("UNAVAILABLE")
        if cmd["epoch"] != ctx.get("epoch", 7):
            return result("STALE_EPOCH")
        if ctx.get("now", 100) >= cmd["expires"]:
            return result("EXPIRED")
        if not ctx.get("write", True) or cmd["grant"] != {"alice":"ga", "bob":"gb"}.get(actor):
            return result("DENIED")
        if cmd["rule"] != 1:
            code = "RULE_MISMATCH"
        elif cmd["expected"] != self.version:
            code = "VERSION_CONFLICT"
        elif self.reserved + cmd["amount"] > 10:
            code = "BUDGET"
        elif self.owner is not None:
            code = "BUSY"
        else:
            self.version += 1
            self.owner = actor
            self.reserved += cmd["amount"]
            code = "COMMITTED"
        self.history[key] = (cmd.copy(), result(code))
        return result(code)


def examples():
    data = read("cases.json")
    n = 0
    for scenario in data["scenarios"]:
        slot = Slot()
        for step in scenario["steps"]:
            cmd = data["base"] | step["patch"]
            actual = slot.apply(cmd, step["context"])
            if actual != step["expect"]:
                raise RuntimeError((scenario["name"], n, actual, step["expect"]))
            n += 1
    print("reserve-1:", len(data["scenarios"]), "scenarios,", n, "steps passed")
    a = data["base"]
    b = a | dict(actor="bob", grant="gb", amount=5)
    orders = set(itertools.permutations("aabb"))
    for order in orders:
        slot = Slot()
        for key in order:
            cmd = a if key == "a" else b
            slot.apply(cmd, {"actor":cmd["actor"]})
        winner = a if order[0] == "a" else b
        if (slot.owner, slot.version, slot.reserved) != (winner["actor"], 1, winner["amount"]):
            raise RuntimeError(order)
    print("one slot, two actors, duplicate deliveries:", len(orders), "orders passed")


def transfer(state, event):
    # One transaction. A prepared message may be delayed past a source abort.
    src, dst = state
    if event == "lock" and src == "available":
        src = "locked"
    elif event == "prepare" and src in ("locked", "aborted") and dst == "none":
        dst = "prepared"
    elif event == "export" and src == "locked" and dst == "prepared":
        src = "exported"
    elif event == "abort" and src == "locked":
        src = "aborted"
    elif event == "abort_proof" and src == "aborted":
        dst = "cancelled"
    elif event == "export_proof" and src == "exported" and dst == "prepared":
        dst = "active"
    return src, dst


def explore():
    initial = ("available", "none")
    pending, seen = [initial], {initial}
    events = ("lock", "prepare", "export", "abort", "abort_proof", "export_proof", "timeout")
    while pending:
        old = pending.pop()
        for event in events:
            state = transfer(old, event)
            src, dst = state
            if ((dst == "active" and src != "exported")
                    or (old[0] in ("exported", "aborted") and src != old[0])
                    or (old[1] in ("active", "cancelled") and dst != old[1])
                    or (event == "timeout" and state != old)):
                raise RuntimeError((old, event, state))
            if state not in seen:
                seen.add(state)
                pending.append(state)
    if not {("exported","active"), ("aborted","cancelled")} <= seen:
        raise RuntimeError("missing terminal states")
    print("one transfer:", len(seen), "reachable states,", len(seen)*len(events), "transitions checked")


if __name__ == "__main__":
    examples()
    explore()
