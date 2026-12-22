"""Local WRP reserve-1 crash probe. Run via python conformance/scenarios/check_durability.py."""
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
import json
from multiprocessing import get_context
import os
from pathlib import Path
import sqlite3
import sys
from tempfile import TemporaryDirectory
from threading import Barrier

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from check_v04 import Slot, read, valid

SCHEMA = """
CREATE TABLE domain_state (
    id INTEGER PRIMARY KEY CHECK(id = 1),
    version INTEGER NOT NULL,
    owner TEXT,
    reserved INTEGER NOT NULL CHECK(reserved BETWEEN 0 AND 10)
);
INSERT INTO domain_state VALUES (1, 0, NULL, 0);
CREATE TABLE decisions (
    op_key TEXT PRIMARY KEY, command TEXT NOT NULL, receipt TEXT NOT NULL
);
CREATE TABLE events (
    version INTEGER PRIMARY KEY, op_key TEXT NOT NULL UNIQUE REFERENCES decisions(op_key)
);
CREATE TABLE outbox (
    version INTEGER PRIMARY KEY REFERENCES events(version)
);
"""
CUTS = ("before_begin", "after_state", "before_commit", "after_commit")


def require(ok, detail):
    if not ok:
        raise AssertionError(detail)


def connect(path):
    db = sqlite3.connect(path, isolation_level=None, timeout=10)
    db.execute("PRAGMA foreign_keys=ON")
    db.execute("PRAGMA synchronous=FULL")
    return db


def initialize(path):
    with closing(connect(path)) as db:
        require(db.execute("PRAGMA journal_mode=WAL").fetchone()[0] == "wal", "WAL unavailable")
        db.executescript(SCHEMA)


def stop_if(point, target):
    if point == target:
        os._exit(73)


def reserve(path, cmd, context, cut=None):
    # Synthetic authority and read privileges come from the test harness.
    with closing(connect(path)) as db:
        stop_if("before_begin", cut)
        db.execute("BEGIN IMMEDIATE")
        slot = Slot()
        slot.version, slot.owner, slot.reserved = db.execute(
            "SELECT version, owner, reserved FROM domain_state WHERE id=1").fetchone()
        if not valid(cmd):
            return slot.apply(cmd, context)
        key = tuple(cmd[k] for k in ("world", "domain", "actor", "operation"))
        encoded = json.dumps(key)
        previous = db.execute("SELECT command, receipt FROM decisions WHERE op_key=?",
                              (encoded,)).fetchone()
        if previous:
            slot.history[key] = (json.loads(previous[0]), json.loads(previous[1]))
        result = slot.apply(cmd, context)
        if previous or key not in slot.history:
            return result  # closing the connection ends this read-only transaction
        changed = result[0] == "COMMITTED"
        if changed:
            db.execute("UPDATE domain_state SET version=?,owner=?,reserved=? WHERE id=1",
                       (slot.version, slot.owner, slot.reserved))
            stop_if("after_state", cut)
        db.execute("INSERT INTO decisions VALUES (?,?,?)",
                   (encoded, json.dumps(cmd), json.dumps(result)))
        if changed:
            db.execute("INSERT INTO events VALUES (?,?)", (slot.version, encoded))
            db.execute("INSERT INTO outbox VALUES (?)", (slot.version,))
        stop_if("before_commit", cut)
        db.execute("COMMIT")
        stop_if("after_commit", cut)
        return result


def inspect(path):
    with closing(connect(path)) as db:
        require(db.execute("PRAGMA integrity_check").fetchall() == [("ok",)], "integrity failure")
        require(not db.execute("PRAGMA foreign_key_check").fetchall(), "foreign key failure")
        state = db.execute("SELECT version,owner,reserved FROM domain_state").fetchone()
        counts = tuple(db.execute("SELECT count(*) FROM " + table).fetchone()[0]
                       for table in ("decisions", "events", "outbox"))
        return state, counts


def run(folder):
    cases = read("cases.json")
    base = cases["base"]
    total = 0
    for index, scenario in enumerate(cases["scenarios"]):
        path = folder / f"case{index}.db"
        initialize(path)
        for step in scenario["steps"]:
            actual = reserve(path, base | step["patch"], step["context"])
            require(actual == step["expect"], (scenario["name"], actual, step["expect"]))
            total += 1
    print("SQLite reserve-1 steps passed:", total)

    committed = ((1, "alice", 6), (1, 1, 1))
    empty = ((0, None, 0), (0, 0, 0))
    for cut in CUTS:
        path = folder / (cut + ".db")
        initialize(path)
        child = get_context("spawn").Process(target=reserve, args=(path, base, {}, cut))
        child.start()
        child.join(15)
        if child.is_alive():
            child.terminate()
            child.join()
            raise TimeoutError(cut)
        require(child.exitcode == 73, (cut, child.exitcode))
        child.close()
        recovered = inspect(path)
        require(recovered == (committed if cut == "after_commit" else empty), recovered)
        for ctx in ({}, {"write": False, "now": 120, "epoch": 8}):
            require(reserve(path, base, ctx) == ["COMMITTED", 1, 6], cut)
        require(reserve(path, base, {"read": False})[0] == "DENIED", cut)
        require(reserve(path, base | {"amount": 2}, {})[0] == "ID_CONFLICT", cut)
        require(inspect(path) == committed, cut)
        print(cut, "recovered", recovered, "after retries", committed)

    # Same logical writer, independent SQLite connections with simultaneous callers.
    path = folder / "race.db"
    initialize(path)
    gate = Barrier(2, timeout=10)

    def contender(cmd):
        gate.wait()
        return reserve(path, cmd, {"actor": cmd["actor"]})

    pair = [base, base | dict(actor="bob", grant="gb", amount=5)]
    with ThreadPoolExecutor(max_workers=2) as pool:
        results = list(pool.map(contender, pair))
    require(sorted(x[0] for x in results) == ["COMMITTED", "VERSION_CONFLICT"], results)
    winner = pair[next(i for i, x in enumerate(results) if x[0] == "COMMITTED")]
    require(inspect(path) == ((1, winner["actor"], winner["amount"]), (2, 1, 1)), results)
    print("Two connections: one winner, two decisions, one event and one outbox item")


if __name__ == "__main__":
    with TemporaryDirectory(prefix="wrp-probe-") as root:
        run(Path(root))
