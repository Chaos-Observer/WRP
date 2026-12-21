"""SQLite crash and concurrency probe for WRP item moves.

This validates one local transactional design. It does not prove distributed
handoff, Byzantine safety, or a production storage configuration.
"""
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from multiprocessing import get_context
from pathlib import Path
import json
import os
import sqlite3
from tempfile import TemporaryDirectory
from threading import Barrier


SCHEMA = """
CREATE TABLE containers (
    container_id TEXT PRIMARY KEY,
    capacity INTEGER NOT NULL CHECK(capacity >= 0)
);
CREATE TABLE items (
    item_id TEXT PRIMARY KEY,
    owner TEXT NOT NULL,
    container_id TEXT NOT NULL REFERENCES containers(container_id),
    quantity INTEGER NOT NULL CHECK(quantity > 0),
    version INTEGER NOT NULL CHECK(version >= 0),
    state TEXT NOT NULL CHECK(state IN ('ACTIVE','DESTROYED'))
);
CREATE TABLE decisions (
    actor TEXT NOT NULL,
    operation TEXT NOT NULL,
    command TEXT NOT NULL,
    receipt TEXT NOT NULL,
    PRIMARY KEY(actor, operation)
);
CREATE TABLE events (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    actor TEXT NOT NULL,
    operation TEXT NOT NULL,
    item_id TEXT NOT NULL,
    from_container TEXT NOT NULL,
    to_container TEXT NOT NULL,
    version INTEGER NOT NULL,
    UNIQUE(actor, operation)
);
CREATE TABLE outbox (
    seq INTEGER PRIMARY KEY REFERENCES events(seq)
);
"""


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
        db.execute("PRAGMA journal_mode=WAL")
        db.executescript(SCHEMA)
        db.executemany("INSERT INTO containers VALUES (?,?)",
                       [("bag-a", 8), ("bag-b", 1), ("floor", 20)])
        db.executemany("INSERT INTO items VALUES (?,?,?,?,?,?)", [
            ("ore-a", "alice", "bag-a", 1, 0, "ACTIVE"),
            ("ore-b", "bob", "bag-a", 1, 0, "ACTIVE"),
        ])


def maybe_stop(point, cut):
    if point == cut:
        os._exit(79)


def move(path, actor, operation, item_id, target, expected_version, cut=None):
    command = {"action": "Move", "item": item_id, "target": target,
               "expected_version": expected_version}
    encoded = json.dumps(command, sort_keys=True, separators=(",", ":"))
    with closing(connect(path)) as db:
        maybe_stop("before_begin", cut)
        db.execute("BEGIN IMMEDIATE")
        prior = db.execute("SELECT command,receipt FROM decisions "
                           "WHERE actor=? AND operation=?",
                           (actor, operation)).fetchone()
        if prior:
            result = (prior[1] if prior[0] == encoded else "ID_CONFLICT")
            db.execute("COMMIT")
            return result

        row = db.execute("SELECT owner,container_id,quantity,version,state "
                         "FROM items WHERE item_id=?", (item_id,)).fetchone()
        if row is None:
            result = "NOT_FOUND"
        else:
            owner, source, quantity, version, state = row
            if owner != actor:
                result = "DENIED"
            elif state != "ACTIVE":
                result = "NOT_ACTIVE"
            elif version != expected_version:
                result = "STALE_VERSION"
            elif not db.execute("SELECT 1 FROM containers WHERE container_id=?",
                                (target,)).fetchone():
                result = "UNKNOWN_CONTAINER"
            elif source == target:
                result = "COMMITTED"
            else:
                used = db.execute("SELECT COALESCE(SUM(quantity),0) FROM items "
                                  "WHERE container_id=? AND state='ACTIVE'",
                                  (target,)).fetchone()[0]
                capacity = db.execute("SELECT capacity FROM containers "
                                      "WHERE container_id=?", (target,)).fetchone()[0]
                if used + quantity > capacity:
                    result = "NO_CAPACITY"
                else:
                    db.execute("UPDATE items SET container_id=?,version=version+1 "
                               "WHERE item_id=? AND version=?",
                               (target, item_id, expected_version))
                    maybe_stop("after_item_update", cut)
                    db.execute("INSERT INTO events(actor,operation,item_id,"
                               "from_container,to_container,version) "
                               "VALUES (?,?,?,?,?,?)",
                               (actor, operation, item_id, source, target,
                                expected_version + 1))
                    seq = db.execute("SELECT last_insert_rowid()").fetchone()[0]
                    db.execute("INSERT INTO outbox VALUES (?)", (seq,))
                    result = "COMMITTED"

        db.execute("INSERT INTO decisions VALUES (?,?,?,?)",
                   (actor, operation, encoded, result))
        maybe_stop("before_commit", cut)
        db.execute("COMMIT")
        maybe_stop("after_commit", cut)
        return result


def snapshot(path):
    with closing(connect(path)) as db:
        require(db.execute("PRAGMA integrity_check").fetchone() == ("ok",),
                "integrity check failed")
        require(not db.execute("PRAGMA foreign_key_check").fetchall(),
                "foreign key check failed")
        items = db.execute("SELECT item_id,owner,container_id,quantity,version,state "
                           "FROM items ORDER BY item_id").fetchall()
        counts = tuple(db.execute("SELECT COUNT(*) FROM " + table).fetchone()[0]
                       for table in ("decisions", "events", "outbox"))
        return tuple(items), counts


def crash_checks(folder):
    expected = (("ore-a", "alice", "bag-b", 1, 1, "ACTIVE"),
                ("ore-b", "bob", "bag-a", 1, 0, "ACTIVE"))
    empty = (("ore-a", "alice", "bag-a", 1, 0, "ACTIVE"),
             ("ore-b", "bob", "bag-a", 1, 0, "ACTIVE"))
    for cut in ("before_begin", "after_item_update", "before_commit", "after_commit"):
        path = folder / f"{cut}.db"
        initialize(path)
        process = get_context("spawn").Process(
            target=move, args=(path, "alice", "move-1", "ore-a", "bag-b", 0, cut))
        process.start()
        process.join(15)
        if process.is_alive():
            process.terminate()
            process.join()
            raise TimeoutError(cut)
        require(process.exitcode == 79, (cut, process.exitcode))
        process.close()
        state, counts = snapshot(path)
        committed = cut == "after_commit"
        require(tuple(state) == (expected if committed else empty), (cut, state))
        require(counts == ((1, 1, 1) if committed else (0, 0, 0)), (cut, counts))
        require(move(path, "alice", "move-1", "ore-a", "bag-b", 0) == "COMMITTED",
                "retry did not return original decision")
        require(move(path, "alice", "move-1", "ore-a", "floor", 0) == "ID_CONFLICT",
                "same operation key accepted changed content")
        require(snapshot(path) == ((expected), (1, 1, 1)), cut)
        print(cut, "recovered with one item move and one event")


def race_check(folder):
    path = folder / "capacity-race.db"
    initialize(path)
    gate = Barrier(2, timeout=10)

    def contender(item_id, actor):
        gate.wait()
        return move(path, actor, "move-" + item_id, item_id, "bag-b", 0)

    with ThreadPoolExecutor(max_workers=2) as pool:
        results = list(pool.map(lambda pair: contender(*pair),
                                [("ore-a", "alice"), ("ore-b", "bob")]))
    require(sorted(results) == ["COMMITTED", "NO_CAPACITY"], results)
    items, counts = snapshot(path)
    require(sum(q for _, _, container, q, _, state in items
                if container == "bag-b" and state == "ACTIVE") == 1, items)
    require(counts == (2, 1, 1), counts)
    print("Two connections competing for one slot: one commit, one rejection")


def run():
    with TemporaryDirectory(prefix="wrp-items-") as temp:
        folder = Path(temp)
        crash_checks(folder)
        race_check(folder)
    print("PASS: item move durability, idempotency, and capacity race")


if __name__ == "__main__":
    run()
