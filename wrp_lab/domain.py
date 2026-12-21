"""One authoritative world with two known, mutually visible member identities."""
from contextlib import closing
import re
import sqlite3

from .wire import decode, digest, encode

FIELDS = {
    "Start": {"op", "version"},
    "Finish": {"op", "task", "result"},
    "Adopt": {"op", "task"},
    "Publish": {"op", "version"},
    "Revoke": {"op"},
    "Lookup": {"op"},
    "Sync": {"cursor"},
}


def valid(cmd):
    if type(cmd) is not dict or type(cmd.get("action")) is not str:
        return False
    required = FIELDS.get(cmd["action"])
    if required is None or set(cmd) != required | {"action"}:
        return False
    for name in required:
        v = cmd[name]
        if name in ("version", "cursor"):
            if type(v) is not int or not 0 <= v < 2**53:
                return False
        elif name == "task":
            if type(v) is not str or not re.fullmatch(r"[ab]/[a-z0-9-]{1,32}", v):
                return False
        elif name == "result":
            if type(v) is not bytes or len(v) != 32:
                return False
        elif type(v) is not str or not re.fullmatch(r"[a-z0-9-]{1,32}", v):
            return False
    return True


def setup(path):
    with closing(sqlite3.connect(path)) as db:
        db.executescript("""
            PRAGMA journal_mode=WAL;
            CREATE TABLE IF NOT EXISTS world(
                id INTEGER PRIMARY KEY CHECK(id=1), revision INTEGER, spent INTEGER,
                held INTEGER, CHECK(spent>=0 AND held>=0 AND spent+held<=10));
            INSERT OR IGNORE INTO world VALUES(1,17,0,0);
            CREATE TABLE IF NOT EXISTS tasks(
                task TEXT PRIMARY KEY, owner TEXT, revision INTEGER, phase TEXT, result BLOB);
            CREATE UNIQUE INDEX IF NOT EXISTS only_one_running ON tasks(phase)
                WHERE phase='RUNNING';
            CREATE TABLE IF NOT EXISTS revoked(actor TEXT PRIMARY KEY);
            CREATE TABLE IF NOT EXISTS decisions(
                actor TEXT, op TEXT, hash BLOB, receipt BLOB, PRIMARY KEY(actor,op));
            CREATE TABLE IF NOT EXISTS events(seq INTEGER PRIMARY KEY, body BLOB);
        """)


def transition(db, actor, cmd):
    revision, spent, held = db.execute("SELECT revision,spent,held FROM world").fetchone()
    action = cmd["action"]
    if action == "Revoke":
        db.execute("INSERT OR IGNORE INTO revoked VALUES(?)", (actor,))
        return {"status": "REVOKED"}
    if action == "Publish":
        if revision != cmd["version"] or revision >= 2**53 - 1:
            return {"status": "STALE_INPUT"}
        db.execute("UPDATE world SET revision=revision+1")
        return {"status": "PUBLISHED", "version": revision + 1}
    revoked = db.execute("SELECT 1 FROM revoked WHERE actor=?", (actor,)).fetchone()
    if action == "Start":
        if revoked:
            return {"status": "DENIED"}
        if revision != cmd["version"]:
            return {"status": "STALE_INPUT"}
        if held:
            return {"status": "BUSY"}
        if spent + 3 > 10:
            return {"status": "BUDGET"}
        task = actor + "/" + cmd["op"]
        db.execute("UPDATE world SET held=3")
        db.execute("INSERT INTO tasks VALUES(?,?,?,'RUNNING',NULL)", (task, actor, revision))
        return {"status": "RESERVED", "task": task, "version": revision}
    row = db.execute("SELECT owner,revision,phase FROM tasks WHERE task=?", (cmd["task"],)).fetchone()
    if not row or row[0] != actor:
        return {"status": "DENIED"}
    _, original, phase = row
    if action == "Finish":
        if phase != "RUNNING":
            return {"status": "ALREADY_DONE"}
        # Only the exact deterministic fixture counts as a verified trial.
        if cmd["result"] != digest(["trial", cmd["task"], original]):
            return {"status": "BAD_RESULT"}
        db.execute("UPDATE tasks SET phase='DONE',result=? WHERE task=?",
                   (cmd["result"], cmd["task"]))
        db.execute("UPDATE world SET spent=spent+held,held=0")
        return {"status": "COMPLETED", "task": cmd["task"], "version": original,
                "result": cmd["result"], "cost": held}
    if revoked:
        return {"status": "DENIED"}
    if original != revision:
        return {"status": "STALE_INPUT"}
    if phase != "DONE":
        return {"status": "NOT_READY"}
    db.execute("UPDATE tasks SET phase='ADOPTED' WHERE task=?", (cmd["task"],))
    return {"status": "ADOPTED", "task": cmd["task"], "version": original}


def apply(path, actor, cmd, *, fence=None):
    if actor not in ("a", "b") or not valid(cmd):
        return {"status": "INVALID"}
    with closing(sqlite3.connect(path, isolation_level=None, uri=fence is not None)) as db:
        db.execute("PRAGMA synchronous=FULL")
        db.execute("BEGIN IMMEDIATE")
        if fence is not None:
            current = db.execute("SELECT writer,epoch FROM authority WHERE id=1").fetchone()
            if current != fence:
                return {"status": "FENCED", "ready_epoch": fence[1]}
        if cmd["action"] == "Sync":
            cursor = cmd["cursor"]
            head = db.execute("SELECT coalesce(max(seq),0) FROM events").fetchone()[0]
            if cursor > head:
                return {"status": "BAD_CURSOR"}
            rows = db.execute("SELECT seq,body FROM events WHERE seq>? ORDER BY seq LIMIT 32",
                              (cursor,)).fetchall()
            return {"status": "SYNC", "head": head,
                    "events": [dict(seq=s, **decode(b)) for s, b in rows]}
        key = actor, cmd["op"]
        old = db.execute("SELECT hash,receipt FROM decisions WHERE actor=? AND op=?", key).fetchone()
        if cmd["action"] == "Lookup":
            return decode(old[1]) if old else {"status": "UNKNOWN"}
        if old:
            return decode(old[1]) if digest(cmd) == old[0] else {"status": "ID_CONFLICT"}
        result = transition(db, actor, cmd)
        if result["status"] in {"RESERVED", "COMPLETED", "ADOPTED", "PUBLISHED", "REVOKED"}:
            event = dict(actor=actor, **result)
            result["seq"] = db.execute("INSERT INTO events(body) VALUES(?)",
                                       (encode(event),)).lastrowid
        db.execute("INSERT INTO decisions VALUES(?,?,?,?)", (*key, digest(cmd), encode(result)))
        db.commit()
        return result
