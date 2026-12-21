"""Single-domain release experiment. Inputs model authenticated local decisions."""
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from dataclasses import asdict, dataclass, replace
import json
from multiprocessing import get_context
import os
from pathlib import Path
import sqlite3
from tempfile import TemporaryDirectory
from threading import Barrier
import unittest


@dataclass(frozen=True)
class Change:
    key: str
    artifact: str = "museum-v2"
    provider: str = "audio-a"
    base: int = 1
    policy: int = 1
    start: int = 10
    end: int = 20

    def body(self):
        return json.dumps(asdict(self), sort_keys=True)


def connect(path):
    db = sqlite3.connect(path, isolation_level=None, timeout=10)
    db.execute("PRAGMA synchronous=FULL")
    return db


def initialize(path):
    with closing(connect(path)) as db:
        db.execute("PRAGMA journal_mode=WAL")
        db.executescript("""
            CREATE TABLE current(id INTEGER PRIMARY KEY CHECK(id=1),
                version INTEGER, policy INTEGER, artifact TEXT, hold INTEGER);
            INSERT INTO current VALUES(1,1,1,'museum-v1',0);
            CREATE TABLE proposals(k TEXT PRIMARY KEY, body TEXT);
            CREATE TABLE evidence(k TEXT, principal TEXT, seq INTEGER, allowed INTEGER,
                PRIMARY KEY(k,principal));
            CREATE TABLE decisions(k TEXT PRIMARY KEY, version INTEGER UNIQUE, body TEXT);
            CREATE TABLE outbox(k TEXT PRIMARY KEY, version INTEGER UNIQUE);
        """)


def prepare(path, change):
    with closing(connect(path)) as db:
        db.execute("INSERT INTO proposals VALUES(?,?)", (change.key, change.body()))


def record(path, change, who, seq, allowed):
    # seq comes from an ordered authority. A revoked approval defeats older deliveries.
    with closing(connect(path)) as db:
        db.execute("BEGIN IMMEDIATE")
        row = db.execute("SELECT body FROM proposals WHERE k=?", (change.key,)).fetchone()
        if row != (change.body(),):
            return "CONFLICT"
        old = db.execute("SELECT seq,allowed FROM evidence WHERE k=? AND principal=?",
                         (change.key, who)).fetchone()
        if old and seq <= old[0]:
            return "OLD" if seq < old[0] or allowed == old[1] else "CONFLICT"
        db.execute("INSERT OR REPLACE INTO evidence VALUES(?,?,?,?)",
                   (change.key, who, seq, int(allowed)))
        db.commit()
        return "OK"


def activate(path, change, now=12, cut=None):
    with closing(connect(path)) as db:
        db.execute("BEGIN IMMEDIATE")
        key, body = change.key, change.body()
        if db.execute("SELECT body FROM proposals WHERE k=?", (key,)).fetchone() != (body,):
            return "CONFLICT"
        prior = db.execute("SELECT version FROM decisions WHERE k=?", (key,)).fetchone()
        if prior:
            return "REPLAY"
        version, policy, hold = db.execute("SELECT version,policy,hold FROM current").fetchone()
        if hold:
            return "HOLD"
        if (change.base, change.policy) != (version, policy):
            return "STALE"
        if not change.start <= now < change.end:
            return "WINDOW"
        allowed = {r[0] for r in db.execute(
            "SELECT principal FROM evidence WHERE k=? AND allowed=1", (key,))}
        if len(allowed & {"a", "b", "c"}) < 2:
            return "QUORUM"
        if "owner" not in allowed:
            return "CONSENT"
        db.execute("UPDATE current SET version=version+1, artifact=?", (change.artifact,))
        if cut == "head":
            os._exit(72)
        db.execute("INSERT INTO decisions VALUES(?,?,?)", (key, version + 1, body))
        db.execute("INSERT INTO outbox VALUES(?,?)", (key, version + 1))
        if cut == "before":
            os._exit(72)
        db.commit()
        if cut == "after":
            os._exit(72)
        return "APPLIED"


class Release(unittest.TestCase):
    def setUp(self):
        folder = TemporaryDirectory(prefix="wrp-release-")
        self.addCleanup(folder.cleanup)
        self.db = Path(folder.name) / "release.db"
        initialize(self.db)
        self.p = Change("r1")
        self.approve(self.p)

    def approve(self, change):
        prepare(self.db, change)
        for principal in ("a", "b", "owner"):
            self.assertEqual(record(self.db, change, principal, 1, True), "OK")

    def verify(self, winner=None):
        with closing(connect(self.db)) as db:
            self.assertEqual(db.execute("PRAGMA integrity_check").fetchone(), ("ok",))
            self.assertEqual(db.execute("SELECT version,artifact FROM current").fetchall(),
                             [(2, winner.artifact)] if winner else [(1, "museum-v1")])
            self.assertEqual(db.execute("SELECT k,version,body FROM decisions").fetchall(),
                             [(winner.key, 2, winner.body())] if winner else [])
            self.assertEqual(db.execute("SELECT * FROM outbox").fetchall(),
                             [(winner.key, 2)] if winner else [])

    def test_withdraw_vote(self):
        record(self.db, self.p, "b", 2, False)
        self.assertEqual(record(self.db, self.p, "b", 1, True), "OLD")
        self.assertEqual(activate(self.db, self.p), "QUORUM")
        self.verify()

    def test_withdraw_consent(self):
        record(self.db, self.p, "owner", 2, False)
        record(self.db, self.p, "c", 1, True)
        self.assertEqual(activate(self.db, self.p), "CONSENT")
        self.verify()

    def test_policy_and_hold(self):
        with closing(connect(self.db)) as db:
            db.execute("UPDATE current SET hold=1")
        self.assertEqual(activate(self.db, self.p), "HOLD")
        with closing(connect(self.db)) as db:
            db.execute("UPDATE current SET hold=0, policy=2")
        self.assertEqual(activate(self.db, self.p), "STALE")
        self.verify()

    def test_window_and_provider(self):
        self.assertEqual(activate(self.db, self.p, now=20), "WINDOW")
        self.assertEqual(activate(self.db, replace(self.p, provider="audio-b")), "CONFLICT")
        self.verify()

    def test_competing_releases(self):
        other = Change("r2", artifact="other")
        self.approve(other)
        barrier = Barrier(2, timeout=10)

        def submit(change):
            barrier.wait()
            return activate(self.db, change)

        with ThreadPoolExecutor(max_workers=2) as pool:
            replies = list(pool.map(submit, [self.p, other]))
        self.assertCountEqual(replies, ["APPLIED", "STALE"])
        self.verify([self.p, other][replies.index("APPLIED")])

    def interrupt(self, cut):
        child = get_context("spawn").Process(target=activate, args=(self.db, self.p, 12, cut))
        child.start()
        child.join(15)
        if child.is_alive():
            child.terminate()
            child.join()
        self.assertEqual(child.exitcode, 72)
        child.close()
        self.verify(self.p if cut == "after" else None)
        self.assertEqual(activate(self.db, self.p), "REPLAY" if cut == "after" else "APPLIED")
        self.verify(self.p)

    def test_exit_after_pointer(self):
        self.interrupt("head")

    def test_exit_before_commit(self):
        self.interrupt("before")

    def test_exit_after_commit(self):
        self.interrupt("after")


if __name__ == "__main__":
    unittest.main()
