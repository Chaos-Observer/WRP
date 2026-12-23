"""Single-host durable handoff for a serial, idempotent checkpoint installer."""
from contextlib import closing, contextmanager
from pathlib import Path
import os
import sqlite3

from .segments import Segment
from .witness import require


class SealJournal:
    """One journal per local replica set. Callbacks run under its writer lock."""

    def __init__(self, path, genesis, *, create=False):
        self.uri = Path(path).resolve().as_uri() + '?mode=rw'
        self.genesis = genesis
        self._term = 0
        self._pid = None
        if create:
            with Path(path).open('xb'):
                pass
            with self._lock() as db:
                db.execute('CREATE TABLE handoff(id INTEGER PRIMARY KEY CHECK(id=1), '
                           'origin BLOB NOT NULL, pos INTEGER NOT NULL, config BLOB NOT NULL, '
                           'pending BLOB, last BLOB)')
                db.execute('INSERT INTO handoff VALUES(1,?,?,?,NULL,NULL)',
                           (genesis.config, genesis.start, genesis.config))
        self.status()

    @contextmanager
    def _lock(self):
        with closing(sqlite3.connect(self.uri, uri=True, isolation_level=None,
                                     timeout=15)) as db, db:
            db.execute('PRAGMA synchronous=FULL')
            db.execute('BEGIN IMMEDIATE')
            yield db

    @staticmethod
    def _current(db):
        row = db.execute("SELECT 1 FROM sqlite_master WHERE type='table' "
                         "AND name='coordinator'").fetchone()
        if row is None:
            return 0
        row = db.execute('SELECT term FROM coordinator WHERE id=1').fetchone()
        require(row and type(row[0]) is int and row[0] > 0, 'coordinator state')
        return row[0]

    @property
    def term(self):
        return self._term

    def current_term(self):
        with closing(sqlite3.connect(self.uri, uri=True)) as db:
            return self._current(db)

    def claim(self, expected):
        """Trusted local supervisor only. A claim belongs to this fresh handle."""
        require(type(expected) is int and 0 <= expected < 2**63-1, 'coordinator term')
        require(self._term == 0, 'already claimed')
        with self._lock() as db:
            require(self._current(db) == expected, 'stale coordinator')
            _, pending, _ = self._read(db)
            if expected == 0:
                require(pending is None, 'handoff pending')
                # Earlier binaries must fail closed on writes after activation.
                db.execute('ALTER TABLE handoff RENAME TO fenced_handoff')
                db.execute('CREATE TABLE coordinator(id INTEGER PRIMARY KEY CHECK(id=1), '
                           'term INTEGER NOT NULL CHECK(term>0))')
                db.execute('INSERT INTO coordinator VALUES(1,1)')
            else:
                db.execute('UPDATE coordinator SET term=term+1 WHERE id=1')
        self._pid = os.getpid()
        self._term = expected + 1
        return self._term

    @contextmanager
    def _writer(self):
        with self._lock() as db:
            require(self._current(db) == self._term and
                    (not self._term or self._pid == os.getpid()), 'stale coordinator')
            yield db

    def _read(self, db):
        table = 'fenced_handoff' if self._current(db) else 'handoff'
        row = db.execute(f'SELECT origin,pos,config,pending,last FROM {table} WHERE id=1').fetchone()
        require(row and row[0] == self.genesis.config, 'journal binding')
        return Segment(row[2], row[1]), row[3], row[4]

    def status(self):
        with closing(sqlite3.connect(self.uri, uri=True)) as db:
            db.execute('BEGIN')
            cursor, pending, _ = self._read(db)
        return cursor, pending is not None

    def active(self, callback):
        with self._writer() as db:
            cursor, pending, _ = self._read(db)
            require(pending is None, 'handoff pending')
            return callback(cursor)

    def prepare(self, cursor, payload, validate):
        require(type(payload) is bytes and 0 < len(payload) <= 65536, 'handoff size')
        with self._writer() as db:
            current, pending, last = self._read(db)
            if cursor != current:
                require(last == payload and cursor.start < current.start, 'stale handoff')
                return False
            require(pending is None or pending == payload, 'handoff conflict')
            validate(cursor, payload)
            table = 'fenced_handoff' if self._term else 'handoff'
            db.execute(f'UPDATE {table} SET pending=? WHERE id=1', (payload,))
            return True

    def resume(self, install, *, expected=None):
        with self._writer() as db:
            cursor, pending, last = self._read(db)
            if expected is not None and expected != pending:
                require(expected == last, 'stale handoff')
                return cursor
            if pending is None:
                return cursor
            following = install(cursor, pending)
            require(isinstance(following, Segment) and following.start > cursor.start,
                    'handoff position')
            table = 'fenced_handoff' if self._term else 'handoff'
            db.execute(f'UPDATE {table} SET pos=?,config=?,last=pending,pending=NULL WHERE id=1',
                       (following.start, following.config))
            return following
