"""Durable, per-member coordinator promise. Authentication belongs to the adapter."""
from contextlib import closing, contextmanager
from pathlib import Path
import sqlite3

from .witness import require, term_number


class CoordinatorFence:
    """One file per witness and fixed authority group, independent of W1 terms."""

    def __init__(self, path, scope, member, *, create=False):
        require(all(type(x) is bytes and len(x) == 32 for x in (scope, member)), 'fence binding')
        self.scope, self.member = scope, member
        self.uri = Path(path).resolve().as_uri() + '?mode=rw'
        if create:
            with Path(path).open('xb'):
                pass
            with self._transaction() as db:
                db.execute('CREATE TABLE promise(id INTEGER PRIMARY KEY CHECK(id=1), '
                           'scope BLOB NOT NULL, member BLOB NOT NULL, term INTEGER NOT NULL, '
                           'owner BLOB)')
                db.execute('INSERT INTO promise VALUES(1,?,?,0,NULL)', (scope, member))
        self.current()

    @contextmanager
    def _transaction(self):
        with closing(sqlite3.connect(self.uri, uri=True, isolation_level=None, timeout=10)) as db, db:
            db.execute('PRAGMA synchronous=FULL')
            db.execute('BEGIN IMMEDIATE')
            yield db

    def _read(self, db):
        row = db.execute('SELECT scope,member,term,owner FROM promise WHERE id=1').fetchone()
        require(row and row[:2] == (self.scope, self.member), 'fence binding')
        term, owner = row[2:]
        require((term == 0 and owner is None) or
                (term_number(term) and type(owner) is bytes and len(owner) == 32), 'fence state')
        return term, owner

    def current(self):
        with self._transaction() as db:
            return self._read(db)

    @staticmethod
    def _check(term, owner):
        require(term_number(term) and type(owner) is bytes and len(owner) == 32, 'fence term')

    def promise(self, term, owner):
        self._check(term, owner)
        with self._transaction() as db:
            previous, holder = self._read(db)
            require(term > previous or (term == previous and owner == holder), 'stale coordinator')
            db.execute('UPDATE promise SET term=?,owner=? WHERE id=1', (term, owner))

    def execute(self, term, owner, operation):
        self._check(term, owner)
        with self._transaction() as db:
            require(self._read(db) == (term, owner), 'stale coordinator')
            return operation()
