"""SQLite decision journal for WRP replay. All callbacks run in a single write transaction."""
from contextlib import closing, contextmanager
from dataclasses import dataclass
from pathlib import Path
import sqlite3

from .replay import classify, Outcome


@dataclass(frozen=True)
class Operation:
    world: str
    domain: str
    actor: str
    operation: str

    def fields(self):
        key = (self.world, self.domain, self.actor, self.operation)
        if not all(type(x) is str and x for x in key):
            raise ValueError('incomplete operation scope')
        return key


@dataclass(frozen=True)
class Reply:
    status: str
    position: int | None = None
    replayed: bool = False


_WHERE = 'world=? AND domain=? AND actor=? AND operation=?'


class Journal:
    """Trusted local file with complete key coverage, including tombstones."""
    def __init__(self, path, *, create=False):
        self.path = Path(path).resolve()
        if create:
            with self.path.open('xb'):
                pass
            with self.transaction() as db:
                db.execute("""CREATE TABLE wrp_decision (
                    position INTEGER PRIMARY KEY, world TEXT NOT NULL, domain TEXT NOT NULL,
                    actor TEXT NOT NULL, operation TEXT NOT NULL, digest TEXT, status TEXT,
                    UNIQUE(world,domain,actor,operation),
                    CHECK ((digest IS NULL AND status IS NULL) OR
                           (digest IS NOT NULL AND status IS NOT NULL AND
                            status IN ('COMMITTED','REJECTED'))))""")
        else:
            with self.transaction() as db:
                db.execute('SELECT position FROM wrp_decision LIMIT 0')

    @contextmanager
    def transaction(self):
        uri = self.path.as_uri() + '?mode=rw'
        with closing(sqlite3.connect(uri, uri=True, isolation_level=None, timeout=10)) as db, db:
            db.execute('PRAGMA foreign_keys=ON')
            db.execute('PRAGMA synchronous=FULL')
            db.execute('BEGIN IMMEDIATE')
            yield db

    def prune(self, through):
        """Remove outcome and digest but retain keys and positions."""
        if type(through) is not int or through < 0:
            raise ValueError('invalid cut')
        with self.transaction() as db:
            return db.execute('UPDATE wrp_decision SET digest=NULL,status=NULL '
                              'WHERE position<=? AND digest IS NOT NULL', (through,)).rowcount

    def submit(self, key, digest, *, authorize, apply):
        """Caller authenticates the principal and computes the canonical business digest.

        authorize(db, key, permission) must be a trusted read-only policy.
        apply(db) returns COMMITTED or REJECTED. Neither callback may commit or
        perform external effects. Use a transactional outbox for external delivery.
        """
        fields = key.fields()
        if type(digest) is not str or not digest:
            raise ValueError('invalid digest')
        with self.transaction() as db:
            if authorize(db, key, 'read') is not True:
                return Reply('DENIED')
            row = db.execute('SELECT digest,status,position FROM wrp_decision WHERE ' + _WHERE,
                             fields).fetchone()
            outcome = classify(digest, row[0] if row else None, absence_proven=row is None)
            if outcome == Outcome.REPLAY:
                return Reply(row[1], row[2], True)
            if outcome != Outcome.NEW:
                return Reply(outcome.value)
            if authorize(db, key, 'write') is not True:
                return Reply('DENIED')
            db.execute('SAVEPOINT domain_effect')
            status = apply(db)
            if status not in ('COMMITTED', 'REJECTED'):
                raise ValueError('nonterminal outcome')
            if status == 'REJECTED':
                db.execute('ROLLBACK TO domain_effect')
            db.execute('RELEASE domain_effect')
            pos = db.execute('INSERT INTO wrp_decision(world,domain,actor,operation,digest,status) '
                             'VALUES(?,?,?,?,?,?)', (*fields, digest, status)).lastrowid
            return Reply(status, pos)
