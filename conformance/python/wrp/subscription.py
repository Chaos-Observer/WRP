"""Durable, monotonic read cursor for one fixed W1 group and one bounded segment."""
from contextlib import closing, contextmanager
from pathlib import Path
import sqlite3

from .witness import head, require, term_number


class Subscription:
    """verify(raw) must check the pinned group, certificate and application replay.

    It returns (term, history). Never use a peer-supplied verifier. Consumers
    should render the verified snapshot; this object cannot authorize writes.
    """

    def __init__(self, path, config, verify, *, create=False):
        head(config, [])
        self.config = config
        self.verify = verify
        path = Path(path).resolve()
        self.uri = path.as_uri() + '?mode=rw'
        if create:
            with path.open('xb'):
                pass
            with self._transaction() as db:
                db.execute('CREATE TABLE subscription (id INTEGER PRIMARY KEY CHECK(id=1), '
                           'config BLOB NOT NULL, certificate BLOB NOT NULL)')
                db.execute('INSERT INTO subscription VALUES (1, ?, ?)', (config, b''))
        self.read()

    @contextmanager
    def _transaction(self):
        with closing(sqlite3.connect(self.uri, uri=True, isolation_level=None, timeout=5)) as db, db:
            db.execute('PRAGMA synchronous=FULL')
            db.execute('BEGIN IMMEDIATE')
            yield db

    def _checked(self, raw):
        require(type(raw) is bytes and 0 < len(raw) <= 65536, 'certificate size')
        term, history = self.verify(raw)
        require(term_number(term), 'term')
        head(self.config, history)
        return term, history

    def _read(self, db):
        row = db.execute('SELECT config,certificate FROM subscription WHERE id=1').fetchone()
        require(row and row[0] == self.config, 'subscription binding')
        raw = row[1]
        term, history = self._checked(raw) if raw != b'' else (0, [])
        return raw, term, history

    def read(self):
        with self._transaction() as db:
            return self._read(db)[0]

    def advance(self, certificate):
        """Return True only after a new verified cursor commits. Serialize competing readers."""
        term, history = self._checked(certificate)
        with self._transaction() as db:
            _, old_term, prior = self._read(db)
            require(term >= old_term, 'stale term')
            require(history[:len(prior)] == prior, 'history changed')
            if term == old_term and len(history) == len(prior):
                return False
            db.execute('UPDATE subscription SET certificate=? WHERE id=1', (certificate,))
        return True
