"""W1 durable acceptor. The transport authenticates all terms and quorum proofs."""
from contextlib import closing, contextmanager
from hashlib import sha256
from pathlib import Path
import sqlite3

MAX_LOG = 12288


def require(ok, reason):
    if not ok:
        raise ValueError(reason)


def term_number(term):
    return type(term) is int and 0 < term < 2**63


def head(config, history):
    """Domain-separated hash chain over exact command bytes, starting at the configuration."""
    require(type(config) is bytes and len(config) == 32, 'configuration')
    require(type(history) is list and len(history) <= 128, 'history')
    cursor = sha256(b'WRP-W1-ROOT\0' + config).digest()
    size = 0
    for entry in history:
        require(type(entry) is bytes and 0 < len(entry) <= 2048, 'entry')
        size += len(entry)
        require(size <= MAX_LOG, 'capacity')
        cursor = sha256(b'WRP-W1-LINK\0' + cursor + sha256(entry).digest()).digest()
    return cursor


def highest(promises):
    """Select by accepted term then position. Caller verifies distinct signers and binding."""
    require(len(promises) >= 2, 'quorum')
    chosen = max(promises, key=lambda item: (item[0],item[1]))
    require(all(p[2] == chosen[2] for p in promises if p[:2] == chosen[:2]), 'fork')
    return chosen


class Witness:
    """One fixed configuration, one durable promise and a complete last accepted history."""
    storage_version = 0

    def __init__(self, path, config, member, *, create=False):
        self.uri = Path(path).resolve().as_uri() + '?mode=rw'
        self.config, self.member = config, member
        require(type(member) is bytes and len(member) == 32, 'member')
        if create:
            with Path(path).open('xb'):
                pass
            with self.transaction() as db:
                if self.storage_version:
                    db.execute(f'PRAGMA user_version={self.storage_version}')
                db.execute('''CREATE TABLE state(id INTEGER PRIMARY KEY CHECK(id=1),
                    config BLOB, member BLOB, promised INTEGER, accepted INTEGER, root BLOB)''')
                db.execute('INSERT INTO state VALUES(1,?,?,0,0,?)',(config,member,head(config,[])))
                db.execute('CREATE TABLE history(pos INTEGER PRIMARY KEY, entry BLOB NOT NULL)')

    @contextmanager
    def transaction(self):
        with closing(sqlite3.connect(self.uri,uri=True,isolation_level=None,timeout=8)) as db, db:
            db.execute('PRAGMA synchronous=FULL')
            db.execute('BEGIN IMMEDIATE')
            yield db

    def _load(self, db):
        require(db.execute('PRAGMA main.user_version').fetchone()==(self.storage_version,),'witness mode')
        row = db.execute('SELECT config,member,promised,accepted,root FROM state WHERE id=1').fetchone()
        require(row and row[:2] == (self.config,self.member), 'binding')
        _,_,promised,accepted,root = row
        require(type(accepted) is int and type(promised) is int and 0 <= accepted <= promised < 2**63, 'state')
        history = []
        for pos,entry in db.execute('SELECT pos,entry FROM history ORDER BY pos'):
            require(pos == len(history)+1, 'gap')
            history.append(entry)
        require(head(self.config,history) == root and (accepted or not history), 'integrity')
        return promised,accepted,history

    def prepare(self, term):
        require(term_number(term), 'term')
        with self.transaction() as db:
            promised,accepted,history = self._load(db)
            # A new prepare round always takes a higher term, including after lost promises.
            require(term > promised, 'stale')
            db.execute('UPDATE state SET promised=?',(term,))
        return accepted,history

    def accept(self, term, history, *, adoption):
        """Call only with an authenticated adoption or certified parent plus one entry."""
        require(term_number(term), 'term')
        root = head(self.config,history)
        with self.transaction() as db:
            promised,accepted,prior = self._load(db)
            require(term == promised, 'stale')
            if accepted == term:
                require(history[:len(prior)] == prior, 'fork')
                require(not adoption or history == prior, 'repeat adoption')
            else:
                require(adoption, 'adoption required')
            db.execute('DELETE FROM history')
            db.executemany('INSERT INTO history VALUES(?,?)',enumerate(history,1))
            db.execute('UPDATE state SET accepted=?,root=?',(term,root))
        return root
