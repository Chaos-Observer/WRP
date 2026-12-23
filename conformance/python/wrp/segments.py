"""W2 fixed-membership segments. Consumers verify quorum signatures before advancing."""
from dataclasses import dataclass
from hashlib import sha256
from pathlib import Path
import sqlite3
from contextlib import closing
from .witness import require


def _digest(value):
    return type(value) is bytes and len(value) == 32


def link(previous, entry):
    require(_digest(previous) and type(entry) is bytes, 'link')
    return sha256(b'WRP-W1-LINK\0'+previous+sha256(entry).digest()).digest()


def state_hash(snapshot):
    require(type(snapshot) is bytes and 0 < len(snapshot) <= 24576, 'snapshot size')
    return sha256(b'WRP-W2-STATE\0'+snapshot).digest()


@dataclass(frozen=True)
class Segment:
    config: bytes
    start: int = 0

    def __post_init__(self):
        require(_digest(self.config) and type(self.start) is int and 0 <= self.start < 2**63,
                'segment')

    @classmethod
    def genesis(cls, group):
        require(_digest(group),'group')
        return cls(sha256(b'WRP-W2-GENESIS\0'+group).digest())

    def successor(self, count, sealed_root):
        require(type(count) is int and 1 <= count <= 127 and _digest(sealed_root), 'segment')
        position = self.start + count
        require(position < 2**63, 'position')
        material = self.config + position.to_bytes(8,'big') + sealed_root
        return Segment(sha256(b'WRP-W2-NEXT\0'+material).digest(),position)


class Archive:
    """Durable content-addressed state and immutable, locally checked checkpoint links."""
    def __init__(self, path, genesis, *, create=False):
        self.path = Path(path).resolve().as_uri() + '?mode=rw'
        if create:
            with Path(path).open('xb'):
                pass
            with closing(self.open()) as db, db:
                db.execute('CREATE TABLE states(id BLOB PRIMARY KEY, value BLOB NOT NULL)')
                db.execute('CREATE TABLE chain(pos INTEGER PRIMARY KEY, config BLOB UNIQUE, header BLOB, state BLOB)')
                db.execute('INSERT INTO chain VALUES(0,?,NULL,NULL)',(genesis.config,))
        with closing(self.open()) as db:
            require(db.execute('SELECT config FROM chain WHERE pos=0').fetchone()==(genesis.config,), 'genesis')

    def open(self):
        db = sqlite3.connect(self.path,uri=True,isolation_level=None,timeout=8)
        db.execute('PRAGMA synchronous=FULL')
        return db

    def stage(self, snapshot):
        """Persist snapshot before voting. An orphaned stage cannot advance the trusted head."""
        digest = state_hash(snapshot)
        with closing(self.open()) as db, db:
            db.execute('BEGIN IMMEDIATE')
            db.execute('INSERT OR IGNORE INTO states VALUES(?,?)',(digest,snapshot))
            require(db.execute('SELECT value FROM states WHERE id=?',(digest,)).fetchone()==(snapshot,), 'corrupt')
        return digest

    def read(self, digest):
        require(_digest(digest), 'digest')
        with closing(self.open()) as db:
            return self._read(db,digest)

    def _read(self, db, digest):
        row = db.execute('SELECT value FROM states WHERE id=?',(digest,)).fetchone()
        require(row and state_hash(row[0])==digest, 'corrupt')
        return row[0]

    def advance(self, previous, header, verify):
        following,digest = verify(previous,header)
        require(following.start > previous.start and _digest(digest), 'advance')
        with closing(self.open()) as db, db:
            db.execute('BEGIN IMMEDIATE')
            current = db.execute('SELECT pos,config FROM chain ORDER BY pos DESC LIMIT 1').fetchone()
            if current == (following.start,following.config):
                row = db.execute('SELECT state FROM chain WHERE pos=?',(following.start,)).fetchone()
                require(row==(digest,), 'chain')
                self._read(db,digest)
                return following
            require(current==(previous.start,previous.config),'stale')
            self._read(db,digest)
            db.execute('INSERT INTO chain VALUES(?,?,?,?)',(following.start,following.config,header,digest))
        return following

    def recover(self, genesis, verify, *, floor=None):
        """Verify the ordered headers and only read the final state. Floor comes from outside this file."""
        cursor, latest = genesis,None
        seen = floor is None or floor == genesis
        with closing(self.open()) as db, db:
            db.execute('BEGIN')
            require(db.execute('SELECT config FROM chain WHERE pos=0').fetchone()==(genesis.config,), 'genesis')
            for pos,config,header,digest in db.execute('SELECT * FROM chain WHERE pos>0 ORDER BY pos'):
                cursor, latest = verify(cursor,header)
                require((cursor.start,cursor.config,latest)==(pos,config,digest), 'chain')
                seen |= floor == cursor
        require(seen, 'rollback')
        return cursor, self.read(latest) if latest else None


class RecoveryAnchor:
    """A separately provisioned monotonic sealed checkpoint. Active promises remain in W1 logs."""
    def __init__(self, path, genesis, *, create=False):
        require(type(genesis) is Segment and genesis.start==0, 'genesis')
        self.genesis = genesis
        self.path = Path(path).resolve().as_uri() + '?mode=rw'
        if create:
            with Path(path).open('xb'):
                pass
            with closing(self.open()) as db, db:
                db.execute('''CREATE TABLE anchor(
                    id INTEGER PRIMARY KEY CHECK(id=1), genesis BLOB NOT NULL,
                    pos INTEGER NOT NULL, config BLOB NOT NULL)''')
                db.execute('INSERT INTO anchor VALUES(1,?,0,?)',(genesis.config,genesis.config))
        self.current()

    def open(self):
        db = sqlite3.connect(self.path,uri=True,isolation_level=None,timeout=8)
        db.execute('PRAGMA synchronous=FULL')
        return db

    def _load(self, db):
        rows = db.execute('SELECT id,genesis,pos,config FROM anchor').fetchall()
        require(len(rows)==1 and rows[0][:2]==(1,self.genesis.config), 'anchor binding')
        return Segment(rows[0][3],rows[0][2])

    def current(self):
        with closing(self.open()) as db:
            return self._load(db)

    def recover(self, archive, verify):
        """Validate the full chain and newest body before advancing. Never reset on failure."""
        require(self.path!=archive.path,'anchor storage')
        with closing(self.open()) as db, db:
            db.execute('BEGIN IMMEDIATE')
            floor = self._load(db)
            cursor,state = archive.recover(self.genesis,verify,floor=floor)
            db.execute('UPDATE anchor SET pos=?,config=? WHERE id=1',(cursor.start,cursor.config))
        return cursor,state
