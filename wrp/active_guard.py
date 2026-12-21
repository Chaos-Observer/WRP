"""W3-G1. Pair an active W1 log with a separately retained position record.

Both files must support SQLite rollback journals and a common atomic commit.
The host protects the guard against rollback and serializes replica lifecycle changes.
"""
from contextlib import closing, contextmanager
from dataclasses import dataclass
from pathlib import Path
import sqlite3

from .segments import Segment
from .witness import Witness, head, require


@dataclass(frozen=True)
class Position:
    cursor: Segment
    promised: int
    accepted: int
    count: int
    root: bytes

    @classmethod
    def from_log(cls,cursor,state):
        promised,accepted,history = state
        return cls(cursor,promised,accepted,len(history),head(cursor.config,history))

    def fields(self):
        return (self.cursor.start,self.cursor.config,self.promised,self.accepted,self.count,self.root)


def _rollback_journal(db,schema):
    require(db.execute(f'PRAGMA {schema}.journal_mode').fetchone()==('delete',),'guard journal')
    db.execute(f'PRAGMA {schema}.synchronous=FULL')
    require(db.execute(f'PRAGMA {schema}.synchronous').fetchone()==(2,),'guard sync')


class _StagedLog(Witness):
    """Private provisioning format. Only an empty log can be staged before installation."""
    storage_version = 1


class ActiveGuard:
    """One trusted genesis and member. Reopening never provisions missing files."""
    def __init__(self,path,genesis,member,*,create=False):
        require(type(genesis) is Segment and genesis.start==0,'genesis')
        require(type(member) is bytes and len(member)==32,'member')
        self.genesis,self.member = genesis,member
        self.path = Path(path).resolve().as_uri()+'?mode=rw'
        if create:
            with Path(path).open('xb'):
                pass
            with closing(self.open()) as db, db:
                db.execute('BEGIN IMMEDIATE')
                db.execute('''CREATE TABLE active_guard(
                    id INTEGER PRIMARY KEY CHECK(id=1),version INTEGER,genesis BLOB,member BLOB,
                    pos INTEGER,config BLOB,promised INTEGER,accepted INTEGER,n INTEGER,root BLOB)''')
                initial = Position.from_log(genesis,(0,0,[]))
                db.execute('INSERT INTO active_guard VALUES(1,1,?,?,?,?,?,?,?,?)',
                           (genesis.config,member,*initial.fields()))
        self.position()

    def open(self):
        db = sqlite3.connect(self.path,uri=True,isolation_level=None,timeout=8)
        try:
            _rollback_journal(db,'main')
            return db
        except BaseException:
            db.close()
            raise

    def _load(self,db,schema='main'):
        rows = db.execute(f'SELECT * FROM {schema}.active_guard').fetchall()
        require(len(rows)==1 and rows[0][:4]==(1,1,self.genesis.config,self.member),'guard binding')
        pos,config,promised,accepted,n,root = rows[0][4:]
        cursor = Segment(config,pos)
        require((pos==0)==(config==self.genesis.config) and
                all(type(i) is int for i in (promised,accepted,n)) and
                0<=accepted<=promised<2**63 and 0<=n<=128 and
                type(root) is bytes and len(root)==32 and
                (accepted or n==0) and (n or root==head(config,[])),'guard state')
        return Position(cursor,promised,accepted,n,root)

    @staticmethod
    def _save(db,position,schema='main'):
        updated = db.execute(f'UPDATE {schema}.active_guard SET pos=?,config=?,promised=?,'
                             'accepted=?,n=?,root=? WHERE id=1',position.fields())
        require(updated.rowcount==1,'guard state')

    def position(self):
        with closing(self.open()) as db:
            return self._load(db)

    def current(self):
        return self.position().cursor

    def recover(self,archive,verify):
        """Only verified forward movement closes an active term. Same-cursor reload preserves it."""
        require(self.path!=archive.path,'anchor storage')
        with closing(self.open()) as db, db:
            db.execute('BEGIN IMMEDIATE')
            prior = self._load(db)
            cursor,state = archive.recover(self.genesis,verify,floor=prior.cursor)
            if cursor!=prior.cursor:
                require(cursor.start>prior.cursor.start,'rollback')
                self._save(db,Position.from_log(cursor,(0,0,[])))
            return cursor,state

    def rebuild(self,path,expected,history):
        """Offline only. Reconstruct a fresh log from a trusted guard and exact history."""
        require(type(expected) is Position and type(history) is list,'guard recovery')
        history = history.copy()
        with closing(self.open()) as db, db:
            db.execute('BEGIN IMMEDIATE')
            prior = self._load(db)
            require(prior==expected,'stale recovery')
            require(len(history)==prior.count and head(prior.cursor.config,history)==prior.root,
                    'recovery history')
            staged = _StagedLog(path,prior.cursor.config,self.member,create=True)
            with staged.transaction() as out:
                out.executemany('INSERT INTO history VALUES(?,?)',enumerate(history,1))
                out.execute('UPDATE state SET promised=?,accepted=?,root=? WHERE id=1',
                            (prior.promised,prior.accepted,prior.root))
                require(Position.from_log(prior.cursor,staged._load(out))==prior,'guard mismatch')

    def stage(self,path,cursor):
        staged = _StagedLog(path,cursor.config,self.member,create=not Path(path).exists())
        with staged.transaction() as db:
            require(staged._load(db)==(0,0,[]),'staged witness')

    def witness(self,path,cursor,*,create=False):
        if create:
            require(cursor==self.genesis and self.position()==Position.from_log(cursor,(0,0,[])),
                    'guard initialization')
            _StagedLog(path,cursor.config,self.member,create=True)
        return GuardedWitness(path,cursor,self)


class GuardedWitness(_StagedLog):
    """The W1 state machine runs inside a two-file SQLite rollback-journal transaction."""
    def __init__(self,path,cursor,guard):
        self.cursor,self.guard = cursor,guard
        super().__init__(path,cursor.config,guard.member)
        require(self.uri!=guard.path,'guard storage')

    @contextmanager
    def transaction(self):
        with closing(sqlite3.connect(self.uri,uri=True,isolation_level=None,timeout=8)) as db, db:
            db.execute('ATTACH DATABASE ? AS protection',(self.guard.path,))
            for schema in ('main','protection'):
                _rollback_journal(db,schema)
            db.execute('BEGIN IMMEDIATE')
            prior = self.guard._load(db,'protection')
            require(prior.cursor==self.cursor,'guard cursor')
            require(Position.from_log(self.cursor,self._load(db))==prior,'guard mismatch')
            yield db
            after = Position.from_log(self.cursor,self._load(db))
            if after!=prior:
                self.guard._save(db,after,'protection')
                require(self.guard._load(db,'protection')==after,'guard state')
