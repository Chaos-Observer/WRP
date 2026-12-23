"""Resumable O1 archive recovery and account-scoped decision storage."""
from contextlib import closing
from hashlib import sha256
from pathlib import Path
import sqlite3

from .ordered import ROW, Stream, digest, number
from .receipts import ReceiptStore
from .witness import require


class Restore:
    """Stage a complete closed prefix in a separate vault. Serialize with local rotation."""
    def __init__(self,stage,verify,expected):
        expected.validate()
        self.store,self.verify,self.expected = stage,verify,expected

    def missing(self):
        index = 1
        while index<=self.expected.floor:
            try:
                first,_,rows = self.store.fetch(index,self.verify)
            except ValueError as exc:
                if str(exc)=='HISTORY_REQUIRED':
                    return index
                raise
            require(first==index,'range boundary')
            index += len(rows)
        return None

    def accept(self,index,cert,payload):
        first,last,_ = self.verify(cert)
        require(number(index) and first==index and first<=self.expected.floor,'range boundary')
        return self.store.append(cert,payload,self.verify)

    def finish(self,current):
        # Recompute the complete O1 prefix, including rejected decisions.
        require(current==self.expected,'checkpoint changed')
        state = Stream.new(current.scope,current.initial)
        root,balance,index = state.prefix,state.balance,1
        while index<=current.floor:
            first,_,rows = self.store.fetch(index,self.verify)
            require(first==index,'range boundary')
            for row in rows:
                if index>current.floor:
                    break
                seq,_,units,ok = ROW.unpack(row)
                require(seq==index and ok==int(units<=balance),'decision')
                root = sha256(b'WRP-O1-STEP\0'+root+row).digest()
                balance -= units*ok
                index += 1
        require(root==current.prefix and current.initial-balance==current.spent,'closed history')
        return self.store


class Portfolio:
    """Local account evidence. The host verifies against independently trusted stream pins."""
    def __init__(self,path,account,verify,*,create=False):
        require(digest(account),'account')
        self.account,self.verify = account,verify
        self.uri = Path(path).resolve().as_uri()+'?mode=rw'
        if create:
            with Path(path).open('xb'):
                pass
            with closing(self.open()) as db,db:
                db.execute('BEGIN IMMEDIATE')
                db.execute('CREATE TABLE owner(anchor BLOB NOT NULL)')
                db.execute('INSERT INTO owner VALUES(?)',(account,))
                db.execute('''CREATE TABLE evidence(origin BLOB,seq INTEGER,request BLOB NOT NULL,
                            proof BLOB NOT NULL, PRIMARY KEY(origin,seq))''')
        with closing(self.open()) as db:
            self._check(db)

    def open(self):
        db = sqlite3.connect(self.uri,uri=True,isolation_level=None)
        db.execute('PRAGMA synchronous=FULL')
        return db

    def _check(self,db):
        require(db.execute('SELECT anchor FROM owner').fetchall()==[(self.account,)],'account')

    def validate(self,origin,seq,request,proof):
        require(digest(origin) and number(seq) and seq>0,'evidence key')
        require(type(request) is bytes and 0<len(request)<=2048 and
                type(proof) is bytes and 0<len(proof)<=1536,'evidence size')
        result = self.verify(self.account,origin,seq,request,proof)
        require(result in ('COMMITTED','REJECTED'),'evidence')
        return result

    def merge(self,entries):
        require(type(entries) is list and 1<=len(entries)<=128,'import size')
        added = 0
        with closing(self.open()) as db,db:
            db.execute('BEGIN IMMEDIATE')
            self._check(db)
            for row in entries:
                require(type(row) in (tuple,list) and len(row)==4,'evidence')
                self.validate(*row)
                prior = db.execute('SELECT request,proof FROM evidence WHERE origin=? AND seq=?',
                                   row[:2]).fetchone()
                if prior is None:
                    db.execute('INSERT INTO evidence VALUES(?,?,?,?)',row)
                    added += 1
                else:
                    require(prior==tuple(row[2:]),'evidence conflict')
        return added

    def get(self,origin,seq):
        require(digest(origin) and number(seq) and seq>0,'evidence key')
        with closing(self.open()) as db,db:
            db.execute('BEGIN')
            self._check(db)
            row = db.execute('SELECT request,proof FROM evidence WHERE origin=? AND seq=?',
                             (origin,seq)).fetchone()
            require(row is not None,'HISTORY_REQUIRED')
            return self.validate(origin,seq,*row),[origin,seq,*row]
