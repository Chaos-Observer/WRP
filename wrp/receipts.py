"""O1-RC1 range storage and RFC 9162-style binary inclusion proofs for O1 rows."""
from contextlib import closing
from hashlib import sha256
from pathlib import Path
import sqlite3

from .ordered import ROW, WINDOW, digest, number
from .witness import require


def _split(n):
    return 1 << ((n-1).bit_length()-1)


def _node(left,right):
    return sha256(b'\x01'+left+right).digest()


def _leaf(row):
    require(type(row) is bytes and len(row)==ROW.size,'receipt row')
    return sha256(b'\x00'+row).digest()


def tree(rows,index=None):
    """Return (root, bottom-up sibling list). Rows are canonical 49-byte O1 records."""
    require(1<=len(rows)<=WINDOW,'range size')
    require(index is None or type(index) is int and 0<=index<len(rows),'range index')
    path = []
    def visit(start,n):
        if n==1:
            return _leaf(rows[start])
        k = _split(n)
        left,right = visit(start,k),visit(start+k,n-k)
        if index is not None and start<=index<start+n:
            path.append(right if index<start+k else left)
        return _node(left,right)
    return visit(0,len(rows)),path


def inclusion(row,index,count,path):
    require(number(count) and 1<=count<=WINDOW and number(index) and index<count,'range index')
    require(type(path) is list and len(path)<=10 and all(digest(x) for x in path),'receipt path')
    sides = []
    while count>1:
        k = _split(count)
        sides.append(index<k)
        if index<k:
            count = k
        else:
            index,count = index-k,count-k
    require(len(path)==len(sides),'receipt path')
    root = _leaf(row)
    for left,sibling in zip(reversed(sides),path):
        root = _node(root,sibling) if left else _node(sibling,root)
    return root


class ReceiptStore:
    """One append-only SQLite archive per genesis. Host supplies a certificate verifier."""
    def __init__(self,path,genesis,*,create=False):
        require(digest(genesis),'receipt genesis')
        self.genesis = genesis
        self.uri = Path(path).resolve().as_uri()+'?mode=rw'
        if create:
            with Path(path).open('xb'):
                pass
            with closing(self.open()) as db,db:
                db.execute('BEGIN IMMEDIATE')
                db.execute('CREATE TABLE binding(id INTEGER PRIMARY KEY CHECK(id=1),genesis BLOB)')
                db.execute('INSERT INTO binding VALUES(1,?)',(genesis,))
                db.execute('''CREATE TABLE ranges(first INTEGER PRIMARY KEY,last INTEGER UNIQUE,
                            certificate BLOB NOT NULL, payload BLOB NOT NULL)''')
        with closing(self.open()) as db:
            self._check(db)

    def open(self):
        db = sqlite3.connect(self.uri,uri=True,timeout=8,isolation_level=None)
        db.execute('PRAGMA synchronous=FULL')
        return db

    def _check(self,db):
        require(db.execute('SELECT * FROM binding').fetchall()==[(1,self.genesis)],'receipt binding')

    @staticmethod
    def _validate(certificate,payload,verify):
        require(type(certificate) is bytes and 0<len(certificate)<=1024,'certificate size')
        first,last,root = verify(certificate)
        require(number(first) and number(last) and first>0 and 1<=last-first+1<=WINDOW,'range size')
        require(type(payload) is bytes and len(payload)==ROW.size*(last-first+1),'range payload')
        rows = [payload[i:i+ROW.size] for i in range(0,len(payload),ROW.size)]
        for seq,raw in enumerate(rows,first):
            index,_,amount,ok = ROW.unpack(raw)
            require(index==seq and number(amount) and amount>0 and ok in (0,1),'receipt row')
        require(tree(rows)[0]==root,'range digest')
        return first,last,rows

    def append(self,certificate,payload,verify):
        first,last,_ = self._validate(certificate,payload,verify)
        with closing(self.open()) as db,db:
            db.execute('BEGIN IMMEDIATE')
            self._check(db)
            prior = db.execute('SELECT last,certificate,payload FROM ranges WHERE first=?',(first,)).fetchone()
            if prior is not None:
                require(prior==(last,certificate,payload),'range conflict')
                return False
            require(db.execute('SELECT coalesce(max(last),0) FROM ranges').fetchone()==(first-1,),
                    'range gap')
            db.execute('INSERT INTO ranges VALUES(?,?,?,?)',(first,last,certificate,payload))
            return True

    def fetch(self,seq,verify):
        require(number(seq) and seq>0,'receipt sequence')
        with closing(self.open()) as db,db:
            db.execute('BEGIN')
            self._check(db)
            data = db.execute('SELECT * FROM ranges WHERE first<=? ORDER BY first DESC LIMIT 1',
                              (seq,)).fetchone()
            require(data and data[1]>=seq,'HISTORY_REQUIRED')
            first,last,cert,payload = data
            a,b,rows = self._validate(cert,payload,verify)
            require((first,last)==(a,b),'range metadata')
            return first,cert,rows

    def proof(self,seq,verify):
        first,cert,rows = self.fetch(seq,verify)
        _,path = tree(rows,seq-first)
        return cert,rows[seq-first],path
