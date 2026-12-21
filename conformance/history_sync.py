"""Fixed-membership lab: certified log pages, restart lower bounds and projection cache."""
from contextlib import closing
from hashlib import sha256
import sqlite3

from cryptography.exceptions import InvalidSignature

from check_replicas import view
from craft_domain import connect
from ssh_quorum import encode, decode

MAX_PAGE = 64 * 1024
MAX_RECORDS = 8
MAX_ENTRY = 48 * 1024
CACHE_FORMAT = 'wrp-lab-craft-view-v1'


class History:
    def __init__(self, config):
        self.roots = [config]

    def cursor(self, height=None):
        if height is None:
            height = len(self.roots)-1
        if type(height) is not int or not 0 <= height < len(self.roots):
            raise ValueError('bad height')
        return [height, self.roots[height]]

    def matches(self, cursor):
        return (isinstance(cursor,list) and len(cursor)==2 and type(cursor[0]) is int
                and 0 <= cursor[0] < len(self.roots) and self.roots[cursor[0]] == cursor[1])

    def extend(self, packet):
        if packet[0] != len(self.roots):
            raise ValueError('non-contiguous history')
        # Different ballot certificates can prove the same logical decision.
        self.roots.append(sha256(self.roots[-1]+packet[2].encode()).digest())

    def segment(self, log, start):
        base = self.cursor(start)
        count = 0
        size = 256  # room for both cursors, delimiters and list
        for packet in log[start:start+MAX_RECORDS]:
            size += len(encode(packet))
            if size > MAX_PAGE:
                if not count:
                    raise ValueError('single certificate exceeds page limit')
                break
            count += 1
        return [base,log[start:start+count],self.cursor(start+count)]

    def single(self, packet):
        root=sha256(self.roots[-1]+packet[2].encode()).digest()
        return [self.cursor(),[packet],[len(self.roots),root]]

    def validate(self, segment, verify):
        base, packets, end = segment
        if (not self.matches(base) or len(packets)>MAX_RECORDS or
                len(encode(segment))>MAX_PAGE):
            raise ValueError('invalid page base or size')
        height, root = base
        for packet in packets:
            height += 1
            entry = verify(packet,height)
            root = sha256(root+entry.encode()).digest()
            if height<len(self.roots) and self.roots[height]!=root:
                raise ValueError('history fork')
        if end!=[height,root]:
            raise ValueError('page root mismatch')
        return packets[len(self.roots)-1-base[0]:]


class RestartGuard:
    """A second local durable store. It cannot detect rollback of both stores."""
    def __init__(self, folder, config, name):
        self.db = connect(folder/'witness.db')
        self.config = config
        self.name = name
        self.db.execute("""CREATE TABLE IF NOT EXISTS watermark(
            id INTEGER PRIMARY KEY CHECK(id=1), node TEXT, config BLOB, term INTEGER,
            height INTEGER, root BLOB, pending BLOB)""")
        self.pending = None

    def close(self):
        self.db.close()

    def check(self, term, history, journal):
        row = self.db.execute("SELECT node,config,term,height,root,pending FROM watermark").fetchone()
        if not row:
            if term or history.cursor()[0] or journal.execute('SELECT 1 FROM votes LIMIT 1').fetchone():
                raise ValueError('missing restart witness')
            return
        name,config,floor,height,root,pending = row
        if name!=self.name or config!=self.config or term<floor or not history.matches([height,root]):
            raise ValueError('journal behind restart witness')
        if pending and history.cursor()[0]==height:
            self.pending=decode(pending)
            slot,ballot,digest=self.pending
            vote=journal.execute('SELECT ballot,entry FROM votes WHERE slot=?',(slot,)).fetchone()
            if (not vote or vote[0]<ballot or
                    (vote[0]==ballot and sha256(vote[1].encode()).digest()!=digest)):
                raise ValueError('lost accepted vote')

    def record(self, term, cursor, vote=None):
        height, root=cursor
        if self.pending and self.pending[0]<=height:
            self.pending=None
        if vote:
            self.pending=[vote[0],vote[1],sha256(vote[2].encode()).digest()]
        self.db.execute('INSERT OR REPLACE INTO watermark VALUES(1,?,?,?,?,?,?)',
                        (self.name,self.config,term,height,root,
                         encode(self.pending) if self.pending else None))


def checkpoint(node):
    """Sign a logical view, never copy a live SQLite file or execute received SQL."""
    data=encode([CACHE_FORMAT,node.name,node.chain.cursor(),view(node.projection_path)])
    node.db.execute("""CREATE TABLE IF NOT EXISTS cache(
        id INTEGER PRIMARY KEY CHECK(id=1), data BLOB, signature BLOB)""")
    node.db.execute('INSERT OR REPLACE INTO cache VALUES(1,?,?)',(data,node.key.sign(data)))


def restore(node):
    if not node.db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='cache'").fetchone():
        return 0
    row=node.db.execute('SELECT data,signature FROM cache WHERE id=1').fetchone()
    if not row:
        return 0
    data,sig=row
    try:
        node.keys[node.name].verify(sig,data)
        version,name,cursor,state=decode(data)
        if version!=CACHE_FORMAT or name!=node.name or not node.chain.matches(cursor):
            return 0
        accounts,decisions,panels,events,outbox=state
        with closing(connect(node.projection_path)) as db,db:
            db.execute('BEGIN IMMEDIATE')
            db.execute('UPDATE account SET available=?,epoch=?,can_read=?',accounts[0])
            db.executemany('INSERT INTO decisions VALUES(?,?,?,?,?)',decisions)
            db.executemany('INSERT INTO panels VALUES(?)',panels)
            db.executemany('INSERT INTO events VALUES(?,?,?)',events)
            db.executemany('INSERT INTO outbox VALUES(?)',outbox)
        return cursor[0]
    except (InvalidSignature, ValueError, sqlite3.IntegrityError):
        return 0
