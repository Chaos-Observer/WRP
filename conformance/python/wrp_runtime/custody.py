"""FW1-C1 bounded custody chains. Trusted issuer pins, one local writer per domain."""
import json
import re
import sqlite3
from contextlib import contextmanager
from hashlib import sha256

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

PROFILE = 'FW1-C1'
PREFIX = b'WRP-FW1-C1\x00'
MAX_STEPS = 32


def check(ok, reason):
    if not ok:
        raise ValueError(reason)


def encode(value):
    return json.dumps(value, ensure_ascii=True, separators=(',', ':'), allow_nan=False).encode('ascii')


def decode(raw):
    check(type(raw) is bytes and 1 <= len(raw) <= 65536, 'size')
    try:
        obj = json.loads(raw.decode('ascii'))
        check(encode(obj) == raw, 'encoding')
        return obj
    except RecursionError as exc:
        raise ValueError('depth') from exc


def digest(obj):
    return sha256(encode(obj)).hexdigest()


def pub(key):
    return key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw).hex()


def symbol(v):
    return type(v) is str and re.fullmatch('[A-Za-z0-9_-]{1,64}',v) is not None


def hexstr(v,n):
    return type(v) is str and len(v)==n and re.fullmatch('[a-f0-9]+',v) is not None


def array(v,n):
    check(type(v) is list and len(v)==n, 'shape')
    return v


def sign(key,body):
    return [body,key.sign(PREFIX+encode(body)).hex()]


def verify(key,record):
    body,sig=array(record,2)
    check(hexstr(key,64) and hexstr(sig,128),'signature format')
    try:
        Ed25519PublicKey.from_public_bytes(bytes.fromhex(key)).verify(
            bytes.fromhex(sig),PREFIX+encode(body))
    except InvalidSignature as exc:
        raise ValueError('signature') from exc
    return body


def configuration(pins):
    check(2<=len(pins)<=32 and all(symbol(x) and hexstr(y,64) for x,y in pins.items())
          and len(set(pins.values()))==len(pins),'trust')
    return digest([[k,pins[k]] for k in sorted(pins)])


def replay(pins,origin,history,open_lock=None):
    config=configuration(pins)
    tag,version,issuer,asset,owner,policy=array(array(origin,2)[0],6)
    check(tag=='issue' and version==PROFILE and symbol(issuer) and issuer in pins
          and symbol(asset) and symbol(owner) and hexstr(policy,64),'issue')
    verify(pins[issuer],origin)
    check(type(history) is list and len(history)+(open_lock is not None)<=MAX_STEPS,'history')
    holder=issuer
    head=digest(origin)
    used=set()
    for g,pair in enumerate(history+([[open_lock,None]] if open_lock is not None else [])):
        lock,decision=array(pair,2)
        body=verify(pins[holder],lock)
        kind,root,prev,source,target,gen,tx,scope=array(body,8)
        check(kind=='lock' and root==digest(origin) and prev==head and source==holder
              and symbol(target) and target in pins and target!=source and type(gen) is int
              and gen==g and hexstr(tx,32) and tx not in used and scope==config,'lock')
        used.add(tx)
        if decision is None and open_lock is not None and g==len(history):
            return holder,head
        kind,result,ref=array(verify(pins[target],decision),3)
        check(kind=='final' and result in ('accept','reject') and ref==digest(lock),'decision')
        if result=='accept':
            holder=target
        head=digest(pair)
    return holder,head


class Domain:
    """Call lock/decide only after local authorization. Trust pins are host inputs."""
    def __init__(self,path,name,key,pins):
        self.name,self.key,self.path=name,key,path
        self.pins=dict(pins)
        self.scope=configuration(pins)
        check(pins.get(name)==pub(key),'key')
        with self.tx() as db:
            db.execute('CREATE TABLE IF NOT EXISTS metadata(id INTEGER PRIMARY KEY,domain TEXT,scope TEXT)')
            db.execute('INSERT OR IGNORE INTO metadata VALUES(1,?,?)',(name,self.scope))
            check(db.execute('SELECT domain,scope FROM metadata').fetchone()==(name,self.scope),'scope')
            db.execute('CREATE TABLE IF NOT EXISTS issuance(asset TEXT PRIMARY KEY,root TEXT)')
            db.execute('CREATE TABLE IF NOT EXISTS assets(id TEXT PRIMARY KEY,chain BLOB,locked TEXT)')
            db.execute('CREATE TABLE IF NOT EXISTS inbox(root TEXT,nonce TEXT,reply BLOB,PRIMARY KEY(root,nonce))')
            db.execute('CREATE TABLE IF NOT EXISTS outbox(root TEXT,nonce TEXT,request BLOB,reply BLOB,PRIMARY KEY(root,nonce))')

    @contextmanager
    def tx(self):
        db=sqlite3.connect(self.path,timeout=10)
        try:
            db.execute('PRAGMA synchronous=FULL')
            db.execute('BEGIN IMMEDIATE')
            yield db
            db.commit()
        finally:
            db.close()

    def issue(self,asset,owner,policy):
        origin=sign(self.key,['issue',PROFILE,self.name,asset,owner,policy])
        replay(self.pins,origin,[])
        root=digest(origin)
        with self.tx() as db:
            db.execute('INSERT OR IGNORE INTO issuance VALUES(?,?)',(asset,root))
            check(db.execute('SELECT root FROM issuance WHERE asset=?',(asset,)).fetchone()[0]==root,'issue conflict')
            db.execute('INSERT OR IGNORE INTO assets VALUES(?,?,NULL)',(root,encode([origin,[]])))
        return root

    def state(self,root):
        with self.tx() as db:
            row=db.execute('SELECT chain,locked FROM assets WHERE id=?',(root,)).fetchone()
            if not row:
                return 'absent',-1
            origin,history=decode(row[0])
            holder,_=replay(self.pins,origin,history)
            return ('locked' if row[1] else 'active' if holder==self.name else 'sent'),len(history)

    def lock(self,root,target,g,nonce):
        check(hexstr(root,64) and hexstr(nonce,32) and type(g) is int and symbol(target),'fields')
        with self.tx() as db:
            old=db.execute('SELECT request FROM outbox WHERE root=? AND nonce=?',(root,nonce)).fetchone()
            if old:
                check(decode(old[0])[2][0][4:6]==[target,g],'key conflict')
                return old[0]
            row=db.execute('SELECT chain,locked FROM assets WHERE id=?',(root,)).fetchone()
            check(row and not row[1],'busy')
            origin,history=decode(row[0])
            holder,head=replay(self.pins,origin,history)
            check(holder==self.name and g==len(history) and digest(origin)==root,'custody')
            lock=sign(self.key,['lock',root,head,self.name,target,g,nonce,self.scope])
            replay(self.pins,origin,history,lock)
            request=encode([origin,history,lock])
            check(len(request)<=65000,'size')
            db.execute('UPDATE assets SET locked=? WHERE id=?',(nonce,root))
            db.execute('INSERT INTO outbox VALUES(?,?,?,NULL)',(root,nonce,request))
            return request

    @staticmethod
    def extend(db,root,origin,history):
        previous=db.execute('SELECT chain,locked FROM assets WHERE id=?',(root,)).fetchone()
        if not previous:
            return
        old_origin,old=decode(previous[0])
        check(old_origin==origin and len(old)<=len(history) and old==history[:len(old)],'fork')
        if previous[1]:
            check(len(old)<len(history),'pending')
            lock,decision=history[len(old)]
            row=db.execute('SELECT request FROM outbox WHERE root=? AND nonce=?',
                           (root,previous[1])).fetchone()
            check(row and row[0]==encode([origin,old,lock]),'pending fork')
            db.execute('UPDATE outbox SET reply=? WHERE root=? AND nonce=?',
                       (encode(decision),root,previous[1]))

    def decide(self,request,result):
        check(result in ('accept','reject'),'result')
        origin,history,lock=array(decode(request),3)
        replay(self.pins,origin,history,lock)
        _,root,_,_,target,_,nonce,_=lock[0]
        check(target==self.name,'wrong target')
        with self.tx() as db:
            old=db.execute('SELECT reply FROM inbox WHERE root=? AND nonce=?',(root,nonce)).fetchone()
            if old:
                check(decode(old[0])[0][2]==digest(lock),'key conflict')
                return old[0]
            self.extend(db,root,origin,history)
            decision=sign(self.key,['final',result,digest(lock)])
            chain=encode([origin,history+[[lock,decision]]])
            check(len(chain)<=65536,'size')
            db.execute('INSERT INTO inbox VALUES(?,?,?)',(root,nonce,encode(decision)))
            db.execute('INSERT OR REPLACE INTO assets VALUES(?,?,NULL)',(root,chain))
            return encode(decision)

    def finish(self,request,reply):
        origin,history,lock=array(decode(request),3)
        decision=decode(reply)
        steps=history+[[lock,decision]]
        holder,_=replay(self.pins,origin,steps)
        _,root,_,source,_,_,nonce,_=lock[0]
        check(source==self.name,'wrong source')
        with self.tx() as db:
            old=db.execute('SELECT request,reply FROM outbox WHERE root=? AND nonce=?',(root,nonce)).fetchone()
            check(old and old[0]==request,'unknown operation')
            if old[1] is not None:
                check(old[1]==reply,'conflicting finality')
                return holder
            count=db.execute('UPDATE assets SET chain=?,locked=NULL WHERE id=? AND locked=?',
                             (encode([origin,steps]),root,nonce)).rowcount
            check(count==1,'missing lock')
            db.execute('UPDATE outbox SET reply=? WHERE root=? AND nonce=?',(reply,root,nonce))
            return holder

    def pending(self):
        with self.tx() as db:
            return [r[0] for r in db.execute('SELECT request FROM outbox WHERE reply IS NULL')]

    def checkpoint(self):
        """Snapshot commitment only. A host must freeze writes before member change."""
        with self.tx() as db:
            rows=[]
            for table,order in [('issuance','asset'),('assets','id'),('inbox','root,nonce'),
                                ('outbox','root,nonce')]:
                values=[]
                for row in db.execute(f'SELECT * FROM {table} ORDER BY {order}'):
                    values.append([decode(v) if isinstance(v,bytes) else v for v in row])
                rows.append([table,len(values),digest(values)])
            return [PROFILE,self.name,self.scope,rows]

    def evidence(self,root):
        with self.tx() as db:
            row=db.execute('SELECT chain,locked FROM assets WHERE id=?',(root,)).fetchone()
            check(row and not row[1],'not settled')
            return row[0]
