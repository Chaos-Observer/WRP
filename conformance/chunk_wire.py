"""W3 lab adapter. Control operations are serialized by the authenticated host."""
from hashlib import sha256
import re
import struct

from core_wire import cbor, decode, identifier
from segment_wire import (TABLES, Projection, Replica, SegmentWriter, verifier)
from witness_wire import Group, array
from wrp.chunks import ChunkArchive, Manifest, MAX_SNAPSHOT, BLOCK_SIZE, content_id
from wrp.segments import Segment
from wrp.witness import head, require

MAX_ROW = 4096
MAX_ROWS = 4096


def genesis(fields):
    return Segment(sha256(b'WRP-W3-GENESIS\0'+Group(fields).config).digest())


def successor(cursor, count, root):
    # Reuse W2 range checks, but keep the cryptographic configuration domain separate.
    position = cursor.successor(count,root).start
    return Segment(sha256(b'WRP-W3-NEXT\0'+cursor.config+
                         position.to_bytes(8,'big')+root).digest(),position)


def w3_verifier(fields):
    return verifier(fields,successor=successor)


def record(value):
    raw = cbor(value)
    require(0 < len(raw) <= MAX_ROW,'record size')
    return struct.pack('>I',len(raw))+raw


def snapshot(region):
    with region.store.pool.journal.transaction() as db:
        tables = [sorted([list(row) for row in db.execute('SELECT * FROM '+t)],key=cbor)
                  for t in TABLES]
    require(all(len(rows)<=MAX_ROWS for rows in tables),'row count')
    raw = record([3,region.plan,region.name,list(map(len,tables))])
    raw += b''.join(record(row) for rows in tables for row in rows)
    content_id(raw)
    return raw


def unpack(raw):
    require(type(raw) is bytes and 0 < len(raw)<=MAX_SNAPSHOT,'snapshot size')
    offset = 0
    def take():
        nonlocal offset
        require(offset+4<=len(raw),'record truncated')
        size = struct.unpack('>I',raw[offset:offset+4])[0]
        offset += 4
        require(0<size<=MAX_ROW and offset+size<=len(raw),'record size')
        data = raw[offset:offset+size]
        offset += size
        return decode(data),data
    header,_ = take()
    version,plan,name,counts = array(header,4)
    require(type(version) is int and version==3,'snapshot version')
    array(counts,len(TABLES))
    require(all(type(n) is int and 0<=n<=MAX_ROWS for n in counts),'row count')
    tables = []
    for count in counts:
        rows,prior = [],None
        for _ in range(count):
            row,encoded = take()
            require(type(row) is list and (prior is None or prior<encoded),'row order')
            rows.append(row)
            prior = encoded
        tables.append(rows)
    require(offset==len(raw),'trailing state')
    return plan,name,tables


def valid_tables(region,tables):
    pool,spent,revoked,allocations,decisions,outgoing,incoming = tables
    widths = (8,2,1,4,7,4,3)
    for rows,width in zip(tables,widths):
        for row in rows:
            array(row,width)
    integer = lambda n: type(n) is int and 0<=n<2**63
    positive = lambda n: integer(n) and n>0
    digest = lambda d: type(d) is bytes and len(d)==32
    actor = lambda s: type(s) is str and re.fullmatch(r'wrp:agent:[0-9a-f]{64}',s) is not None
    hexdigest = lambda s: type(s) is str and re.fullmatch(r'[0-9a-f]{64}',s) is not None
    require(len(pool)==1 and pool[0][0]==1 and type(pool[0][0]) is int and
            pool[0][1:7]==list(region.store.pool.scope.fields()) and
            integer(pool[0][7]) and pool[0][7]<=region.store.total,'scope')
    require(all(digest(d) and integer(n) for d,n in spent),'spending')
    require(all(digest(d) for d, in revoked),'revocation')
    require(all(actor(a) and identifier(op) and digest(g) and positive(n)
                for a,op,g,n in allocations),'allocation')
    require(all(positive(pos) and [w,d]==list(region.store.pool.scope.fields())[1:3] and
                actor(a) and identifier(op) and hexdigest(h) and status in ('COMMITTED','REJECTED')
                for pos,w,d,a,op,h,status in decisions),'decision')
    require(sorted(row[0] for row in decisions)==list(range(1,len(decisions)+1)),'decision position')
    committed = {(a,op):h for _,_,_,a,op,h,s in decisions if s=='COMMITTED'}
    require(committed.keys()=={(a,op) for a,op,_,_ in allocations},'decision allocation')
    require(all(committed[a,op]==sha256(b'WRP-A1-SPEND\0'+g+n.to_bytes(8,'big')).hexdigest()
                for a,op,g,n in allocations),'allocation digest')
    grants = {g:n for g,n in spent}
    totals = {}
    for _,_,g,n in allocations:
        totals[g] = totals.get(g,0)+n
    require(all(n==totals.get(g,0) for g,n in grants.items()) and totals.keys()<=grants.keys(),
            'grant allocation')
    peer = lambda p: type(p) is str and p in region.store.shares and p!=region.name
    require(all(identifier(op) and peer(dest) and positive(n) and n<=region.store.total and
                s in ('PENDING','ACKED','REJECTED') for op,dest,n,s in outgoing),'outgoing')
    require(all(peer(src) and identifier(op) and positive(n) and n<=region.store.total
                for src,op,n in incoming),'incoming')
    require(region.store.shares[region.name]+sum(n for _,_,n in incoming)==
            pool[0][7]+sum(n for _,_,_,n in allocations)+
            sum(n for _,_,n,s in outgoing if s!='REJECTED'),'local conservation')


def restore(region,raw,expected):
    require(content_id(raw)==expected,'snapshot digest')
    plan,name,tables = unpack(raw)
    require(plan==region.plan and name==region.name,'snapshot scope')
    valid_tables(region,tables)
    # Reject constraints and byte-changing SQLite coercions before committing any table.
    with region.store.pool.journal.transaction() as db:
        for table,rows in zip(TABLES,tables):
            width = len(db.execute('SELECT * FROM '+table+' LIMIT 0').description)
            db.execute('DELETE FROM '+table)
            db.executemany('INSERT INTO '+table+' VALUES('+','.join('?'*width)+')',rows)
            actual = sorted([list(row) for row in db.execute('SELECT * FROM '+table)],key=cbor)
            require(cbor(actual)==cbor(rows),'canonical state')


def seal_bytes(cursor,entries,state):
    return cbor(['seal',cursor.start+len(entries),head(cursor.config,entries),content_id(state)])


class ChunkProjection(Projection):
    snapshot = staticmethod(snapshot)
    restore = staticmethod(restore)
    seal_bytes = staticmethod(seal_bytes)


class ChunkWriter(SegmentWriter):
    state_id = staticmethod(content_id)

    def __init__(self,group,key,cache,transport,projection):
        def send(peer,raw,state):
            manifest = Manifest.from_state(state).encode() if state is not None else None
            return transport(peer,raw,manifest,state)
        super().__init__(group,key,cache,send,projection)


class ChunkReplica(Replica):
    archive_type = ChunkArchive
    make_genesis = staticmethod(genesis)
    make_verifier = staticmethod(w3_verifier)
    state_id = staticmethod(content_id)

    def receive(self,raw,manifest):
        """Authenticate the signed seal before admitting any transfer inventory."""
        require(self.ready,'inactive replica')
        if self.anchor is not None:
            require(self.anchor.current()==self.cursor,'anchor mismatch')
        _,_,history = self.group.inspect(raw)
        require(history and decode(history[-1])[0]=='seal','missing seal')
        item = Manifest.decode(manifest)
        require(decode(history[-1])[3]==item.root,'snapshot digest')
        return self._admit_seal(manifest,history)

    def _admit_seal(self,manifest,history):
        return self.admit(manifest)

    def admit(self,manifest):
        return self.archive.begin(manifest)

    def vote(self,raw,manifest):
        _,_,history = self.group.inspect(raw)
        if history and decode(history[-1])[0]=='seal':
            item = Manifest.decode(manifest)
            require(decode(history[-1])[3]==item.root,'snapshot digest')
            state = self.archive.read(item.root)
        else:
            require(manifest is None,'unexpected snapshot')
            state = None
        return super().vote(raw,state)

    def install(self,header,manifest):
        item = Manifest.decode(manifest)
        # Parent validates certificate or installed header before any cursor change.
        return super().install(header,self.archive.read(item.root))


def deliver(replica,raw,manifest,state,*,limit=None):
    """Trusted in-process transport harness. No network service or public block API."""
    if manifest is not None:
        root = replica.receive(raw,manifest)
        missing = replica.archive.missing(root)
        for i in missing[:limit] if limit is not None else missing:
            replica.archive.put(root,i,state[i*BLOCK_SIZE:(i+1)*BLOCK_SIZE])
    return replica.vote(raw,manifest)
