"""W2 sealed W1 histories, canonical E1 snapshots and compact quorum headers."""
from contextlib import closing
from pathlib import Path
import sqlite3
from tempfile import TemporaryDirectory

from check_witness import execute
from core_wire import cbor, decode
from escrow_wire import Region
from witness_wire import Coordinator, Group, VOTE, array
from wrp.segments import Archive, Segment, link, state_hash
from wrp.witness import MAX_LOG, Witness, head, require

TABLES = ('pool','spending','revoked','allocation','wrp_decision','outgoing','incoming')
SEAL_SPACE = 128


def snapshot(region):
    with region.store.pool.journal.transaction() as db:
        tables = []
        for table in TABLES:
            rows = [list(row) for row in db.execute('SELECT * FROM '+table)]
            tables.append(sorted(rows,key=cbor))
    encoded = cbor([1, region.plan, region.name, tables])
    state_hash(encoded)
    return encoded


def restore(region, raw, expected):
    require(state_hash(raw)==expected,'snapshot digest')
    version,plan,name,tables = array(decode(raw),4)
    require(type(version) is int and version==1 and plan==region.plan and name==region.name,'snapshot scope')
    array(tables,len(TABLES))
    with region.store.pool.journal.transaction() as db:
        for table,rows in zip(TABLES,tables):
            require(type(rows) is list,'rows')
            width = len(db.execute('SELECT * FROM '+table+' LIMIT 0').description)
            for row in rows:
                array(row,width)
            db.execute('DELETE FROM '+table)
            db.executemany('INSERT INTO '+table+' VALUES('+','.join('?'*width)+')',rows)
        require(db.execute('SELECT owner,world,domain,name,resource,action FROM pool').fetchall()
                == [region.store.pool.scope.fields()], 'scope')
    region.store.snapshot()
    region.store.pool.audit()
    require(snapshot(region)==raw,'canonical state')


def seal_bytes(cursor, entries, state):
    return cbor(['seal',cursor.start+len(entries),head(cursor.config,entries),state_hash(state)])


class SegmentGroup(Group):
    business_verbs = ('reserve','send','receive','ack','revoke')

    def __init__(self, fields, cursor):
        super().__init__(fields)
        self.cursor = cursor
        self.config = cursor.config

    def inspect(self, raw):
        term,verb,history = super().inspect(raw)
        if history:
            for index,entry in enumerate(history):
                message = decode(entry)
                require(type(message) is list and message, 'entry')
                if message[0]=='seal':
                    require(index==len(history)-1 and index>0,'sealed')
                    _,pos,prefix,digest = array(message,4)
                    require(type(pos) is int and pos==self.cursor.start+index and
                            prefix==head(self.config,history[:-1]) and
                            type(digest) is bytes and len(digest)==32,'seal')
                else:
                    require(message[0] in self.business_verbs,'entry')
            if decode(history[-1])[0]!='seal':
                require(len(history)<=127 and sum(map(len,history))<=MAX_LOG-SEAL_SPACE,'seal space')
        return term,verb,history

    def header(self, commit):
        term,history,proof = array(decode(commit),3)
        self.certificate(term,history,proof)
        require(history and decode(history[-1])[0]=='seal','open segment')
        return cbor([term,history[-1],proof])


def verifier(fields, *, successor=None):
    def verify(cursor, raw):
        group = SegmentGroup(fields,cursor)
        term,seal,proof = array(decode(raw),3)
        tag,pos,prefix,digest = array(decode(seal),4)
        require(tag=='seal' and type(pos) is int and type(digest) is bytes and len(digest)==32,'seal')
        count = pos-cursor.start
        root = link(prefix,seal)
        following = cursor.successor(count,root) if successor is None else successor(cursor,count,root)
        for body in group.signatures(VOTE,term,proof):
            require(cbor(body)==cbor([cursor.config,term,count+1,root]),'cursor')
        return following,digest
    return verify


class Projection:
    """A private preview; only the coordinator can release a result after a quorum."""
    snapshot = staticmethod(snapshot)
    restore = staticmethod(restore)
    seal_bytes = staticmethod(seal_bytes)

    def __init__(self,path,args,cursor,base=None,expected=None):
        self.args = args
        self.region = Region(path,*args,create=True)
        self.cursor,self.applied = cursor,[]
        self.result = None
        if base is not None:
            self.restore(self.region,base,expected)
        else:
            require(cursor.start==0,'missing base')

    def check(self, entry):
        # The speculative database may contain signed receipts, but none leave this method.
        with TemporaryDirectory() as folder:
            path = Path(folder)/'preview.db'
            source = self.region.store.pool.journal.path.as_uri() + '?mode=ro'
            with closing(sqlite3.connect(source,uri=True)) as src:
                with closing(sqlite3.connect(path)) as dest:
                    src.backup(dest)
            trial = Region(path,*self.args)
            execute(trial,entry)
            return self.snapshot(trial)

    def __call__(self, history):
        require(history[:len(self.applied)]==self.applied, 'preview rollback')
        for raw in history[len(self.applied):]:
            if decode(raw)[0]=='seal':
                require(raw==self.seal_bytes(self.cursor,self.applied,self.snapshot(self.region)),'seal')
                self.result = None
            else:
                self.result = execute(self.region,raw)
            self.applied.append(raw)
        self.snapshot(self.region)
        return self.result


class SegmentWriter(Coordinator):
    """One segment at a time. A sealed history may be certified again, never extended."""
    state_id = staticmethod(state_hash)

    def __init__(self, group, key, cache, transport, projection):
        self.transport, self.projection = transport,projection
        self.staged = None
        super().__init__(group,key,cache,self._send,projection)

    def _send(self, peer, raw):
        _,_,verb,history,_ = decode(raw)[0]
        payload = None
        if verb in ('adopt','append') and history and decode(history[-1])[0]=='seal':
            if self.staged is None:
                # On takeover the recovered projection must independently reproduce the digest.
                self.staged = self.projection.snapshot(self.projection.region)
            require(self.state_id(self.staged)==decode(history[-1])[3], 'snapshot digest')
            payload = self.staged
        return self.transport(peer,raw,payload)

    def _publish(self, history, proof):
        super()._publish(history,proof)
        if history and decode(history[-1])[0]=='seal':
            self.state = 'SEALED'

    def propose(self, entry, peers):
        require(self.state=='ACTIVE','inactive')
        require(decode(entry)[0]!='seal','reserved')
        history = self.projection.applied
        require(len(history)<127 and sum(map(len,history))+len(entry)<=MAX_LOG-SEAL_SPACE,
                'seal required')
        self.projection.check(entry)
        return super().propose(entry,peers)

    def seal(self, peers):
        require(self.state=='ACTIVE' and self.projection.applied,'inactive')
        self.staged = self.projection.snapshot(self.projection.region)
        entry = self.projection.seal_bytes(self.group.cursor,self.projection.applied,self.staged)
        super().propose(entry,peers)
        return self.group.header(self.commit),self.staged


class Replica:
    """Serialize requests to a witness, never select a segment from an untrusted packet."""
    archive_type = Archive
    group_type = SegmentGroup
    make_genesis = staticmethod(lambda fields: Segment.genesis(Group(fields).config))
    make_verifier = staticmethod(verifier)
    state_id = staticmethod(state_hash)

    def __init__(self, root, fields, secret, *, create=False, anchor=None):
        self.anchor = anchor
        self.path = Path(root)
        self.key = secret
        self.fields = fields
        self.genesis = self.make_genesis(fields)
        self.verify = self.make_verifier(fields)
        self.archive = self.archive_type(self.path/'catalog.db',self.genesis,create=create)
        self.reload(create=create)

    def reload(self, *, create=False):
        self.ready = False
        if self.anchor is None:
            self.cursor,self.base = self.archive.recover(self.genesis,self.verify)
        else:
            require(self.anchor.genesis==self.genesis,'anchor binding')
            self.cursor,self.base = self.anchor.recover(self.archive,self.verify)
        self.bind(create=create)
        self.ready = True

    def bind(self, *, create):
        self.group = self.group_type(self.fields,self.cursor)
        self.log = self.path/(str(self.cursor.start)+'.db')
        from check_identity import public
        if not create:
            require(self.log.is_file(),'missing active log')
        self.active = self._open_active(public(self.key),create)
        with self.active.transaction() as db:
            return self.active._load(db)[2]

    def _open_active(self,member,create):
        return Witness(self.log,self.cursor.config,member,create=create)

    def vote(self, raw, state):
        require(self.ready,'inactive replica')
        if self.anchor is not None:
            require(self.anchor.current()==self.cursor,'anchor mismatch')
        _,_,history = self.group.inspect(raw)
        if history and decode(history[-1])[0]=='seal':
            expected = decode(history[-1])[3]
            require(self.state_id(state)==expected,'snapshot digest')
            self.archive.stage(state)
        else:
            require(state is None,'unexpected snapshot')
        return self.group.process(self.log,self.key,raw,store=self.active)

    def install(self, header, state):
        with closing(self.archive.open()) as db:
            row = db.execute('SELECT header,state FROM chain WHERE pos=?',(self.cursor.start,)).fetchone()
        if self.cursor.start and row[0]==header:
            require(self.state_id(state)==row[1],'snapshot digest')
            self.reload()
            self.prune()
            return self.cursor.start
        following,digest = self.verify(self.cursor,header)
        require(self.state_id(state)==digest,'snapshot digest')
        self.archive.stage(state)
        self.ready = False
        self._stage_next(following)
        self.archive.advance(self.cursor,header,self.verify)
        self.reload()
        self.prune()
        return self.cursor.start

    def _stage_next(self,following):
        # Pre-create the next acceptor before committing the new archive cursor.
        from check_identity import public
        next_path = self.path/(str(following.start)+'.db')
        if not next_path.exists():
            Witness(next_path,following.config,public(self.key),create=True)
        else:
            staged = Witness(next_path,following.config,public(self.key))
            with staged.transaction() as db:
                require(staged._load(db)==(0,0,[]),'staged witness')

    def prune(self):
        # Derive the immediate predecessor from the verified archive, including on retry.
        with closing(self.archive.open()) as db:
            row = db.execute('SELECT pos,config FROM chain WHERE pos<? ORDER BY pos DESC LIMIT 1',
                             (self.cursor.start,)).fetchone()
        if row is None:
            return
        prior = self.path/(str(row[0])+'.db')
        if not prior.exists():
            return
        from check_identity import public
        with closing(sqlite3.connect(prior.resolve().as_uri()+'?mode=rw',uri=True)) as db, db:
            require(db.execute('SELECT config,member FROM state WHERE id=1').fetchone()
                    ==(row[1],public(self.key)),'binding')
            db.execute('PRAGMA synchronous=FULL')
            db.execute('DELETE FROM history')
