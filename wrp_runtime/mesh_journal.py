"""Durable requests and verified decisions for a replaceable mesh coordinator."""
from contextlib import contextmanager,closing
from pathlib import Path
import json,sqlite3
from .mesh import action,check,genesis,number,root,wire
from .mesh_sdk import Client


class JournalClient(Client):
    """One active operation per journal. Peers are (expected seat, callable) pairs.

    This journal contains signed requests and public certified history, never
    signing keys. Installation observations are diagnostic, not consensus proofs.
    """
    def __init__(self,plan,path,*,page_size=1,fault=None):
        super().__init__(plan,page_size=page_size)
        self.path=Path(path).resolve()
        self.fault=fault or (lambda phase:None)
        with self._writer(),self._db() as db:
            tables={row[0] for row in db.execute("SELECT name FROM sqlite_master WHERE type='table'")}
            expected={'journal_meta','journal_history','journal_work'}
            check(not tables or tables==expected,'not an operation journal')
            if not tables:
                db.execute('CREATE TABLE journal_meta(id INTEGER PRIMARY KEY,plan BLOB)')
                db.execute('CREATE TABLE journal_history(n INTEGER PRIMARY KEY,record BLOB NOT NULL)')
                db.execute('CREATE TABLE journal_work(id INTEGER PRIMARY KEY,packet BLOB NOT NULL,base_height INTEGER,base_root TEXT,record BLOB,receipts BLOB NOT NULL)')
                db.execute('INSERT INTO journal_meta VALUES(1,?)',(wire(plan),))
            self._load(db)

    @contextmanager
    def _writer(self):
        # Independent SQLite lock covers network waits and intermediate commits.
        # Process death releases the lock. Keep this file beside the journal.
        with closing(sqlite3.connect(str(self.path)+'.writer',timeout=0,isolation_level=None)) as guard:
            try:
                guard.execute('BEGIN IMMEDIATE')
            except sqlite3.OperationalError as exc:
                raise ValueError('journal writer busy') from exc
            try:
                yield
            finally:
                guard.rollback()

    @contextmanager
    def _db(self):
        with closing(sqlite3.connect(self.path,timeout=12,isolation_level=None)) as db:
            db.execute('PRAGMA synchronous=FULL')
            db.execute('BEGIN IMMEDIATE')
            try:
                yield db
                db.commit()
            except BaseException:
                db.rollback()
                raise

    def _load(self,db):
        check(db.execute('SELECT id,plan FROM journal_meta').fetchall()==[(1,wire(self.plan))],
              'journal configuration mismatch')
        Client.__init__(self,self.plan,page_size=self.page_size)
        for n,raw in db.execute('SELECT n,record FROM journal_history ORDER BY n'):
            check(n==len(self.log)+1,'journal history gap')
            record=json.loads(raw)
            check(wire(record)==raw,'journal history encoding')
            Client.append(self,record)
        rows=db.execute('SELECT id,packet,base_height,base_root,record,receipts FROM journal_work').fetchall()
        check(len(rows)<=1,'multiple active journal requests')
        self.work=None
        if rows:
            ident,raw,height,digest,certified,receipts=rows[0]
            packet=json.loads(raw)
            check(ident==1 and wire(packet)==raw and number(height,0,len(self.log)),'journal request')
            before=self.log[height-1][1][0][-1] if height else root(genesis(self.plan))
            check(digest==before,'journal anchor')
            observed=json.loads(receipts)
            check(type(observed) is list and
                  all(type(seat) is str and seat in self.state['members'] for seat in observed) and
                  len(set(observed))==len(observed),
                  'journal observations')
            if certified is None:
                check(height==len(self.log) and not observed,'unresolved journal anchor')
                action(self.plan,self.state,packet)
                record=None
            else:
                record=json.loads(certified)
                check(height==len(self.log)-1 and wire(record)==certified and
                      wire(record)==wire(self.log[-1]) and record[0]==packet,'journal decision')
            self.work=dict(packet=packet,height=height,root=digest,record=record,receipts=observed)

    def _reload(self):
        with self._db() as db: self._load(db)

    def follow(self,peer):
        with self._writer():
            self._reload()
            check(self.work is None or (self.work['record'] is not None and len(self.work['receipts'])>=2),
                  'resume journal request before synchronization')
            saved=len(self.log)
            Client.follow(self,peer)
            with self._db() as db:
                for n,record in enumerate(self.log[saved:],saved+1):
                    db.execute('INSERT INTO journal_history VALUES(?,?)',(n,wire(record)))
                if len(self.log)>saved:
                    db.execute('DELETE FROM journal_work')
            self._reload()

    def _peers(self,peers):
        rows=list(peers)
        check(2<=len(rows)<=4 and all(type(row) in (tuple,list) and len(row)==2 and
              type(row[0]) is str and callable(row[1]) for row in rows),'journal peers')
        check(len({row[0] for row in rows})==len(rows),'duplicate journal peer')
        eligible=set(self.state['members'])
        if self.work and self.work['record'] is None:
            after,_=action(self.plan,self.state,self.work['packet'])
            eligible.update(after['members'])
        elif self.work:
            before=genesis(self.plan)
            if self.work['height']:
                # The original membership is authenticated by verified history.
                prefix=Client(self.plan)
                for record in self.log[:self.work['height']]: prefix.append(record)
                before=prefix.state
            eligible.update(before['members'])
        check(all(seat in eligible for seat,_ in rows),'unregistered journal peer')
        return rows

    def status(self):
        with self._writer():
            self._reload()
            w=self.work
            return dict(height=len(self.log),digest=root(self.state),
                        phase=('idle' if w is None else 'prepared' if w['record'] is None else
                               'installed' if len(w['receipts'])>=2 else 'certified'),
                        request=root(w['packet']) if w else None,
                        observed_installs=list(w['receipts']) if w else [])

    def submit(self,packet,peers):
        with self._writer():
            self._reload()
            rows=list(peers)
            if self.work and self.work['packet']==packet:
                return self._resume(self._peers(rows))
            old=self.lookup(packet)
            if old is not None: return old
            if self.work:
                check(self.work['record'] is not None,'unresolved journal request')
                self._deliver(self._peers(rows))
                check(len(self.work['receipts'])>=2,'prior installation incomplete')
            after,_=action(self.plan,self.state,packet)
            # Validate the prospective roster before persisting the request.
            check(2<=len(rows)<=4 and all(type(row) in (tuple,list) and len(row)==2 and
                  type(row[0]) is str and callable(row[1]) and
                  row[0] in self.state['members']+after['members'] for row in rows) and
                  len({row[0] for row in rows})==len(rows),'journal peers')
            with self._db() as db:
                db.execute('INSERT OR REPLACE INTO journal_work VALUES(1,?,?,?,?,?)',
                           (wire(packet),len(self.log),root(self.state),None,wire([])))
            self._reload()
            self.fault('prepared')
            return self._resume(self._peers(rows))

    def resume(self,peers):
        with self._writer():
            self._reload()
            check(self.work is not None,'no journal request')
            return self._resume(self._peers(peers))

    def reconcile(self,expected,peer):
        """Resolve active work only from a fully verified installed history.

        Synchronize in an isolated client first. A failed, conflicting or
        interrupted response cannot mutate the durable journal or active work.
        Prepared work may appear later in the verified suffix. Certified work
        stays bound to its saved position and decision body. No request is
        silently discarded, rewritten or automatically resubmitted.
        """
        with self._writer():
            self._reload()
            check(self.work is not None,'no journal request')
            check(type(expected) is str and callable(peer),'journal recovery peer')
            w=self.work
            base=w['height']
            candidate=Client(self.plan,page_size=self.page_size)
            for record in self.log[:base]: candidate.append(record)
            target=peer('head',None)
            check(type(target) is list and len(target)==4 and target[0]==expected and
                  number(target[1],base+1) and number(target[3]) and
                  type(target[2]) is str and len(target[2])==64 and
                  all(ch in '0123456789abcdef' for ch in target[2]),'journal recovery head')
            # Pin the first observed target. Client.follow then independently
            # verifies each signed state transition and its majority certificate.
            def pinned(op,data):
                return target if op=='head' else peer(op,data)
            try:
                candidate.follow(pinned)
            except (TypeError,IndexError,KeyError,RecursionError) as exc:
                raise ValueError('malformed journal recovery history') from exc
            check(target[3]==candidate.state['epoch'],'journal recovery epoch')
            check(expected in candidate.state['members'],'retired journal recovery source')
            if w['record'] is None:
                # Another writer may have occupied the original position before
                # anyone voted for this request. Only an already-installed,
                # byte-identical request resolves it. lookup rejects nonce reuse
                # with different signed bytes, and replay rejects duplicates.
                decision=candidate.lookup(w['packet'])
                check(decision is not None,'unresolved request absent from history')
                position=candidate.index[(w['packet'][0][2],w['packet'][0][5])][1]
                check(position>base and wire(candidate.log[position-1][0])==wire(w['packet']),
                      'conflicting journal request')
            else:
                original=candidate.log[base]
                check(wire(original[0])==wire(w['packet']),'unresolved request absent at anchor')
                check(wire(original[1][0])==wire(w['record'][1][0]),'conflicting journal decision')
                decision=original[1]
            self.fault('reconcile_verified')
            with self._db() as db:
                # Keep the verified prefix. Suffix and work resolution share one
                # transaction even if the process dies partway through writes.
                db.execute('DELETE FROM journal_history WHERE n>?',(base,))
                for n,record in enumerate(candidate.log[base:],base+1):
                    db.execute('INSERT INTO journal_history VALUES(?,?)',(n,wire(record)))
                db.execute('DELETE FROM journal_work')
                self.fault('reconcile_writing')
            self._reload()
            self.fault('reconciled')
            return decision

    def _resume(self,peers):
        w=self.work
        if w['record'] is None:
            after,body=action(self.plan,self.state,w['packet'])
            votes=[]
            for expected,peer in peers:
                check(expected in self.state['members']+after['members'],'unregistered journal peer')
                try:
                    claimed,vote=peer('vote',w['packet'])
                except OSError:
                    continue
                check(wire(claimed)==wire(body) and vote[0]==expected,'journal vote identity or state')
                votes.append(vote)
            record=[w['packet'],[body,votes]]
            self.verify(record)
            self.fault('voted')
            with self._db() as db:
                db.execute('INSERT INTO journal_history VALUES(?,?)',(after['height'],wire(record)))
                db.execute('UPDATE journal_work SET record=? WHERE id=1',(wire(record),))
            self._reload()
            self.fault('certified')
        self._deliver(peers)
        return self.work['record'][1]

    def _observe_install(self,expected,peer,record):
        """Verify exact installation even when the peer has advanced afterwards.

        A historical response is an observation of the authenticated honest
        Seat in this crash-fault profile. It is not a proof of ancestry for an
        arbitrary head. reconcile verifies a whole suffix when that is required.
        """
        head=peer('head',None)
        check(type(head) is list and len(head)==4 and head[0]==expected and
              number(head[1]) and type(head[2]) is str and len(head[2])==64 and
              all(ch in '0123456789abcdef' for ch in head[2]) and
              number(head[3],self.state['epoch']),
              'journal installation observation')
        target=len(self.log)
        expected_root=root(self.state)
        if head[1]==target:
            check(head[2]==expected_root and head[3]==self.state['epoch'],
                  'journal installation observation')
            return
        check(head[1]>target,'journal installation observation')
        historical=peer('get',target)
        check(wire(historical)==wire(record),'journal historical installation proof')

    def _deliver(self,peers):
        record=self.work['record']
        check(record is not None,'uncertified journal request')
        for expected,peer in peers:
            try:
                check(peer('install',record)==record[1][0][-1],'journal installation digest')
            except (OSError,ValueError):
                continue
        self.fault('installed')
        observed=[]
        for expected,peer in peers:
            try:
                self._observe_install(expected,peer,record)
            except (OSError,ValueError):
                continue
            if expected in self.state['members']:
                observed.append(expected)
        with self._db() as db:
            db.execute('UPDATE journal_work SET receipts=? WHERE id=1',(wire(sorted(observed)),))
        self.work['receipts']=sorted(observed)
        self.fault('receipts')
