"""SDK for a bounded reference world. Does not import the portal or conformance suite."""
from secrets import token_hex
import json,sqlite3
from contextlib import closing
from .mesh import PROFILE,SPLIT_PROFILE,PAGE_BYTES,PAGE_RECORDS,action,certificate,check,genesis,pub,root,sign,wire,number


def intent(plan,key,verb,args,actor=None,epoch=0,nonce=None):
    return sign(key,[plan[0],root(plan),actor or pub(key),pub(key),epoch,nonce or token_hex(16),verb,args])


class Client:
    """A replaceable coordinator. No privileged signing key."""
    def __init__(self,plan,*,page_size=1):
        check(number(page_size,1,PAGE_RECORDS),'page size')
        self.page_size=page_size
        self.plan=plan
        self.state=genesis(plan)
        self.log=[]
        self.index={}

    def verify(self,record):
        packet,(body,votes)=record
        s=self.state
        check(self.lookup(packet) is None,'duplicate decision')
        after,expected=action(self.plan,s,packet)
        check(wire(body)==wire(expected),'wrong state')
        certificate(body,votes,s['members'],after['members'] if after['epoch']!=s['epoch'] else None)
        return after

    def append(self,record):
        self.state=self.verify(record)
        self.log.append(record)
        packet=record[0]
        self.index[(packet[0][2],packet[0][5])]=(root(packet),len(self.log))

    def lookup(self,packet):
        actor,nonce=packet[0][2],packet[0][5]
        row=self.index.get((actor,nonce))
        if row:
            check(root(packet)==row[0],'key conflict')
            return self.log[row[1]-1][1]

    def follow(self,peer):
        _,height,tip,_=peer('head',None)
        check(number(height,len(self.log)),'history bounds')
        # Pin the target once. Each request is bounded and each record is independently
        # verified. A disconnect leaves a verified prefix that can be resumed.
        while len(self.log)<height:
            start=len(self.log)+1
            count=min(self.page_size,height-start+1)
            if self.page_size==1:
                records=[peer('get',start)]
            else:
                records=peer('page',[start,count,root(self.state)])
                check(type(records) is list and 1<=len(records)<=count
                      and len(records)<=height-start+1 and len(wire(records))<=PAGE_BYTES,'invalid page')
            for record in records:
                self.append(record)
        check(root(self.state)==tip,'divergence')

    def catch_up(self,peer):
        _,height,tip,_=peer('head',None)
        check(number(height,0,len(self.log)),'unexpected height')
        expected=self.log[height-1][1][0][-1] if height else root(genesis(self.plan))
        check(tip==expected,'fork')
        while height<len(self.log):
            page=self.log[height:height+self.page_size]
            while len(page)>1 and len(wire(page))>PAGE_BYTES:
                page=page[:len(page)//2]
            if self.page_size==1:
                digest=peer('install',page[0])
            else:
                digest=peer('install_page',page)
            check(digest==page[-1][1][0][-1],'installation')
            height+=len(page)

    def _resolve_split(self,ballots,peers):
        members=self.state['members']
        check(set(ballots)==set(members),'incomplete split')
        reports=[]
        proposals=[]
        for member in members:
            peer,packet=ballots[member]
            after,body=action(self.plan,self.state,packet)
            check(after['epoch']==self.state['epoch'],'joint split')
            proposals.append((root(body),packet,body))
            reports.append(peer('attest',root(body)))
        _,packet,body=min(proposals,key=lambda row:row[0])
        result=[body,['split',reports]]
        record=[packet,result]
        self.append(record)
        for peer in peers:
            try:
                check(peer('install',record)==body[-1],'installation')
            except OSError:
                continue
        return result

    def recover(self,peers):
        """Rebuild signed history, then complete an unambiguous unfinished ballot."""
        live=[]
        for peer in peers:
            try:
                member,height,tip,epoch=peer('head',None)
            except OSError:
                continue
            check(number(height),'height')
            live.append((height,peer))
        check(bool(live),'unreachable')
        highest,source=max(live,key=lambda row:row[0])
        if highest>len(self.log):
            self.follow(source)
        choices={}
        eligible=[]
        idle=set()
        ballots={}
        for _,peer in live:
            self.catch_up(peer)
            observed=peer('head',None)
            seat=observed[0]
            candidate=peer('pending',None)
            check(peer('head',None)==observed and observed[2]==root(self.state),'concurrent progress')
            if candidate is None:
                idle.add(seat)
            eligible.append(peer)
            if candidate:
                action(self.plan,self.state,candidate)
                check(seat not in ballots,'duplicate voter')
                ballots[seat]=(peer,candidate)
                choices.setdefault(root(candidate),(candidate,set()))[1].add(seat)
        if not choices:
            return None
        if len(choices)==3 and self.plan[0]==SPLIT_PROFILE:
            return self._resolve_split(ballots,eligible)
        if len(choices)==1:
            candidate=next(iter(choices.values()))[0]
        else:
            certified=[packet for packet,ids in choices.values()
                       if len(ids.intersection(self.state['members']))>=2]
            if len(certified)==1:
                candidate=certified[0]
            else:
                # Two single votes can be resolved by an unused third seat.
                # Neither previous voter may change its ballot. A joint change
                # has different quorum rules and is never tie-broken here.
                members=set(self.state['members'])
                used=set().union(*(ids for _,ids in choices.values()))
                check(not certified and len(choices)==2 and len(used)==2 and used<members
                      and members-used<=idle and all(p[0][6]!='rotate' for p,_ in choices.values()),
                      'split vote')
                candidate=choices[min(choices)][0]
        target,_=action(self.plan,self.state,candidate)
        voters=[]
        for peer in eligible:
            member=peer('head',None)[0]
            pending=peer('pending',None)
            if member in self.state['members']+target['members'] and pending in (None,candidate):
                voters.append(peer)
        result=self.submit(candidate,voters)
        for peer in eligible:
            self.catch_up(peer)
        return result

    def submit(self,packet,peers):
        old=self.lookup(packet)
        if old:
            return old
        s=self.state
        after,body=action(self.plan,s,packet)
        check(len(peers)>=2,'no quorum')
        votes=[]
        for peer in peers:
            try:
                claimed,vote=peer('vote',packet)
            except (TimeoutError,OSError):
                continue
            check(wire(claimed)==wire(body),'divergent vote')
            votes.append(vote)
        result=[body,votes]
        record=[packet,result]
        self.append(record)
        # Installation failures are recoverable with this certificate, never a new operation.
        for peer in peers:
            try:
                check(peer('install',record)==root(after),'installation')
            except (TimeoutError,OSError):
                continue
        return result


class CachedClient(Client):
    """Optional, disposable verified prefix. Re-check every record on process start."""
    def __init__(self,plan,path,*,page_size=PAGE_RECORDS):
        super().__init__(plan,page_size=page_size)
        self.path=path
        with closing(sqlite3.connect(path)) as db, db:
            db.execute('BEGIN IMMEDIATE')
            if not db.execute("SELECT 1 FROM sqlite_master WHERE type='table'").fetchone():
                db.execute('CREATE TABLE mesh_cache(n INTEGER PRIMARY KEY, record BLOB NOT NULL)')
                db.execute('INSERT INTO mesh_cache VALUES(0,?)',(wire(plan),))
            check(db.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()==[('mesh_cache',)],
                  'not a mesh cache')
            check(db.execute('SELECT record FROM mesh_cache WHERE n=0').fetchone()==(wire(plan),),
                  'cache plan mismatch')
            for n,raw in db.execute('SELECT n,record FROM mesh_cache WHERE n>0 ORDER BY n'):
                check(n==len(self.log)+1,'cache gap')
                super().append(json.loads(raw))
        self.saved=len(self.log)

    def flush(self):
        if len(self.log)==self.saved:
            return
        with closing(sqlite3.connect(self.path)) as db, db:
            db.execute('BEGIN IMMEDIATE')
            check(db.execute('SELECT record FROM mesh_cache WHERE n=0').fetchone()==(wire(self.plan),),
                  'cache plan mismatch')
            check(db.execute('SELECT max(n) FROM mesh_cache').fetchone()[0]==self.saved,'cache changed')
            db.executemany('INSERT INTO mesh_cache VALUES(?,?)',
                           ((i+1,wire(self.log[i])) for i in range(self.saved,len(self.log))))
        self.saved=len(self.log)

    def append(self,record):
        super().append(record)
        if len(self.log)-self.saved>=self.page_size:
            self.flush()

    def follow(self,peer):
        try:
            super().follow(peer)
        finally:
            self.flush()


def terrain(seed,x,z,level=0):
    """Integer sample at global lattice coordinates. Adjacent chunks share samples."""
    check(number(level,0,12) and number(x,-10**8,10**8) and number(z,-10**8,10**8),'terrain')
    x,z=x<<level,z<<level
    return sum((int(root([PROFILE,seed,x//scale,z//scale])[:4],16)%31-15)*scale
               for scale in (64,16,4,1))


def visible(s,center,radius):
    check(number(radius,0,100000) and len(center)==3,'interest')
    return sorted(k for k,p in s['cells'].items()
                  if sum((a-b)**2 for a,b in zip(center,p))<=radius**2)


def proposal(plan,s,task,key,model,nonce):
    """Only the candidate content digest enters the replicated edit."""
    actor,epoch,agent,left,cell=s['tasks'][task]
    check(pub(key)==agent and left>0,'disabled')
    version=s['versions'].get(cell,0)
    candidate=model(cell,version)
    check(type(candidate) is str and len(candidate.encode())<=16384,'model result')
    return candidate,intent(plan,key,'execute',[task,cell,version,root(candidate)],actor,epoch,nonce)
