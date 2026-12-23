"""Experimental signed world log. Each seat is a distinct durable process identity."""
from contextlib import contextmanager,closing
from copy import deepcopy
from hashlib import sha256
from pathlib import Path
import json
import sqlite3
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from .custody import pub, sign, verify, check, array, hexstr, symbol

PROFILE='WRP-MESH-2'
SPLIT_PROFILE='WRP-MESH-2S'
TRANSPORT_PROFILE='WRP-MESH-2T'
PAGE_RECORDS=64
PAGE_BYTES=98304


def wire(x):
    return json.dumps(x,ensure_ascii=True,allow_nan=False,sort_keys=True,separators=(',',':')).encode()


def root(x):
    return sha256(wire(x)).hexdigest()


def number(x,lo=0,hi=2**53-1):
    return type(x) is int and lo<=x<=hi


def group(keys):
    array(keys,3)
    check(all(hexstr(k,64) for k in keys) and len(set(keys))==3,'members')
    return keys


def genesis(plan):
    tag,world,owner,recovery,members,peers=array(plan,6)
    check(tag in (PROFILE,SPLIT_PROFILE,TRANSPORT_PROFILE) and symbol(world) and hexstr(owner,64) and hexstr(recovery,64)
          and owner!=recovery,'genesis')
    group(members)
    check(type(peers) is dict and len(peers)<=16,'partners')
    check(tag==PROFILE or not peers,'experimental profile requires standalone world')
    for name,keys in peers.items():
        check(symbol(name) and name!=world,'partner')
        group(keys)
    state=dict(height=0,epoch=0,members=members,users={owner:[owner,0,recovery]},
                invites={},links=[],blocks=[],messages=[],channels={},tasks={},assets={},
                pending={},final={},closed={},cells={},edits={},versions={},actionHead=root([]),
                config=root(plan))
    if tag==TRANSPORT_PROFILE:
        state['transport']={'active':False,'pins':[]}
    return state


def authorize(state,actor,device,epoch):
    user=state['users'].get(actor)
    check(user and user[:2]==[device,epoch] and number(epoch),'device')


def split_witness(body):
    # The commitment covers the complete decision including its effect and post-state.
    # Only immutable ordinary ballots may be attested, never an arbitrary RPC argument.
    return ['split',*body[:6],root(body)]


def split_certificate(body,proof,members,after):
    check(body[0]==SPLIT_PROFILE and after is None and body[7][0]!='rotate','split domain')
    _,attestations=array(proof,2)
    array(attestations,3)
    choices=set()
    for member,row in zip(group(members),attestations):
        signer,signed=array(row,2)
        check(signer==member,'split member order')
        report=array(verify(member,signed),8)
        check(wire(report[:-1])==wire(['split',*body[:6]]) and hexstr(report[-1],64),
              'split context')
        choices.add(report[-1])
    check(len(choices)==3 and root(body)==min(choices),'split selection')


def certificate(body,proof,members,after=None):
    if type(proof) is list and proof and proof[0]=='split':
        return split_certificate(body,proof,members,after)
    seen=set()
    check(type(proof) is list and 2<=len(proof)<=4,'quorum')
    for row in proof:
        k,signed=array(row,2)
        check(k in members+(after or []) and k not in seen,'seat')
        check(verify(k,signed)==['vote',body[0],root(body)],'binding')
        seen.add(k)
    check(len(seen.intersection(members))>=2,'quorum')
    if after is not None:
        check(len(seen.intersection(after))>=2,'successor quorum')


def external(plan,packet,kind):
    body,proof=array(packet,2)
    version,world,scope,epoch,height,parent,request,effect,post=array(body,9)
    check(version==PROFILE and symbol(world) and world in plan[5] and epoch==0
          and number(epoch) and number(height,1) and all(hexstr(v,64) for v in [scope,parent,request,post]),
          'untrusted epoch')
    certificate(body,proof,plan[5][world])
    check(type(effect) is list and effect and effect[0]==kind,'proof type')
    return world,effect


def action(plan,state,packet):
    """Only pure deterministic operations here. Never invoke a model or external service."""
    body,sig=array(packet,2)
    tag,scope,actor,device,epoch,opid,verb,args=array(body,8)
    check(tag==plan[0] and scope==root(plan) and hexstr(actor,64) and hexstr(device,64)
          and number(epoch) and hexstr(opid,32) and symbol(verb) and type(args) is list,'request')
    check(len(wire(packet))<=32768,'limit')
    verify(device,packet)
    s=deepcopy(state)
    users=s['users']
    owner=plan[2]
    w=plan[1]
    if verb=='recover':
        check(actor in users and users[actor][2]==device and users[actor][1]==epoch,'recovery')
    elif verb=='join':
        check(actor==device and epoch==0 and actor not in users,'new device')
    elif verb=='execute':
        check(args and hexstr(args[0],32),'task id')
        t=s['tasks'].get(args[0])
        check(t and t[:3]==[actor,epoch,device] and t[3]>0 and users[actor][1]==epoch,'delegation')
    else:
        authorize(s,actor,device,epoch)
    if verb in ('invite','rotate','issue','transport'):
        check(actor==owner,'governance')
    effect=[verb,actor,opid]
    if verb=='invite':
        guest,until=array(args,2)
        check(hexstr(guest,64) and number(until,state['height']+2),'invitation')
        s['invites'][opid]=[guest,until]
    elif verb=='join':
        invite,recovery=array(args,2)
        check(hexstr(invite,32) and hexstr(recovery,64) and recovery!=actor,'join')
        target,end=s['invites'].pop(invite,[None,0])
        check(target==actor and state['height']+1<=end,'invitation')
        users[actor]=[actor,0,recovery]
    elif verb=='recover':
        fresh,=array(args,1)
        check(hexstr(fresh,64) and fresh not in (users[actor][0],device),'new key')
        users[actor][:2]=[fresh,epoch+1]
        for t in s['tasks'].values():
            if t[0]==actor:
                t[3]=0
    elif verb=='transport':
        check(plan[0]==TRANSPORT_PROFILE,'unsupported transport policy')
        pins,=array(args,1)
        check(type(pins) is list and len(pins)<=32 and
              all(hexstr(pin,64) for pin in pins) and pins==sorted(set(pins)),'transport pins')
        s['transport']={'active':True,'pins':pins}
        effect=['transport',pins]
    elif verb=='rotate':
        after,=array(args,1)
        check(len(set(group(after))&set(state['members']))==2,'one replacement')
        check(not s['pending'] and not plan[5],'freeze paired domains first')
        s['members']=after
        s['epoch']+=1
        effect=['rotate',after]
    elif verb in ('follow','block'):
        target,=array(args,1)
        check(hexstr(target,64) and target in users and actor!=target,'contact')
        pair=[actor,target]
        if verb=='block':
            if pair not in s['blocks']:
                s['blocks'].append(pair)
            s['links']=[v for v in s['links'] if v not in (pair,pair[::-1])]
        else:
            check(pair not in s['blocks'] and pair[::-1] not in s['blocks'],'blocked')
            if pair not in s['links']:
                s['links'].append(pair)
    elif verb=='channel':
        name,people=array(args,2)
        check(symbol(name) and type(people) is list and 1<=len(people)<=32
              and all(hexstr(k,64) and k in users for k in people) and actor in people
              and len(set(people))==len(people),'group')
        old=s['channels'].get(name,[actor,0,[]])
        check(old[0]==actor,'moderator')
        s['channels'][name]=[actor,old[1]+1,people]
    elif verb=='message':
        to,revision,envelopes=array(args,3)
        check(number(revision) and type(envelopes) is dict,'message')
        if revision:
            check(symbol(to) and to in s['channels'],'channel')
            _,rev,people=s['channels'][to]
            check(actor in people and rev==revision,'membership')
            receivers=set(people)-{actor}
        else:
            check(hexstr(to,64) and [to,actor] in s['links'],'consent')
            receivers={to}
        check(receivers and set(envelopes)==receivers,'audience')
        for who,value in envelopes.items():
            generation,cipher=array(value,2)
            check(number(generation) and users[who][1]==generation and [who,actor] not in s['blocks']
                  and [actor,who] not in s['blocks'] and type(cipher) is str and 1<=len(cipher)<=2048,
                  'delivery')
        s['messages'].append([actor,opid,to,revision,envelopes])
    elif verb=='grant':
        agent,budget,cell=array(args,3)
        check(hexstr(agent,64) and number(budget,1,10) and symbol(cell) and opid not in s['tasks'],'grant')
        s['tasks'][opid]=[actor,epoch,agent,budget,cell]
    elif verb=='revoke':
        task,=array(args,1)
        check(hexstr(task,32) and task in s['tasks'] and s['tasks'][task][0]==actor,'grant')
        s['tasks'][task][3]=0
    elif verb in ('execute','edit'):
        if verb=='execute':
            task,cell,expected,content=array(args,4)
            check(t[4]==cell,'outside scope')
            t[3]-=1
        else:
            cell,expected,content=array(args,3)
        check(symbol(cell) and hexstr(content,64) and number(expected)
              and s['versions'].get(cell,0)==expected,'edit conflict')
        s['edits'][cell]=[content,actor,device]
        s['versions'][cell]=expected+1
    elif verb=='move':
        x,y,z=array(args,3)
        check(all(number(v,-100000000,100000000) for v in args),'coordinate')
        s['cells'][actor]=[x,y,z]
    elif verb=='issue':
        serial,user=array(args,2)
        check(symbol(serial) and hexstr(user,64) and user in users,'asset')
        asset=root([scope,serial])
        check(asset not in s['assets'],'duplicate')
        s['assets'][asset]=[user,0,'active']
        effect=['issue',asset,user]
    elif verb=='lock':
        asset,g,target=array(args,3)
        check(symbol(target) and target in plan[5] and hexstr(asset,64) and number(g)
              and s['assets'].get(asset)==[actor,g,'active'] and not state['epoch'],'asset')
        tx=root([scope,actor,opid,asset,g,target])
        effect=['lock',tx,w,target,asset,actor,g]
        s['assets'][asset][2]='locked'
        s['pending'][tx]=effect
    elif verb=='receive':
        request,result=array(args,2)
        source,lock=external(plan,request,'lock')
        _,tx,sender,target,asset,user,g=array(lock,7)
        check(target==w and sender==source and hexstr(asset,64) and hexstr(tx,64)
              and user==actor and number(g) and result in ('accept','reject') and not state['epoch'],'target')
        check(tx not in s['final'],'final')
        old=s['assets'].get(asset)
        check(not old or (old[0]==actor and old[2]=='sent' and old[1]<=g),'generation')
        effect=['final',tx,source,w,root(lock),result]
        s['final'][tx]=effect
        if result=='accept':
            s['assets'][asset]=[user,g+1,'active']
    elif verb=='finish':
        decision,=array(args,1)
        source,record=external(plan,decision,'final')
        _,tx,sender,target,lock_hash,result=array(record,6)
        check(hexstr(tx,64) and tx in s['pending'] and result in ('accept','reject'),'pending')
        lock=s['pending'].pop(tx)
        check(lock_hash==root(lock) and sender==w and source==target==lock[3] and actor==lock[5],'receipt')
        s['assets'][lock[4]]=[actor,lock[6]+1,'sent' if result=='accept' else 'active']
        s['closed'][tx]=record
    else:
        raise ValueError('unsupported')
    s['actionHead']=root([state['actionHead'],actor,opid,root(packet),state['height']+1])
    s['height']+=1
    body=[plan[0],w,scope,state['epoch'],s['height'],root(state),root(packet),effect,root(s)]
    return s,body


def inbox(state,actor,cursor=0):
    check(actor in state['users'] and number(cursor,0,len(state['messages'])),'cursor')
    result=[]
    for sender,nonce,to,rev,parts in state['messages'][cursor:]:
        if actor not in parts or parts[actor][0]!=state['users'][actor][1]:
            continue
        if [actor,sender] in state['blocks'] or [sender,actor] in state['blocks']:
            continue
        if rev and state['channels'][to][1]!=rev:
            continue
        result.append([sender,nonce,parts[actor][1]])
    return len(state['messages']),result


class Seat:
    def __init__(self,path,key,plan):
        self.path,self.key,self.plan=Path(path),key,plan
        self.id=pub(key)
        with self.db() as db:
            db.execute('CREATE TABLE IF NOT EXISTS seats(id INTEGER PRIMARY KEY, data BLOB, member TEXT)')
            db.execute('CREATE TABLE IF NOT EXISTS decided(actor TEXT,nonce TEXT,n INTEGER,PRIMARY KEY(actor,nonce))')
            db.execute('CREATE TABLE IF NOT EXISTS votes(n INTEGER PRIMARY KEY,proposal BLOB)')
            db.execute('CREATE TABLE IF NOT EXISTS history(n INTEGER PRIMARY KEY,record BLOB)')
            db.execute('INSERT OR IGNORE INTO seats VALUES(1,?,?)',(wire(genesis(plan)),self.id))
            current,member=db.execute('SELECT data,member FROM seats').fetchone()
            stored=json.loads(current)
            check(stored['config']==root(plan) and member==self.id,'binding')
            replay=genesis(plan)
            for n,raw,actor,nonce in db.execute('SELECT h.n,h.record,d.actor,d.nonce FROM history h LEFT JOIN decided d ON h.n=d.n ORDER BY h.n'):
                packet,(body,proof)=json.loads(raw)
                check(n==replay['height']+1 and actor==packet[0][2] and nonce==packet[0][5],'index')
                after,expected=action(plan,replay,packet)
                check(wire(body)==wire(expected),'decision')
                certificate(body,proof,replay['members'],
                            after['members'] if after['epoch']!=replay['epoch'] else None)
                replay=after
            check(db.execute('SELECT count(*) FROM decided').fetchone()[0]==replay['height'],'index')
            check(wire(replay)==current,'history')

    @contextmanager
    def db(self):
        conn=sqlite3.connect(self.path,isolation_level=None,timeout=12)
        try:
            conn.execute('PRAGMA synchronous=FULL')
            conn.execute('BEGIN IMMEDIATE')
            yield conn
            conn.commit()
        finally:
            conn.close()

    def snapshot(self):
        with closing(sqlite3.connect(self.path,timeout=12)) as db:
            return json.loads(db.execute('SELECT data FROM seats').fetchone()[0])

    def members(self):
        return tuple(self.snapshot()['members'])

    def prospective_members(self,packet):
        state=self.snapshot()
        after,_=action(self.plan,state,packet)
        return tuple(after['members'])

    def transport_allowed(self,pin,bootstrap=()):
        # Read-only connection check. The definitive TOCTOU-safe check occurs
        # again inside handle's BEGIN IMMEDIATE transaction.
        with closing(sqlite3.connect(self.path,timeout=12)) as db:
            state=json.loads(db.execute('SELECT data FROM seats').fetchone()[0])
            policy=state.get('transport')
            return pin in (policy['pins'] if policy and policy['active'] else bootstrap)

    def handle(self,op,data,transport_pin=None,bootstrap=()):
        with self.db() as db:
            s=json.loads(db.execute('SELECT data FROM seats').fetchone()[0])
            if transport_pin is not None:
                policy=s.get('transport')
                permitted=policy['pins'] if policy and policy['active'] else bootstrap
                check(transport_pin in permitted,'transport revoked')
            if op=='head':
                return [self.id,s['height'],root(s),s['epoch']]
            if op=='health':
                row=db.execute('SELECT proposal FROM votes WHERE n=?',(s['height']+1,)).fetchone()
                if row:
                    packet=json.loads(row[0])
                    pending=[packet[0][6],root(packet)]
                else:
                    pending=None
                return [self.id,s['height'],root(s),s['epoch'],pending]
            if op=='get':
                check(number(data,1),'index')
                row=db.execute('SELECT record FROM history WHERE n=?',(data,)).fetchone()
                return json.loads(row[0]) if row else None
            if op=='page':
                start,count,parent=array(data,3)
                check(number(start,1,s['height']) and number(count,1,PAGE_RECORDS),'page bounds')
                records=[]
                size=2
                for n,raw in db.execute('SELECT n,record FROM history WHERE n>=? ORDER BY n LIMIT ?',(start,count)):
                    check(n==start+len(records),'page gap')
                    if size+len(raw)+1>PAGE_BYTES:
                        break
                    record=json.loads(raw)
                    check(record[1][0][5]==parent,'page parent')
                    parent=record[1][0][-1]
                    records.append(record)
                    size+=len(raw)+1
                check(bool(records),'empty page')
                return records
            if op=='attest':
                check(self.plan[0]==SPLIT_PROFILE and self.id in s['members'],'unsupported recovery')
                row=db.execute('SELECT proposal FROM votes WHERE n=?',(s['height']+1,)).fetchone()
                check(row is not None,'no ballot')
                packet=json.loads(row[0])
                after,body=action(self.plan,s,packet)
                check(after['epoch']==s['epoch'] and data==root(body),'stale or joint ballot')
                return [self.id,sign(self.key,split_witness(body))]
            if op=='pending':
                row=db.execute('SELECT proposal FROM votes WHERE n=?',(s['height']+1,)).fetchone()
                return json.loads(row[0]) if row else None
            if op=='install_page':
                check(type(data) is list and 1<=len(data)<=PAGE_RECORDS and len(wire(data))<=PAGE_BYTES,
                      'installation bounds')
                for record in data:
                    self._apply(db,s,'install',record)
                    s=json.loads(db.execute('SELECT data FROM seats').fetchone()[0])
                return root(s)
            return self._apply(db,s,op,data)

    def _apply(self,db,s,op,data):
        check(op in ('vote','install'),'verb')
        if op=='install':
            # A lost installation reply must be recoverable with the identical
            # certified record. Historical retries never rewrite current state.
            packet,result=array(data,2)
            body,proof=array(result,2)
            array(body,9)
            check(number(body[4],1),'installation index')
            old=db.execute('SELECT record FROM history WHERE n=?',(body[4],)).fetchone()
            if old:
                check(old[0]==wire(data),'conflicting installation retry')
                return body[-1]
        packet=data if op=='vote' else array(data,2)[0]
        after,body=action(self.plan,s,packet)
        actor,nonce=packet[0][2],packet[0][5]
        check(not db.execute('SELECT 1 FROM decided WHERE actor=? AND nonce=?',(actor,nonce)).fetchone(),
              'already decided')
        if op=='vote':
            check(self.id in s['members']+after['members'],'retired')
            db.execute('INSERT OR IGNORE INTO votes VALUES(?,?)',(after['height'],wire(packet)))
            old=db.execute('SELECT proposal FROM votes WHERE n=?',(after['height'],)).fetchone()[0]
            check(old==wire(packet),'already voted')
            return [body,[self.id,sign(self.key,['vote',body[0],root(body)])]]
        received,proof=array(data[1],2)
        check(wire(received)==wire(body),'replay')
        certificate(body,proof,s['members'],after['members'] if after['epoch']!=s['epoch'] else None)
        db.execute('INSERT INTO decided VALUES(?,?,?)',(actor,nonce,after['height']))
        db.execute('INSERT INTO history VALUES(?,?)',(after['height'],wire(data)))
        db.execute('UPDATE seats SET data=? WHERE id=1',(wire(after),))
        return root(after)
