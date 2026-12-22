"""M1 reference sequence, also invoked by the opt-in three-host harness."""
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from secrets import token_bytes
from tempfile import TemporaryDirectory
import json,os,sys,subprocess

from check_live_votes import key,public,message,replay,scope,Coordinator,rejects,cbor,decode
from membership_wire import Origin,OWNER,proposal,freeze,activate,vote,RetiringWitness,require

HERE = Path(__file__).resolve().parent


def work(root,raw):
    mode,slot,*args = decode(raw)
    require(type(slot) is int and slot in range(4),'slot')
    secret = root/f'{slot}.seed'
    if mode=='new':
        with secret.open('xb') as f:
            f.write(token_bytes(32))
        return public(key(secret.read_bytes()))
    signer = key(secret.read_bytes())
    binding = root/f'{slot}.origin'
    if mode=='bind':
        with binding.open('xb') as f:
            f.write(args[0])
    plan,fields = decode(binding.read_bytes())
    group = Origin(fields)
    require(fields[0]==scope(plan),'plan')
    oldpath = root/f'{slot}.old'
    newpath = root/f'{slot}.new'
    if mode=='bind':
        if slot!=3:
            require(group.members[slot]==public(signer),'seat')
            RetiringWitness(oldpath,group.config,public(signer),create=True)
        return group.config
    if mode in ('freeze','cut'):
        receipt = freeze(oldpath,signer,plan,group,args[0])
        if mode=='cut':
            os._exit(78)
        return cbor(receipt)
    if mode=='old':
        return vote(oldpath,signer,plan,group,[],args[0])
    require(mode in ('install','newvote','state'),'operation')
    successor,base = activate(plan,group,args[0])
    require(public(signer) in successor.members,'new member')
    if mode=='install' and not newpath.exists():
        RetiringWitness(newpath,successor.config,public(signer),create=True)
    if mode=='newvote':
        return vote(newpath,signer,plan,successor,base,args[1])
    store = RetiringWitness(newpath,successor.config,public(signer))
    with store.transaction() as db:
        promised,accepted,suffix = store._load(db)
    return cbor([successor.config,promised,accepted,len(suffix),replay(plan,base+suffix)[0].encode()])


def worker(root,packet):
    try:
        return cbor([True,work(root,packet)])
    except ValueError as exc:
        return cbor([False,str(exc)])


def race(root):
    # Under the common SQLite write lock exactly one transition can win.
    for i in range(8):
        path = root/f'race-{i}.db'
        member = token_bytes(32)
        cfg,target = token_bytes(32),token_bytes(32)
        guard = RetiringWitness(path,cfg,member,create=True)
        guard.prepare(1)
        guard.accept(1,[],adoption=True)
        def compete(op):
            local = RetiringWitness(path,cfg,member)
            try:
                if op=='retire':
                    local.retire(1,[],target)
                else:
                    local.accept(1,[b'next'],adoption=False)
                return op
            except ValueError as exc:
                return str(exc)
        with ThreadPoolExecutor(max_workers=2) as pool:
            results = set(pool.map(compete,['append','retire'] if i%2 else ['retire','append']))
        assert results in ({'retired','retire'},{'append','retirement cursor'})


def scenario(root,remote=None):
    def call(i,mode,*args):
        packet = cbor([mode,i,*args])
        if remote and i in (1,2,3):
            result = remote[0 if i==1 else 1](packet)
        elif mode=='cut':
            p = subprocess.run([sys.executable,'-B',str(HERE/'check_membership.py'),'worker'],
                               cwd=root,input=packet,timeout=15)
            assert p.returncode==78
            result = None
        else:
            result = worker(root,packet)
        if result is None:
            assert mode=='cut'
            return
        ok,value = decode(result)
        if not ok:
            raise ValueError(value)
        return value

    agent,receiver,owner,w0,w1 = [key(token_bytes(32)) for _ in range(5)]
    plan = [token_bytes(32),public(agent),public(receiver),public(owner),100]
    members = [call(i,'new') for i in range(4)]
    fields = [scope(plan),'A',members[:3],[public(w0),public(w1)]]
    group = Origin(fields)
    binding = cbor([plan,fields])
    for i in range(4):
        assert call(i,'bind',binding)==group.config
    def spend(i,n):
        return message(agent,scope(plan),'consume',i,[[bytes([i])*32,n]])
    def transfer(target,cert):
        body = proposal(plan,group,target,cert)
        return cbor([cert,body,owner.sign(OWNER+cbor(body))])
    prior = Coordinator(group,w0,root/'old.cbor',lambda i,r:call(i,'old',r),lambda h:replay(plan,h))
    assert prior.recover(1,[0,1,2])==0
    assert prior.propose(spend(1,24),[0,1,2])[0].balance==76
    newfields = [*fields[:2],[members[0],members[1],members[3]],fields[3]]
    stale = transfer(newfields,prior.commit)
    assert prior.propose(spend(2,8),[0,1,2])[0].balance==68
    packet = transfer(newfields,prior.commit)
    rejects('retirement cursor',call,0,'freeze',stale)
    rejects('signature',call,0,'freeze',packet[:-1]+bytes([packet[-1]^1]))
    rejects('replacement',call,0,'freeze',transfer(fields,prior.commit))
    a = decode(call(0,'freeze',packet))
    rejects('retirement quorum',call,3,'install',cbor([packet,[a]]))
    rejects('old member',call,3,'install',cbor([packet,[a,a]]))
    alternative = [*fields[:2],[members[3],members[1],members[2]],fields[3]]
    rejects('retirement conflict',call,0,'freeze',transfer(alternative,prior.commit))
    assert call(1,'cut',packet) is None
    # The reply was lost after commit. Reopen the database and recover the same receipt.
    b = decode(call(1,'freeze',packet))
    assert decode(call(1,'freeze',packet))==b
    bridge = cbor([packet,[a,b]])
    successor,base = activate(plan,group,bridge)
    t,h,p = decode(prior.commit)
    late = group.request(w0,t,'append',h+[spend(3,9)],p)
    for i in [0,1]:
        rejects('retired',call,i,'old',late)
        rejects('retired',call,i,'old',group.request(w1,2,'prepare'))
    # An isolated old voter may sign, but cannot produce a certificate.
    minority = decode(call(2,'old',late))
    rejects('quorum',group.certificate,1,h+[spend(3,9)],[minority])
    rejects('new member',call,2,'install',bridge)
    for i in (0,1,3):
        init = decode(call(i,'install',bridge))
        assert init==[successor.config,0,0,0,replay(plan,base)[0].encode()]
    rejects('configuration',call,3,'newvote',bridge,late)
    def writer(k):
        return Coordinator(successor,k,root/'next.cbor',lambda i,r:call(i,'newvote',bridge,r),
                           lambda h:replay(plan,base+h))
    w = writer(w0)
    assert w.recover(1,[1,3])==0
    commits = [w.commit]
    for entry,balance,expected in [(spend(2,8),68,('REPLAY',(1,))),(spend(2,9),68,'ID_CONFLICT'),
                                   (spend(3,90),68,('DECIDED',(0,))),(spend(4,6),62,('DECIDED',(1,)))]:
        state,result = w.propose(entry,[1,3])
        assert (state.balance,result)==(balance,expected)
        commits.append(w.commit)
    w = writer(w1)
    assert w.recover(2,[0,1,3])==4
    commits.append(w.commit)
    state,result = w.propose(spend(4,6),[0,1,3])
    assert state.balance==62 and result==('REPLAY',(1,))
    commits.append(w.commit)
    final = [decode(call(i,'state',bridge)) for i in [0,1,3]]
    assert final==[[successor.config,2,2,5,state.encode()]]*3
    root_id = successor.certificate(*decode(w.commit))
    return dict(binding=binding.hex(),bridge=bridge.hex(),minority=cbor([late,minority]).hex(),
                commits=[x.hex() for x in commits],root=root_id.hex(),snapshots=[f[-1].hex() for f in final])


def audit(data,path):
    with path.open('x',encoding='utf8') as f:
        json.dump(data,f,indent=2)
    subprocess.run(['node',str(HERE / 'node' / 'audit_membership.mjs'),str(path),data['root']],check=True)
    print('PASS: M1 retire, hard exit, retry, minority isolated, 3 identical snapshots',data['root'])


if __name__=='__main__':
    if not __debug__:
        raise RuntimeError('requires assertions')
    if sys.argv[1:]==['worker']:
        sys.stdout.buffer.write(worker(Path.cwd(),sys.stdin.buffer.read(65537)))
    else:
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            race(root)
            audit(scenario(root),root/'result.json')
