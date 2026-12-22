"""F1 signed game frames, two majorities and a crash before acknowledgment."""
from itertools import permutations
from pathlib import Path
from tempfile import TemporaryDirectory
import json,subprocess,sys
from check_live_votes import key,public,Coordinator,token_bytes,Group,cbor,decode,rejects
from frame_wire import process,frame,sign,binding,replay
from wrp.frames import Scene

HERE = Path(__file__).resolve().parent


def scenario(root,remote=None):
    for i in range(3):
        (root/str(i)).mkdir()
    def invoke(i,mode,value=None):
        packet = cbor([mode,value])
        if remote and i:
            return remote[i-1](packet)
        if mode=='cut':
            child = subprocess.run([sys.executable,'-B',str(HERE/'check_frames.py'),'worker'],
                                   cwd=root/str(i),input=packet,timeout=15)
            assert child.returncode==78
            return None
        return process(root/str(i),packet)
    keys = [key(token_bytes(32)) for _ in range(6)]
    plan = [token_bytes(32),*map(public,keys[:4])]
    fields = [binding(plan),'A',[invoke(i,'new') for i in range(3)],list(map(public,keys[4:]))]
    group = Group(fields)
    config = cbor([plan,fields])
    for i in range(3):
        assert invoke(i,'bind',config)==group.config
    def action(a,k,t,v,x):
        return sign(plan,keys[a],a,k,t,v,x)
    take = action(0,1,1,'take',0)
    one = [take,action(1,1,1,'take',0),take]
    two = [action(0,2,2,'take',1),action(1,2,2,'take',1),action(2,1,2,'take',2)]
    three = [action(0,3,3,'shoot',2),action(2,2,3,'shoot',0),take]
    four = [action(3,1,4,'revoke',1),action(1,3,4,'take',2),
            action(0,4,4,'take',2),action(2,3,2,'take',2),action(0,1,4,'take',2)]
    batches = [frame(i,ps) for i,ps in enumerate([one,two,three,four],1)]
    count = 0
    state = Scene()
    for i,packets in enumerate([one,two,three,four],1):
        outcomes = set()
        for order in set(permutations(packets)):
            assert frame(i,order)==batches[i-1]
            s,r = state.step(i,[decode(p)[0][1] for p in order])
            outcomes.add(cbor([s.snapshot(),r]))
            count += 1
        assert len(outcomes)==1
        state = s
    assert count==135
    drop = False
    def call(i,raw):
        result = invoke(i,'cut' if drop and i==1 else 'vote',raw)
        if drop:
            assert result is None if i==1 else decode(result)[0]
            raise TimeoutError
        ok,reply = decode(result)
        if not ok:
            raise ValueError(reply)
        return reply
    def writer(i):
        return Coordinator(group,keys[4+i],root/f'leader-{i}',call,lambda h:replay(plan,h))
    a = writer(0)
    assert a.recover(1,[0,1])==0
    commits = [a.commit]
    t,h,p = decode(a.commit)
    forged = sign(plan,keys[1],0,1,1,'take',0)
    for reason,raw in [('signature',frame(1,[forged])),('tick',frame(2,one)),
                       ('ambiguous operation',frame(1,[take,action(0,1,1,'take',2)])),
                       ('canonical batch',cbor([1,[take,take]]))]:
        rejects(reason,call,0,group.request(keys[4],t,'append',h+[raw],p))
    a.propose(batches[0],[0,1])
    commits.append(a.commit)
    drop = True
    rejects('quorum',a.propose,batches[1],[0,1])
    assert a.state=='FENCED'
    drop = False
    b = writer(1)
    assert b.recover(2,[1,2])==2
    commits.append(b.commit)
    assert decode(b.commit)[1]==batches[:2]
    b.propose(batches[2],[1,2])
    commits.append(b.commit)
    c = writer(0)
    assert c.recover(3,[0,1,2])==3
    commits.append(c.commit)
    final,events = c.propose(batches[3],[0,1,2])
    commits.append(c.commit)
    assert final==state and final.budget==0 and final.items==(0,1,-1)
    assert final.alive==(False,True,False) and final.revoked
    assert [x[2] for x in events[1]]==['ACQUIRED','EXHAUSTED','TAKEN']
    assert sorted(x[2] for x in events[2])==['HIT','HIT','REPLAY_ACQUIRED']
    assert sorted(x[2] for x in events[3])==['DENIED','ID_CONFLICT','INACTIVE','LATE','REVOKED']
    reports = [invoke(i,'read') for i in range(3)]
    assert all(decode(r)==[3,3,final.snapshot(),events] for r in reports)
    return dict(binding=config.hex(),commits=[v.hex() for v in commits],orders=count,
                reports=[r.hex() for r in reports],root=group.certificate(*decode(c.commit)).hex())


def audit(data,path):
    with path.open('x',encoding='utf8') as f:
        json.dump(data,f,indent=2)
    subprocess.run(['node',str(HERE / 'node' / 'audit_frames.mjs'),str(path),data['root']],check=True)
    print('PASS: F1, 135 per-frame permutations, crash and adoption',data['root'])


if __name__=='__main__':
    if not __debug__:
        raise RuntimeError('requires assertions')
    if sys.argv[1:]==['worker']:
        sys.stdout.buffer.write(process(Path.cwd(),sys.stdin.buffer.read(65537)))
    else:
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            audit(scenario(root),root/'report.json')
