"""Executable workload and consistency probes. No network throughput claims."""
from collections import deque
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass,field
from itertools import permutations
from math import ceil
from pathlib import Path
from tempfile import TemporaryDirectory
import json,sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from check_live_votes import Group,Coordinator,Witness,public,key,cbor,decode,token_bytes,replay,scope,message,rejects


@dataclass
class Scene:
    # Trusted test ingress supplies identity and tick membership, never client wall time.
    owners: dict = field(default_factory=lambda:{'core':None,'ore':None})
    versions: dict = field(default_factory=lambda:{'core':0,'ore':0})
    budget: int = 1
    revoked: set = field(default_factory=set)
    receipts: dict = field(default_factory=dict)

    def decide(self,cmd):
        actor,op,target,version = cmd
        if actor in self.revoked:
            return 'DENIED'
        k = actor,op
        if k in self.receipts:
            old,result = self.receipts[k]
            return 'REPLAY_'+result if old==cmd else 'ID_CONFLICT'
        if self.versions[target]!=version or self.owners[target] is not None:
            result = 'STALE'
        elif not self.budget:
            result = 'EXHAUSTED'
        else:
            self.budget -= 1
            self.owners[target] = actor
            self.versions[target] += 1
            result = 'OK'
        self.receipts[k] = cmd,result
        return result

    def tick(self,commands,revocations=()):
        # Demonstration tie-break only. Lexical order deliberately has measurable bias.
        self.revoked.update(revocations)
        return [(c,self.decide(c)) for c in sorted(commands)]


def conflicts():
    a = ('human','01','core',0)
    b = ('agent','02','core',0)
    c = ('agent','03','ore',0)
    d = ('human','04','ore',0)
    attempts = [a,b,c,d,a,b]
    cases = set(permutations(attempts))
    winners,canonical = set(),set()
    for order in cases:
        live,batched = Scene(),Scene()
        for cmd in order:
            live.decide(cmd)
        winners.add(tuple(live.owners.values()))
        canonical.add(tuple(batched.tick(order)))
        for s in (live,batched):
            assert s.budget==0 and sum(s.versions.values())==1
            assert sum(x is not None for x in s.owners.values())==1
            assert len(s.receipts)==4
    assert len(canonical)==1 and len(winners)==4
    denied = Scene()
    denied.tick([b,a],['agent'])
    assert denied.owners['core']=='human'
    assert denied.decide(('human','01','ore',0))=='ID_CONFLICT'
    assert denied.decide(a)=='REPLAY_OK'
    # Both contenders see an empty item on two isolated writable copies.
    separated = [Scene(),Scene()]
    assert [s.decide(cmd) for s,cmd in zip(separated,[a,b])]==['OK','OK']
    # Two different objects still conflict if they consume one common last unit.
    assert a[2]!=c[2] and [Scene().decide(x) for x in (a,c)]==['OK','OK']
    return dict(distinct_schedules=len(cases),arrival_order_outcomes=len(winners),
                fixed_batch_outcomes=len(canonical),isolated_successes=2,
                shared_budget=1,lexical_winner=next(iter(canonical))[0][0][0])


def combat():
    shots = [('A','B'),('B','A')]
    sequential,simultaneous = set(),set()
    for order in permutations(shots):
        live = {'A','B'}
        for shooter,target in order:
            if shooter in live:
                live.discard(target)
        sequential.add(tuple(sorted(live)))
        initial = frozenset(shots[0])
        dead = {target for shooter,target in order if shooter in initial}
        simultaneous.add(tuple(sorted(initial-dead)))
    assert sequential=={('A',),('B',)} and simultaneous=={()}
    return dict(sequential_outcomes=len(sequential),snapshot_outcomes=len(simultaneous),
                mutually_lethal=True)


def movement():
    # One entity, transfers over A -> B. Oracle waits for source freeze before activation.
    events = ('freeze','activate','old_step','new_step','duplicate')
    tested = gap = overlap = 0
    for order in permutations(events):
        active = {'A'}
        frozen = installed = False
        unsafe = {'A'}
        both = neither = False
        for event in order:
            if event=='freeze':
                active.discard('A')
                unsafe.discard('A')
                frozen = True
            if event in ('activate','duplicate'):
                unsafe.add('B')
                if frozen and not installed:
                    active.add('B')
                    installed = True
            if event=='old_step' and frozen:
                assert 'A' not in active
            if event=='new_step' and not installed:
                assert 'B' not in active
            both |= len(unsafe)>1
            neither |= not active
            assert len(active)<=1
        # Simulated redelivery after partition healing.
        if not installed:
            assert frozen
            active.add('B')
        assert active=={'B'}
        overlap += int(both)
        gap += int(neither)
        tested += 1
    return dict(schedules=tested,unsafe_overlap=overlap,guarded_overlap=0,
                guarded_gap_at_event_boundary=gap)


def replicated(root):
    # Exercise real signed W1 requests and durable SQLite votes on two independent scopes.
    writers = [key(token_bytes(32)) for _ in range(2)]
    voters = [key(token_bytes(32)) for _ in range(3)]
    agent = key(token_bytes(32))
    def shard(name,prepared=(0,1,2)):
        plan = [token_bytes(32),public(agent),token_bytes(32),token_bytes(32),1]
        group = Group([scope(plan),name,list(map(public,voters)),list(map(public,writers))])
        for i in range(3):
            Witness(root/f'{name}-{i}',group.config,public(voters[i]),create=True)
        def call(i,raw):
            _,_,entries = group.inspect(raw)
            if entries is not None:
                replay(plan,entries)
            return group.process(root/f'{name}-{i}',voters[i],raw)
        def writer(i):
            return Coordinator(group,writers[i],root/f'{name}-{i}.cache',call,lambda h:replay(plan,h))
        def action(n):
            return message(agent,scope(plan),'consume',n,[[bytes([n])*32,1]])
        w = writer(0)
        assert w.recover(1,list(prepared))==0
        return w,writer,action,group
    limited,_,test_action,_ = shard('C',(0,1))
    rejects('stale',limited.propose,test_action(1),[1,2])
    assert limited.state=='FENCED'
    (a,aw,aa,ag),(b,bw,ba,bg) = shard('A'),shard('B')
    with ThreadPoolExecutor(max_workers=2) as pool:
        isolated = pool.submit(a.propose,aa(1),[0])
        live = pool.submit(b.propose,ba(1),[1,2])
        rejects('quorum',isolated.result)
        state,result = live.result()
        assert state.balance==0 and result==('DECIDED',(1,))
    assert a.state=='FENCED'
    # Minority acceptance is uncertain, not an abort. This quorum includes that voter.
    successor = aw(1)
    assert successor.recover(2,[0,2])==1
    state,result = successor.propose(aa(1),[0,2])
    assert state.balance==0 and result==('REPLAY',(1,))
    # A higher term on B fences the former leader even with a valid parent certificate.
    next_b = bw(1)
    assert next_b.recover(2,[0,1,2])==1
    rejects('stale',b.propose,ba(2),[1,2])
    assert b.state=='FENCED'
    state,result = next_b.propose(ba(2),[0,2])
    assert result==('DECIDED',(0,)) and state.balance==0
    for g,w in [(ag,successor),(bg,next_b)]:
        g.certificate(*decode(w.commit))
    return dict(sqlite_logs=9,domains=3,unprepared_C='STALE',isolated_A='FENCED',available_B='COMMITTED',
                recovered_A='REPLAY',former_B='STALE',second_B='REJECTED',spent=2,allocated=2)


def loadcase(label,arrivals,limit,cut=None):
    # 20 Hz. Fixed cost operations, one FIFO per domain. No implicit offloading.
    qs = [deque() for _ in arrivals(0)]
    delays = []
    offered = refused = peak = 0
    for tick in range(1200):
        for i,n in enumerate(arrivals(tick)):
            offered += n
            q = qs[i]
            admitted = min(n,limit-len(q))
            q.extend([tick]*admitted)
            refused += n-admitted
            cap = 0 if cut and i==0 and cut[0]<=tick<cut[1] else 40
            for _ in range(min(cap,len(q))):
                delays.append((tick-q.popleft())*50)
            peak = max(peak,len(q))
    delays.sort()
    pending = sum(map(len,qs))
    assert offered==refused+pending+len(delays)
    return dict(case=label,offered=offered,processed=len(delays),refused=refused,pending=pending,
                peak_single_queue=peak,p99_queue_ms=delays[ceil(.99*len(delays))-1],
                max_queue_ms=delays[-1],over_150ms=sum(v>150 for v in delays))


def run():
    with TemporaryDirectory() as tmp:
        replicated_result = replicated(Path(tmp))
    cases = [
        loadcase('balanced',lambda t:[30]*8,160),
        loadcase('hot',lambda t:[100]+[20]*7,160),
        loadcase('hot_deep_queue',lambda t:[100]+[20]*7,1600),
        loadcase('outage_2s',lambda t:[30]*8,160,(300,340)),
        loadcase('burst_1s',lambda t:[120 if 300<=t<320 else 30]+[30]*7,160)]
    assert cases[0]['refused']==0 and cases[1]['refused']>0
    assert cases[2]['p99_queue_ms']>cases[1]['p99_queue_ms']
    return dict(profile='interaction-study/1',scope='local signed W1 probes + deterministic reference models',
                conflict=conflicts(),combat=combat(),handoff=movement(),signed=replicated_result,
                parameters=dict(tick_ms=50,ticks=1200,domains=8,service_per_domain_tick=40,
                                queue_limits=[160,160,1600,160,160]),loads=cases)


if __name__=='__main__':
    if not __debug__:
        raise RuntimeError('requires assertions')
    result = run()
    print(json.dumps(result,indent=2))
    if len(sys.argv)==2:
        with Path(sys.argv[1]).open('x',encoding='utf8') as f:
            json.dump(result,f,indent=2)
