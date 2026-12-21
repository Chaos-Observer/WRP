"""Finite custody model. No database, clock, signatures or transport assumptions beyond the stated abstraction."""
from collections import deque, Counter
from typing import NamedTuple
import json


class State(NamedTuple):
    owner: int              # last settled custodian
    generation: int
    epochs: tuple
    pending: tuple = ()     # source, destination, generation, source epoch, destination epoch
    decision: str = ''
    active: tuple = (0,)
    closed: tuple = ()      # durable receipts in chronological order


def actions(s, bound, bug):
    yield 'restart', s
    for domain, epoch in enumerate(s.epochs):
        if epoch==0:
            epochs=list(s.epochs)
            epochs[domain]=1
            rotated = s._replace(epochs=tuple(epochs))
            if bug=='forget' and s.pending and s.decision=='yes' and domain==s.pending[1]:
                yield 'rotate target and lose acceptance', rotated._replace(decision='no')
            else:
                yield 'rotate '+str(domain),rotated
    if not s.pending and s.generation < bound:
        for b in range(3):
            if b==s.owner:
                continue
            tx=(s.owner,b,s.generation,s.epochs[s.owner],s.epochs[b])
            yield 'lock '+str(s.owner)+'>'+str(b),s._replace(pending=tx,active=())
    if s.pending:
        a,b,g,ea,eb=s.pending
        if not s.decision:
            yield 'accept',s._replace(decision='yes',active=(b,))
            yield 'cancel wins',s._replace(decision='no')
        else:
            yield 'late competing decision refused',s
            accepted=s.decision=='yes'
            yield 'finish',s._replace(owner=b if accepted else a,generation=g+1,pending=(),decision='',
                active=s.active if accepted else s.active+(a,),closed=s.closed+((s.pending,s.decision),))
            yield 'lost receipt',s
        if bug=='timeout':
            yield 'unlock on timeout',s._replace(active=s.active+(a,),pending=(),decision='')
    for tx,decision in s.closed:
        if decision=='yes' and tx[1]!=s.owner and not s.pending:
            if bug=='replay':
                yield 'reactivate old accepted receipt',s._replace(active=s.active+(tx[1],))
            else:
                yield 'old receipt returns history only',s


def explore(bound=3, bug=''):
    initial=State(0,0,(0,0,0))
    todo=deque([(initial,())])
    seen=set()
    finish=set()
    previous={}
    count=Counter()
    while todo:
        s,path=todo.popleft()
        if s in seen:
            continue
        seen.add(s)
        if len(s.active)>1:
            return dict(violation=list(path))
        if not bug:
            expected=(s.owner,) if not s.pending else (s.pending[1],) if s.decision=='yes' else ()
            if s.active!=expected or s.generation!=len(s.closed):
                raise AssertionError(path)
        if not s.pending:
            finish.add(s)
        for event,t in actions(s,bound,bug):
            count[event.split(' ')[0]]+=1
            if t!=s and s.pending and event in ('accept','cancel wins','finish'):
                previous.setdefault(t,set()).add(s)
            if t not in seen:
                todo.append((t,path+(event,)))
    # Existential progress only, assuming reachable peers and eventual delivery.
    queue=deque(finish)
    while queue:
        t=queue.popleft()
        for s in previous.get(t,()):
            if s not in finish:
                finish.add(s)
                queue.append(s)
    if seen!=finish:
        raise AssertionError('no settlement path')
    loops=sum(1 for s in seen if not s.pending and s.generation==3 and s.owner==0
              and len({t[0] for t,_ in s.closed})==3 and all(d=='yes' for _,d in s.closed))
    if not bug and not loops:
        raise AssertionError('three-domain return missing')
    return dict(states=len(seen),edges=sum(count.values()),return_states=loops,
                settlement_reachable=len(finish),events=dict(count))


if __name__=='__main__':
    report={'domains':3,'transfer_bound':3,'rotations_per_domain':1,'model':explore()}
    if 'violation' in report['model']:
        raise AssertionError(report)
    for bug in ['timeout','forget','replay']:
        result=explore(bug=bug)
        if 'violation' not in result:
            raise AssertionError(bug)
        report[bug]=result['violation']
    print(json.dumps(report,indent=2))
