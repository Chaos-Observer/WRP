"""Bounded D02/D07/D08 interaction model. No keys or network implementation."""
from collections import deque
from typing import NamedTuple
import json


class State(NamedTuple):
    device:int=0
    grant:int=0
    member:int=0
    task:str='absent'
    budget:int=1
    outbox:bool=False
    effects:int=0
    message:int=-1
    received:int=0


def step(s):
    yield 'restart',s
    if not s.device:
        yield 'recover device',s._replace(device=1)
    if not s.grant:
        yield 'revoke delegation',s._replace(grant=1)
    if not s.member:
        yield 'leave community',s._replace(member=1)
    if s.task=='absent' and not (s.device or s.grant or s.member):
        yield 'queue authorized proposal',s._replace(task='queued')
    if s.task=='queued':
        if not (s.device or s.grant or s.member):
            yield 'commit once',s._replace(task='committed',budget=0,outbox=True)
        else:
            yield 'reject at commit',s._replace(task='denied')
    if s.outbox:
        yield 'idempotent delivery, ACK lost',s._replace(effects=1)
        if s.effects:
            yield 'confirm',s._replace(outbox=False)
    if s.effects and s.message==-1 and not s.member:
        yield 'queue private result',s._replace(message=s.member)
    if s.message==0:
        if s.member==s.message and not s.device:
            yield 'deliver once',s._replace(received=1)
        else:
            yield 'drop stale recipient',s._replace(message=-2)


def run():
    todo=deque([State()])
    seen=set()
    edges=0
    checks=set()
    while todo:
        s=todo.popleft()
        if s in seen:
            continue
        seen.add(s)
        for event,t in step(s):
            edges+=1
            if t.budget not in (0,1) or t.effects>1 or t.received>1:
                raise AssertionError('budget or duplicate')
            if t.task=='committed' and s.task!='committed' and (s.device or s.grant or s.member):
                raise AssertionError('stale commit')
            if s.task=='committed' and t.task!='committed':
                raise AssertionError('lost decision')
            if t.received>s.received and (s.member or s.device):
                raise AssertionError('stale delivery')
            if t.task=='denied' and t.budget==1:
                checks.add('denied before commit')
            if t.grant and t.task=='committed' and t.effects:
                checks.add('retained decision after revocation')
            if event=='drop stale recipient' and not s.received:
                checks.add('offline permission changed')
            if event=='idempotent delivery, ACK lost' and s.effects:
                checks.add('retried side effect')
            todo.append(t)
    if len(checks)!=4:
        raise AssertionError(checks)
    return dict(states=len(seen),edges=edges,covered=sorted(checks))


if __name__=='__main__':
    print(json.dumps(run(),indent=2))
