"""Experimental ordered scope replay. Exhaustive small model with a full-history oracle."""
from collections import Counter, deque
from dataclasses import dataclass, replace
from itertools import product
import json

LIMIT = 2
INITIAL = 3


@dataclass(frozen=True)
class Stream:
    floor: int = 0
    # Each retained record holds amount, original terminal status and outstanding effect.
    tail: tuple = ()


@dataclass(frozen=True)
class State:
    balance: int = INITIAL
    streams: tuple = (Stream(),Stream())

    def update(self,actor,stream,debit=0):
        streams = list(self.streams)
        streams[actor] = stream
        return State(self.balance-debit,tuple(streams))


def submit(state,actor,seq,amount,access):
    """Assume authenticated stable scope, positive sequence, verified digest and atomic commit."""
    if access=='none':
        return 'DENIED',state
    stream = state.streams[actor]
    offset = seq-stream.floor-1
    if offset<0:
        return 'HISTORY_REQUIRED',state
    if offset<len(stream.tail):
        prior,status,_ = stream.tail[offset]
        return (status if prior==amount else 'ID_CONFLICT'),state
    if access!='write':
        return 'DENIED',state
    if offset!=len(stream.tail):
        return 'GAP',state
    if len(stream.tail)==LIMIT:
        return 'BUSY',state
    ok = state.balance>=amount
    status = 'COMMITTED' if ok else 'REJECTED'
    record = (amount,status,ok)
    new = replace(stream,tail=stream.tail+(record,))
    return status,state.update(actor,new,amount if ok else 0)


def acknowledge(state,actor,seq):
    """Local host already verified effect identity and final delivery."""
    stream = state.streams[actor]
    offset = seq-stream.floor-1
    if not 0<=offset<len(stream.tail):
        return state
    tail = list(stream.tail)
    amount,status,_ = tail[offset]
    tail[offset] = (amount,status,False)
    return state.update(actor,replace(stream,tail=tuple(tail)))


def compact(state,actor,through):
    stream = state.streams[actor]
    count = through-stream.floor
    if count<=0 or count>len(stream.tail) or any(row[2] for row in stream.tail[:count]):
        return state
    return state.update(actor,Stream(through,stream.tail[count:]))


def verify():
    # The oracle never discards decisions. The implementation cannot see this data.
    initial = (State(),((),()))
    seen = {initial}
    todo = deque([initial])
    results = Counter()
    transitions = 0
    while todo:
        state,full = todo.popleft()
        total = sum(n for rows in full for n,s in rows if s=='COMMITTED')
        assert state.balance==INITIAL-total and state.balance>=0
        for actor,stream in enumerate(state.streams):
            prior = full[actor]
            assert stream.floor+len(stream.tail)==len(prior)
            assert tuple(r[:2] for r in stream.tail)==prior[stream.floor:]
            assert 0<=stream.floor<=len(prior) and len(stream.tail)<=LIMIT
            def enqueue(nxt,oracle):
                nonlocal transitions
                transitions += 1
                pair = nxt,oracle
                if pair not in seen:
                    todo.append(pair)
                    seen.add(pair)
            for seq,amount,access in product(range(1,4),(1,2),('none','read','write')):
                result,nxt = submit(state,actor,seq,amount,access)
                results[result] += 1
                oracle = full
                if access=='none':
                    expected = 'DENIED'
                elif seq<=stream.floor:
                    expected = 'HISTORY_REQUIRED'
                elif seq<=len(prior):
                    old,status = prior[seq-1]
                    expected = status if old==amount else 'ID_CONFLICT'
                elif access!='write':
                    expected = 'DENIED'
                elif seq>len(prior)+1:
                    expected = 'GAP'
                elif len(prior)-stream.floor>=LIMIT:
                    expected = 'BUSY'
                else:
                    expected = 'REJECTED' if amount>INITIAL-total else 'COMMITTED'
                    oracle = list(full)
                    oracle[actor] = prior+((amount,expected),)
                    oracle = tuple(oracle)
                assert expected==result
                if oracle==full:
                    assert nxt==state
                else:
                    assert nxt.streams[actor].tail[-1][2]==(expected=='COMMITTED')
                enqueue(nxt,oracle)
            for seq in range(1,5):
                advanced = compact(state,actor,seq)
                allowed = (stream.floor<seq<=len(prior) and
                           not any(p for i,(_,_,p) in enumerate(stream.tail,stream.floor+1) if i<=seq))
                assert (advanced!=state)==allowed
                assert advanced.streams[actor].floor==(seq if allowed else stream.floor)
                assert advanced.streams[actor].tail==stream.tail[advanced.streams[actor].floor-stream.floor:]
                assert compact(advanced,actor,seq)==advanced
                enqueue(advanced,full)
                ack = acknowledge(state,actor,seq)
                assert acknowledge(ack,actor,seq)==ack
                for index,row in enumerate(stream.tail,stream.floor+1):
                    assert ack.streams[actor].tail[index-stream.floor-1][2]==(row[2] and seq!=index)
                enqueue(ack,full)
    assert set(results)=={'DENIED','COMMITTED','REJECTED','GAP','BUSY','ID_CONFLICT','HISTORY_REQUIRED'}
    return dict(states=len(seen),transitions=transitions,replies=dict(sorted(results.items())))


def counterexample():
    _,s = submit(State(),0,1,1,'write')
    folded = compact(acknowledge(s,0,1),0,1)
    assert submit(folded,0,1,1,'write')==('HISTORY_REQUIRED',folded)
    # Negative control: losing the floor while retaining the balance permits a double debit.
    broken = folded.update(0,Stream())
    status,repeated = submit(broken,0,1,1,'write')
    assert status=='COMMITTED' and repeated.balance==INITIAL-2
    return dict(correct_balance=folded.balance,missing_floor_balance=repeated.balance)


if __name__=='__main__':
    if not __debug__:
        raise RuntimeError('requires assertions')
    print(json.dumps(dict(**verify(),negative_control=counterexample()),indent=2))
