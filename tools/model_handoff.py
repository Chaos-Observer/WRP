"""Exhaust a one-transfer durable model and check an unsafe timeout variant."""
from collections import deque


def edges(state, unsafe=False):
    a,b=state
    yield 'restart or lost reply',state
    if a=='active':
        yield 'lock',('locked',b)
    if a=='locked':
        if b=='unknown':
            yield 'accept', (a,'accepted')
            yield 'cancel', (a,'rejected')
        elif b=='accepted':
            yield 'receive acceptance', ('sent',b)
        else:
            yield 'receive rejection', ('restored',b)
        if unsafe:
            yield 'timeout unlock', ('restored',b)
    if b!='unknown':
        yield 'duplicate or late competing request',state


def explore(unsafe=False):
    pending=deque([(('active','unknown'),[])])
    seen=set()
    while pending:
        state,path=pending.popleft()
        if state in seen:
            continue
        seen.add(state)
        a,b=state
        if a in ('active','restored') and b=='accepted':
            return seen,path
        if not unsafe:
            if a=='restored' and b!='rejected' or a=='sent' and b!='accepted':
                raise AssertionError(state)
        for step,nxt in edges(state,unsafe):
            pending.append((nxt,path+[step]))
    return seen,None


def main():
    seen,error=explore()
    if error or ('restored','rejected') not in seen or ('sent','accepted') not in seen:
        raise AssertionError((seen,error))
    finish={('sent','accepted'),('restored','rejected')}
    for _ in range(len(seen)):
        finish |= {s for s in seen if any(t in finish for _,t in edges(s))}
    if finish!=seen:
        raise AssertionError('unrecoverable state')
    _,bad=explore(True)
    if not bad:
        raise AssertionError('model did not detect unsafe variant')
    print('PASS',len(seen),'reachable states, single custody, terminal path from every state')
    print('Counterexample:', ' -> '.join(bad))


if __name__=='__main__':
    main()
