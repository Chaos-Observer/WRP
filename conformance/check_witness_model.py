"""Bounded W1 safety model: three crash-only witnesses, four terms, one append per term."""
from itertools import combinations

MEMBERS = (0,1,2)


def subsets(members, minimum):
    for n in range(minimum,len(members)+1):
        yield from combinations(members,n)


def simulate(terms=4, *, wrong_order=False):
    # A term number is also its unique symbolic operation. Histories represent exact prefixes.
    empty = (0,())
    states = {((empty,empty,empty),())}
    transitions = 0
    for term in range(1,terms+1):
        later = set()
        for voters,chosen in states:
            for prepared in subsets(MEMBERS,2):
                options = [voters[i] for i in prepared]
                if wrong_order:
                    _,base = min(options,key=lambda r:(r[0],len(r[1])))
                else:
                    _,base = max(options,key=lambda r:(r[0],len(r[1])))
                if base[:len(chosen)] != chosen:
                    raise AssertionError('committed prefix lost')
                for adopted in subsets(prepared,0):
                    # Stop after any partial adoption. A minority cannot authorize an append.
                    accepted = tuple((term,base) if i in adopted else voters[i] for i in MEMBERS)
                    tail = base+(term,)
                    candidates = subsets(adopted,0) if len(adopted)>=2 else [()]
                    for received in candidates:
                        new = tuple((term,tail) if i in received else accepted[i] for i in MEMBERS)
                        confirmed = tail if len(received)>=2 else base if len(adopted)>=2 else chosen
                        if confirmed[:len(chosen)] != chosen:
                            raise AssertionError('committed prefix lost')
                        later.add((new,confirmed))
                        transitions += 1
        states = later
    return len(states),transitions


if __name__=='__main__':
    result = simulate()
    try:
        simulate(2,wrong_order=True)
    except AssertionError as exc:
        assert str(exc)=='committed prefix lost'
    else:
        raise AssertionError('negative control not detected')
    print('PASS: W1 four terms, %d final states, %d transitions, incorrect adoption detected'%result)
