"""Whole-frame deadlines and recovery with an open TLS connection."""
from contextlib import ExitStack
from pathlib import Path
from tempfile import TemporaryDirectory
import sys
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from check_direct import exercise,check
from check_witness import rejects
from direct_node import receive
from wrp.liveness import HeartbeatWindow


def limits():
    now = [0]
    w = HeartbeatWindow(1,2,clock=lambda:now[0])
    now[0] = 1
    assert w.pulse(1,3)
    now[0] = 2
    for term,counter in [(1,3),(1,1),(2,4),(True,5),(1,False)]:
        assert not w.pulse(term,counter)
    assert w.remaining()==1
    now[0] = 3
    assert not w.pulse(1,4) and w.remaining()==0
    now[0] = 2
    rejects('clock',w.remaining)
    now[0] = 0
    class Slow:
        def settimeout(self,t):
            assert t==4-now[0]
        def recv(self,n):
            now[0] += 1
            return bytes([int(now[0]==4)])
    try:
        receive(Slow(),HeartbeatWindow(1,4,clock=lambda:now[0]))
    except TimeoutError as exc:
        assert str(exc)=='heartbeat'
    else:
        raise AssertionError('deadline extended')


if __name__=='__main__':
    if not __debug__:
        raise RuntimeError('requires assertions')
    limits()
    for fault in ['silent','partial']:
        with TemporaryDirectory() as tmp,ExitStack() as stack:
            root = Path(tmp)
            data = exercise(root,stack,fault=fault)
            times = {name:t for t,name,*_ in data['events']}
            # The pulse timestamp precedes arming by a few milliseconds on Windows.
            assert times['heartbeat-timeout']-times['pulse']>=1550
            assert ('same-session' in times)==(fault=='silent')
            assert times['no-quorum']<=times['fresh-signed-batch']<=times['stale-refused']
            check(data,root/'result.json')
