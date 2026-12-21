"""Black-box failover with three independent processes. No vote routing by driver."""
from contextlib import ExitStack
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
from time import monotonic, sleep

from check_craft import OP
from check_replicas import command
from core_wire import NOW, unpack
from ssh_quorum import encode, decode

HERE = Path(__file__).resolve().parent


class Local:
    host = '::1'

    def __init__(self, folder, name):
        self.folder, self.name = folder, name
        folder.mkdir()
        self.proc = None

    def start(self, port=0):
        extra = [self.near,str(self.near_port)] if hasattr(self,'near') else []
        self.proc = subprocess.Popen([sys.executable,'-Bu',str(HERE/'election_node.py'),
                                      self.name,self.host,str(port),*extra], cwd=self.folder,
                                     stdin=subprocess.PIPE,stdout=subprocess.PIPE)
        return self.recv()

    def send(self, value):
        self.proc.stdin.write(encode(value))
        self.proc.stdin.flush()

    def recv(self):
        return decode(self.proc.stdout.readline())

    def close(self, crashed=False):
        if self.proc is None:
            return
        p, self.proc = self.proc, None
        try:
            if not crashed and p.poll() is None:
                p.stdin.write(encode(['stop',None]))
                p.stdin.flush()
            assert p.wait(timeout=6) == (79 if crashed else 0)
        finally:
            if p.poll() is None:
                p.kill()
                p.wait()
            p.stdin.close()
            p.stdout.close()


def ask(node, op='status', data=None):
    node.send([op,data])
    return node.recv()


def wait_until(check, label, timeout=16):
    start = monotonic()
    while monotonic()-start < timeout:
        result = check()
        if result:
            return result
        sleep(.1)
    raise AssertionError('timeout waiting for '+label)


def elect(nodes, minimum=0):
    def current():
        leaders = []
        for n in nodes:
            stat = ask(n)
            if stat['role']=='leader' and stat['term']>minimum:
                leaders.append(n)
        if len(leaders)==1 and ask(leaders[0],'read')!='UNAVAILABLE':
            return leaders[0]
    return wait_until(current,'one majority-confirmed leader')


def agree(nodes):
    def consistent():
        states = [ask(n) for n in nodes]
        if len({s['digest'] for s in states})==1:
            return states[0]
    return wait_until(consistent,'identical history and projection')


def scenario(nodes, adaptive=False):
    members, routes, near = {}, {}, {}
    for n in nodes:
        if adaptive:
            n.near_port=0
        pub, port, *extra = n.start()
        if adaptive:
            n.near_port,=extra
            near[n.name]=[n.near,n.near_port]
        members[n.name] = pub
        routes[n.name] = [n.host,port]
    init=[members,routes,near] if adaptive else [members,routes]
    for n in nodes:
        n.send(init)
        assert n.recv()=='ready'
    first = elect(nodes)
    term = ask(first)['term']
    print('Initial leader',first.name,term,flush=True)
    first.send(['crash',command()])
    first.close(crashed=True)
    remaining = [n for n in nodes if n!=first]
    second = elect(remaining,term)
    recovered = ask(second,'read')
    assert recovered['jobs']=={OP:'RESERVED'} and recovered['stock']==0
    receipt = ask(second,'write',command(msg='lost-receipt'))
    result = unpack(bytes.fromhex(receipt),'Receipt',NOW)[1]
    assert result['position']==1 and result['state']=='RESERVED'
    assert ask(second,'write',{'kind':'revoke'}) is None
    assert ask(second,'write',{'kind':'finish','op':OP})=='REVOKED'
    assert agree(remaining)['stock']==3
    pub, port, *extra = first.start(routes[first.name][1])
    if adaptive:
        assert extra==[first.near_port]
    assert pub==members[first.name] and port==routes[first.name][1]
    first.send(init)
    assert first.recv()=='ready'
    agree(nodes)
    print('Recovered original reservation, refunded after revocation, rejoined',first.name,flush=True)
    second=elect(nodes)
    term=ask(second)['term']
    others=[n for n in nodes if n!=second]
    assert ask(second,'block',[n.name for n in others])
    for n in others:
        assert ask(n,'block',[second.name])
    assert ask(second,'write',command('minority',epoch=2))=='UNAVAILABLE'
    assert ask(second,'read')=='UNAVAILABLE'
    leader=elect(others,term)
    assert leader is not second
    print('Majority elected',leader.name,'while',second.name,'isolated',flush=True)
    reply=ask(leader,'write',command('panel',epoch=2))
    assert unpack(bytes.fromhex(reply),'Receipt',NOW)[1]['state']=='RESERVED'
    finish={'kind':'finish','op':'panel'}
    assert ask(leader,'write',finish)=='COMPLETED'
    assert ask(leader,'write',finish)=='COMPLETED'
    assert agree(others)['panels']==[['panel']]
    for n in nodes:
        assert ask(n,'block',[])
    elect(nodes)
    state=agree(nodes)
    assert state['panels']==[['panel']] and state['stock']==0 and state['events']==4
    assert state['jobs']=={OP:'REVOKED','panel':'COMPLETED'}
    if adaptive:
        print('Selected paths and changes', {n.name:ask(n,'paths') for n in nodes})
    print('PASS: autonomous elections, crash before ACK, minority refusal, rejoin, 1 panel, 4 events')


if __name__=='__main__':
    if not __debug__:
        raise SystemExit('enable assertions')
    with TemporaryDirectory() as tmp, ExitStack() as stack:
        nodes=[Local(Path(tmp)/n,n) for n in 'ABC']
        for n in nodes:
            stack.callback(n.close)
        scenario(nodes)
