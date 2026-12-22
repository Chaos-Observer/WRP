"""Measured, signed dual-path RPC over two loopbacks, plus deterministic policy cases."""
import asyncio
from contextlib import AsyncExitStack, closing
from pathlib import Path
import socket
from tempfile import TemporaryDirectory

import sys
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from check_quorum import verified, vote_input
from check_replicas import command
from election_node import Node
from ipv6_transport import tcp6
from path_policy import Preference, nearby, routes
from peer_recovery import identity, canonical


def policy():
    p=Preference()
    for _ in range(12):
        p.sample(50,45)
    assert p.switches==0
    for _ in range(8):
        p.sample(50,12)
        p.sample(50,None)
    assert p.switches==0
    for _ in range(6):
        p.sample(50,10)
    assert p.active=='primary'
    for _ in range(3):
        p.sample(50,10)
    assert p.active=='near'
    for _ in range(6):
        p.sample(20,50)
    assert p.active=='primary'
    p.sample(None,30)
    assert p.active=='near'
    p.sample(60,None)
    assert p.active=='primary'
    for value in ['127.0.0.1','localhost','224.0.0.1','::1','fe80::1','8.8.8.8','255.255.255.255']:
        try:
            nearby(value)
        except ValueError:
            continue
        raise AssertionError(value)
    assert nearby('fd00::1')=='fd00::1'
    assert nearby('10.0.0.1')=='10.0.0.1'
    try:
        routes({n:['::1',5000] for n in 'ABC'},None,True)
    except ValueError:
        pass
    else:
        raise AssertionError('duplicate endpoint')
    print('PASS: hysteresis, loss, failback, private address allowlist and duplicate routes')


async def run(root):
    members, primary, near, nodes, listeners = {},{},{},{},{}
    async with AsyncExitStack() as stack:
        for name in 'ABC':
            directory=root/name
            directory.mkdir()
            members[name]=identity(directory)[1]
            for label,addr,table in [('primary','::1',primary),('near','127.0.0.1',near)]:
                sock=tcp6() if label=='primary' else socket.socket(socket.AF_INET,socket.SOCK_STREAM)
                sock.bind((addr,0))
                sock.listen(10)
                table[name]=[addr,sock.getsockname()[1]]
                listeners[name,label]=sock
        for n in members:
            nodes[n]=stack.enter_context(closing(Node(root/n,n,members,primary,near)))
        for (n,label),sock in listeners.items():
            async def handle(reader,writer,member=n,path=label):
                await nodes[member].serve(reader,writer,path)
            await stack.enter_async_context(await asyncio.start_server(handle,sock=sock))
        a,b,c=nodes.values()
        await a.campaign()
        original=a.contact
        lost=[]
        async def fault(peer,req,path):
            result=await original(peer,req,path)
            if path=='primary' and req==['probe']:
                await asyncio.sleep(.035)
            if peer=='B' and req[0]=='accept' and path=='near' and not lost:
                # The vote is durable on B. Only its response is discarded.
                lost.append(result[2])
                raise ConnectionResetError('lost ACK')
            return result
        a.contact=fault
        for _ in range(7):
            await a.probe('B')
        assert a.preferences['B'].active=='near'
        c.blocked={'A'}
        req=command()
        first=await a.submit('write',req)
        assert first!='UNAVAILABLE' and len(lost)==1
        assert a.preferences['B'].active=='primary'
        slot,term,entry,proof=a.log[-1]
        assert entry==canonical(req) and lost[0] in proof
        assert len(proof)==2 and {n for n,_ in proof}=={'A','B'}
        assert not verified(a.keys,vote_input(a.config,slot,term,entry),lost*2)
        assert await a.submit('write',req)==first
        assert a.status()['events']==1 and b.status()['stock']==0
        # An endpoint claiming B actually terminates at C. It cannot answer for B.
        c.blocked=set()
        a.paths['B']['near']=a.paths['C']['near']
        assert await a.measure('B','near') is None
        a.paths['B']['near']=tuple(near['B'])
        await a.quorum('sync',term)
        assert len({n.status()['digest'] for n in nodes.values()})==1
        print('PASS: two signed TCP paths, lost ACK after durable vote, '
              'one vote per peer, one debit, wrong peer rejected, three matching views')


if __name__=='__main__':
    if not __debug__:
        raise SystemExit('enable assertions')
    policy()
    with TemporaryDirectory() as work:
        asyncio.run(run(Path(work)))
