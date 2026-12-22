"""Long-prefix catch-up, interrupted pages, cache recovery and partial rollback."""
import asyncio
from contextlib import AsyncExitStack, closing
from copy import deepcopy
from pathlib import Path
import shutil
from tempfile import TemporaryDirectory

import sys
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from check_quorum import vote_input
from check_replicas import command
from craft_domain import connect
from election_node import LostMajority, Node
from history_sync import MAX_ENTRY, MAX_PAGE, MAX_RECORDS
from ipv6_transport import tcp6
from peer_recovery import identity, canonical
from ssh_quorum import LIMIT, encode


def rejected(fn, *args):
    try:
        fn(*args)
    except ValueError:
        return
    raise AssertionError('unsafe history accepted')


def rollback_test(root, keys, routes):
    # Simulate the journal volume being restored while the witness survives.
    folder=root/'rollback'
    folder.mkdir()
    shutil.copyfile(root/'A'/'peer.key',folder/'peer.key')
    def reopen():
        return Node(folder,'A',keys,routes)
    with closing(reopen()) as node:
        node.respond('A',['prepare',3,None])
        assert node.respond('A',['accept',3,[node.chain.cursor(),1,canonical(command())]])[1]=='ok'
    with closing(connect(folder/'peer.db')) as db:
        db.execute('UPDATE domain_term SET floor=0')
    rejected(reopen)
    with closing(connect(folder/'peer.db')) as db:
        db.execute('UPDATE domain_term SET floor=3')
        db.execute('DELETE FROM votes')
    rejected(reopen)


async def run(root):
    keys,routes,sockets={}, {}, {}
    async with AsyncExitStack() as stack:
        for name in 'ABC':
            (root/name).mkdir()
            keys[name]=identity(root/name)[1]
            sock=tcp6()
            sock.bind(('::1',0))
            sock.listen(12)
            routes[name]=['::1',sock.getsockname()[1]]
            sockets[name]=sock

        rollback_test(root,keys,routes)

        def open_node(name):
            node=Node(root/name,name,keys,routes)
            stack.callback(node.close)
            return node

        a,b,c=[open_node(name) for name in 'ABC']
        # A long run of the same properly signed intent (e.g. lost replies)
        # creates many consensus entries but only one accepted reservation.
        entry=canonical(command('panel',msg='m'*128))
        a.advance(3)
        size=0
        while size < LIMIT+MAX_PAGE or len(a.log)%32!=0:
            slot=len(a.log)+1
            data=vote_input(a.config,slot,3,entry)
            packet=[slot,3,entry,[[n.name,n.key.sign(data)] for n in (a,b)]]
            a.install(a.chain.single(packet))
            size+=len(encode(packet))
        prefix=len(a.log)
        assert len(encode(a.log))>LIMIT and a.status()['events']==1
        data=vote_input(a.config,prefix+1,3,canonical(dict(kind='finish',op='panel')))
        packet=[prefix+1,3,canonical(dict(kind='finish',op='panel')),
                [[n.name,n.key.sign(data)] for n in (a,b)]]
        a.install(a.chain.single(packet))
        expected=a.status()['digest']
        assert a.status()['panels']==[['panel']]
        initial=a.chain.segment(a.log,0)
        assert len(initial[1])==MAX_RECORDS
        broken=deepcopy(initial)
        broken[1][-1][2]+=' '
        rejected(c.install,broken)
        rejected(c.install,a.chain.segment(a.log,1))
        broken=deepcopy(initial)
        broken[2][1]=bytes(32)
        rejected(c.install,broken)
        assert not c.log
        c.install(initial)
        c.install(initial)
        assert len(c.log)==MAX_RECORDS
        c.close()
        c=open_node('C')
        assert len(c.log)==MAX_RECORDS
        a.close()
        a=open_node('A')
        assert a.restored==prefix and a.status()['digest']==expected
        assert a.status()['events']==2
        # A broken local projection cache must fall back to the signed journal.
        a.db.execute("UPDATE cache SET signature=zeroblob(64)")
        a.close()
        a=open_node('A')
        assert a.restored==0 and a.status()['digest']==expected
        for node in (a,b,c):
            await stack.enter_async_context(await asyncio.start_server(
                node.serve,sock=sockets[node.name],limit=LIMIT))

        # B has no prefix. Its election must fetch proved pages from A.
        transfer=[]
        contact=b.contact
        async def counted(peer,req,path):
            result=await contact(peer,req,path)
            if req[0]=='fetch':
                transfer.append(len(encode(result[2])))
            return result
        b.contact=counted
        await b.campaign()
        assert len(transfer)>1 and max(transfer)<=MAX_PAGE
        assert len(b.log)==prefix+2 and b.status()['panels']==[['panel']]
        # Lose the replies *after* both followers handled a sync. C's page
        # advances on disk, but the leader must refuse the missing quorum.
        dropped=set()
        async def lose_sync(peer,req,path):
            reply=await counted(peer,req,path)
            if req[0]=='sync':
                assert reply[:2]==[b.term,'ok']
                dropped.add(peer)
                raise asyncio.TimeoutError
            return reply
        before=(b.term,b.chain.cursor(),dict(b.acked))
        old_height=len(c.log)
        b.contact=lose_sync
        try:
            await b.quorum('sync',b.term)
        except LostMajority:
            pass
        else:
            raise AssertionError('acknowledged an unconfirmed quorum')
        finally:
            b.contact=counted
        assert dropped=={'A','C'} and before==(b.term,b.chain.cursor(),b.acked)
        assert len(c.log)==old_height+MAX_RECORDS
        # Re-sending the installed page only reconciles the cursor. It must not
        # double-apply the page or count the lagging peer as a read witness.
        assert len(await b.quorum('sync',b.term))==2
        assert b.acked['C']==len(c.log)==old_height+MAX_RECORDS
        print('PASS: dropped both sync replies, quorum refused, duplicate page reconciled once')
        # The lagging member may only acknowledge a read once it reaches the tip.
        for _ in range(prefix//MAX_RECORDS+4):
            await b.quorum('sync',b.term)
            if len(c.log)==len(b.log):
                break
        assert len({n.status()['digest'] for n in (a,b,c)})==1
        empty=b.chain.segment(b.log,len(b.log))
        heartbeat=len(b.envelope('C',[bytes(16),bytes(16)],['sync',b.term,empty],'request'))
        assert not empty[1] and heartbeat<1024
        assert len(encode(b.report()))<1024
        assert await b.submit('write',{'kind':'send','hex':'0'*MAX_ENTRY})=='OVER_LIMIT'
        assert (await b.submit('read',None))['events']==2
        print(f'PASS: fixture {prefix+1} entries / {len(encode(a.log[:-1]))} bytes; '
              f'{len(transfer)} TCP fetch pages, largest {max(transfer)} bytes; '
              f'idle signed sync request {heartbeat} bytes; cached prefix {prefix}')
        print('PASS: projection rebuild, interrupted resume, duplicate page, missing prefix, '
              'tampered certificate, wrong page root, lost vote and stale term')
    # A shorter log can consist entirely of genuine certificates.
    with closing(connect(root/'C'/'peer.db')) as db:
        db.execute('DELETE FROM decisions WHERE slot>?',(MAX_RECORDS,))
    rejected(Node,root/'C','C',keys,routes)
    print('PASS: shorter certified journal rejected against independent local watermark')


if __name__=='__main__':
    if not __debug__:
        raise SystemExit('enable assertions')
    with TemporaryDirectory() as work:
        asyncio.run(run(Path(work)))
