"""Bootstrap two test seats via SSH, then run direct mTLS without a portal."""
from check_mesh import *
from zipfile import ZipFile,ZIP_DEFLATED
from io import BytesIO
from ssh_archive import connect,deploy
from wrp_runtime.mesh import wire,action,genesis,SPLIT_PROFILE,TRANSPORT_PROFILE
from wrp_runtime.mesh_transport import identity_pin
from time import monotonic
from concurrent.futures import ThreadPoolExecutor


def exercise_groups(plans,peers,owner,transport_pins=()):
    # Disjoint worlds can progress independently. Each exercise deliberately
    # omits one seat, then abandons the coordinator after a durable majority.
    def group_run(i):
        start=monotonic()
        plan=plans[i]
        client=Client(plan)
        group=peers[i]
        client.submit(intent(plan,owner,'move',[i,0,0]),group)
        offset=1
        if plan[0]==TRANSPORT_PROFILE:
            client.submit(intent(plan,owner,'transport',[sorted(transport_pins)]),group)
            assert all(seat('head',None)[1]==2 for seat in group)
            offset=2
        missing=i%3
        live=[seat for j,seat in enumerate(group) if j!=missing]
        client.submit(intent(plan,owner,'move',[i,offset,0]),live)
        assert group[missing]('head',None)[1]==offset
        if plan[0]==SPLIT_PROFILE:
            client.catch_up(group[missing])
            ballots=[intent(plan,owner,'move',[i,offset+1+j,0]) for j in range(3)]
            for voter,packet in zip(group,ballots):
                voter('vote',packet)
            pending=min(ballots,key=lambda packet:root(action(plan,client.state,packet)[1]))
        else:
            pending=intent(plan,owner,'move',[i,offset+1,0])
            for voter in live:
                voter('vote',pending)
        del client
        new=Client(plan,page_size=4 if plan[0]==SPLIT_PROFILE else 1)
        new.recover(group)
        assert new.lookup(pending)
        assert new.state['cells'][pub(owner)]==pending[0][7]
        assert new.submit(pending,group)==new.lookup(pending)
        heads=[seat('head',None) for seat in group]
        expected_height=offset+2
        assert len(set(h[0] for h in heads))==3
        assert all(h[1:3]==[expected_height,root(new.state)] for h in heads)
        return dict(world=plan[1],omitted=missing,height=expected_height,agreeing_seats=3,
                    digest=root(new.state),elapsed_ms=round(1000*(monotonic()-start),2))
    started=monotonic()
    with ThreadPoolExecutor(max_workers=12) as pool:
        results=list(pool.map(group_run,range(len(plans))))
    return dict(profile=plans[0][0],hosts=3,domains=12,logical_seats=36,
                transport='LAN IPv4 direct mutual TLS 1.3, 4 links per remote host',
                page_size=4 if plans[0][0]==SPLIT_PROFILE else 1,
                elapsed_s=round(monotonic()-started,3),groups=results,
                decisions=sum(row['height'] for row in results),
                fault=('three conflicting immutable votes resolved by one signed deterministic certificate'
                       if plans[0][0]==SPLIT_PROFILE else
                       'majority-controlled client certificate enrollment, followed by one omitted seat and coordinator recovery'
                       if plans[0][0]==TRANSPORT_PROFILE else
                       'one omitted seat per group and replacement coordinator after votes'))


def main():
    flags=sys.argv[6:]
    scale='--scale' in flags
    split='--split' in flags
    transport='--transport' in flags
    if any(x not in ('--scale','--split','--transport') for x in flags) or len(set(flags))!=len(flags):
        raise SystemExit('unknown or duplicate flag')
    if split and not scale:
        raise SystemExit('--split requires --scale')
    if transport and not scale:
        raise SystemExit('--transport requires --scale')
    if transport and split:
        raise SystemExit('choose one profile mode')
    count=12 if scale else 2
    if not __debug__ or len(sys.argv)!=6+len(flags):
        raise SystemExit('user@host pin user@host pin new-report.json [--scale] [--split|--transport]')
    report={}
    with ExitStack() as stack:
        tmp=Path(stack.enter_context(TemporaryDirectory()))
        owner,restore=key(),key()
        local_keys=[key() for _ in range(count)]
        keys=[list(map(pub,local_keys))]
        workers=[]
        transport_pins=[]
        for i in (1,3):
            t=connect(stack,*sys.argv[i:i+2])
            ip=t.getpeername()[0]
            tls=tmp/str(i)
            tls.mkdir()
            credentials(tls,protocol='wrp-mesh/1',keep_server_key=True,keep_client_key=True,self_signed=True)
            (tls/'ca.pem').unlink()
            transport_pins.append(identity_pin(tls/'reader.test.pem'))
            package=BytesIO()
            with ZipFile(package,'w',ZIP_DEFLATED) as z:
                for name in ['__init__','custody','mesh','mesh_transport']:
                    z.writestr('wrp_runtime/'+name+'.py',(ROOT/'conformance'/'python'/'wrp_runtime'/(name+'.py')).read_bytes())
                z.writestr('worker.py',(ROOT/'conformance/mesh_worker.py').read_bytes())
                for name in ('writer.test.pem','writer.test.key','reader.test.pem'):
                    z.writestr(name,(tls/name).read_bytes())
            _,folder=deploy(stack,t,package.getvalue(),standby=True)
            ch=stack.enter_context(t.open_session(timeout=10))
            ch.settimeout(30)
            ch.exec_command('cd '+folder+' && python3 -B worker.py '+ip+' '+str(count))
            def close(ch=ch):
                ch.shutdown_write()
                if ch.recv_exit_status()!=0:
                    raise RuntimeError(ch.makefile_stderr('rb').read(800))
            stack.callback(close)
            f=ch.makefile('rb')
            keys.append(json.loads(f.readline()))
            workers.append((ch,f,ip,tls))
        groups=[list(x) for x in zip(*keys)]
        plans=[[PROFILE,'Aurora',pub(owner),pub(restore),groups[0],{'Ocean':groups[1]}],
               [PROFILE,'Ocean',pub(owner),pub(restore),groups[1],{'Aurora':groups[0]}]]
        if scale:
            plans=[[(SPLIT_PROFILE if split else TRANSPORT_PROFILE if transport else PROFILE),'Region'+str(i),pub(owner),pub(restore),group,{}]
                   for i,group in enumerate(groups)]
        peers=[[Seat(tmp/(str(i)+'.db'),local_keys[i],plans[i]).handle] for i in range(count)]
        for ch,f,ip,tls in workers:
            ch.sendall(wire(dict(plans=plans,reader_key_pin=identity_pin(tls/'reader.test.pem')))+b'\n')
            port=int(f.readline())
            links=[]
            for _ in range(4 if scale else 1):
                link=Link(context(tls,False,[tls/'writer.test.pem']),(ip,port),identity_pin(tls/'writer.test.pem'))
                stack.callback(link.close)
                links.append(link)
            for i in range(count):
                peers[i].append(lambda op,data,i=i,link=links[i%len(links)]:link(op,[i,data]))
        if scale:
            report=exercise_groups(plans,peers,owner,transport_pins)
        else:
            start=monotonic()
            first,asset=scenario(plans[0],peers[0],owner,restore)
            print('PASS direct mTLS account, messages, delegated creation and seat catch-up',flush=True)
            worlds=[first,Client(plans[1])]
            def execute(i,op,*args):
                return worlds[i].submit(intent(plans[i],owner,op,list(args)),peers[i])
            request=execute(0,'lock',asset,0,'Ocean')
            reject(execute,1,'receive',[request[0],request[1][:1]],'accept')
            proof=execute(1,'receive',request,'accept')
            # Simulate replacing the client before relaying the foreign receipt.
            replacement=Client(plans[1])
            replacement.follow(peers[1][2])
            assert replacement.log[-1][1]==proof
            execute(0,'finish',replacement.log[-1][1])
            req=execute(1,'lock',asset,1,'Aurora')
            execute(1,'finish',execute(0,'receive',req,'accept'))
            steps=30
            timings=[]
            for n in range(steps):
                started=monotonic()
                execute(n%2,'move',n*100,10,-n)
                timings.append(round(1000*(monotonic()-started),2))
            report=dict(profile=PROFILE,transport='LAN IPv4 direct mutual TLS 1.3',hosts=3,domains=2,
                        elapsed_s=round(monotonic()-start,3),movement_ms=timings,heads=[])
            for i in range(2):
                heads=[x('head',None) for x in peers[i]]
                assert len(set(x[2] for x in heads))==1 and len(set(x[0] for x in heads))==3
                assert heads[0][2]==root(worlds[i].state)
                report['heads'].append(dict(world=plans[i][1],height=heads[0][1],root=heads[0][2],
                                          status=worlds[i].state['assets'][asset][1:]))
            assert report['heads'][0]['status']==[2,'active'] and report['heads'][1]['status']==[2,'sent']
    with Path(sys.argv[5]).open('x',encoding='utf8') as f:
        json.dump(report,f,indent=2)
    print('PASS',report.get('heads',report.get('decisions')),'cleanup complete')


if __name__=='__main__':
    main()
