"""Run 12 fixed witness groups on three machines. Two remote multiplexed workers."""
from concurrent.futures import ThreadPoolExecutor
from threading import Lock, Barrier
from time import perf_counter
from pathlib import Path
import json,sys,math
sys.path.insert(0,str(Path(__file__).resolve().parents[2]/"conformance"/"python"))
from wrp_runtime.cluster_live import (Remote,Room,CORE,cbor,decode,public,verify_room,
                                     connect,deploy,ZipFile,ZIP_DEFLATED,BytesIO,ExitStack)
from wrp_runtime.live_room import Refused


class Pipe:
    def __init__(self,stack,endpoint):
        transport,base=endpoint
        self.lock=Lock()
        self.ch=stack.enter_context(transport.open_session(timeout=10))
        self.ch.settimeout(60)
        self.ch.exec_command('cd '+base+' && PYTHONPATH=.:conformance python3 -B pilot_worker.py')
        self.file=self.ch.makefile('rb')
        self.keys=self.read()
        stack.callback(self.stop)

    def stop(self):
        self.ch.shutdown_write()
        if self.ch.recv_exit_status()!=0:
            raise RuntimeError('worker exit')

    def read(self):
        n=int.from_bytes(self.file.read(4),'big')
        if not 0<n<=65536:
            raise RuntimeError(self.ch.makefile_stderr('rb').read(1200))
        return decode(self.file.read(n))

    def rpc(self,slot,op,raw):
        with self.lock:
            data=cbor([slot,op,raw])
            self.ch.sendall(len(data).to_bytes(4,'big')+data)
            return self.read()


class Member(Remote):
    def __init__(self,pipe,slot,room):
        self.room=room
        self.replica=self
        self.calls=0
        self.pipe,self.slot=pipe,slot
        self.call('open',[room.plan,room.fields,public(room.keys[9])])

    def call(self,op,msg):
        self.calls+=1
        return self.pipe.rpc(self.slot,op,msg)


def simulate(slot,pipes,ready):
    r=Room(factory=lambda i,r:Member(pipes[i-1],slot,r),
           remote_public=[p.keys[slot] for p in pipes])
    def action(op,**kw):
        r.apply(dict(op=op,revision=r.revision,**kw))
    try:
        ready.wait(timeout=60)
        times=[]
        recover=[]
        for i in range(3):
            lag=(slot+i)%3
            action('toggle',node=lag)
            other=(lag+1)%3
            action('toggle',node=other)
            try:
                action('claim',actors=[0,1,2],item=i)
            except Refused as e:
                assert str(e)=='quorum' and r.scene.tick==i
            else:
                raise AssertionError('minority')
            action('toggle',node=other)
            action('claim',actors=[2,1,0],item=i)
            times.append(r.events[0]['ms'])
            action('toggle',node=lag)
            start=perf_counter()
            action('sync',node=lag)
            recover.append(round(1000*(perf_counter()-start)))
            assert all(n.replica.base==r.base for n in r.nodes)
        assert r.scene.items==(0,1,-1) and r.scene.budget==0
        state,digest=verify_room(r.export())
        assert state==r.scene and r.snapshot()['positions']==[6]*3
        return dict(group=slot,commit_ms=times,catchup_ms=recover,
                    rpc=[n.calls for n in r.nodes[1:]],digest=digest)
    finally:
        r.tmp.cleanup()


def run():
    if not __debug__ or len(sys.argv)!=6:
        raise SystemExit('user@host pin user@host pin report.json')
    bundle=BytesIO()
    with ZipFile(bundle,'w',ZIP_DEFLATED) as z:
        for name in ('wrp','conformance'):
            for f in (CORE/name).glob('*.py'):
                z.writestr(f.relative_to(CORE).as_posix(),f.read_bytes())
        z.writestr('pilot_worker.py',(CORE/'tools/lab/pilot_worker.py').read_bytes())
    with ExitStack() as stack:
        pipes=[Pipe(stack,deploy(stack,connect(stack,*sys.argv[i:i+2]),bundle.getvalue(),standby=True)) for i in (1,3)]
        assert len(set(k for pipe in pipes for k in pipe.keys))==24
        start=perf_counter()
        ready=Barrier(12)
        with ThreadPoolExecutor(12) as pool:
            rows=list(pool.map(lambda i:simulate(i,pipes,ready),range(12)))
        elapsed=round(perf_counter()-start,2)
    summary=dict(hosts=3,groups=12,logical_witnesses=36,verified_commits=36,minority_refusals=36,
                 verified_recoveries=36,elapsed_s=elapsed,ssh_calls=sum(sum(r['rpc']) for r in rows))
    for k in ['commit_ms','catchup_ms']:
        values=sorted(t for row in rows for t in row[k])
        summary[k]=dict(p50=values[17],p95=values[34],maximum=values[-1])
    with Path(sys.argv[-1]).open('x',encoding='utf8') as f:
        json.dump(dict(summary=summary,groups=rows),f,indent=2)
    print(json.dumps(summary))


if __name__=='__main__':
    run()
