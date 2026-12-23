"""Generate signed synthetic history and measure verified paged replay after disconnect."""
from pathlib import Path
from tempfile import TemporaryDirectory
from time import perf_counter
import sys,json
sys.path.insert(0,str(Path(__file__).resolve().parents[2]/"conformance"/"python"))
from wrp_runtime.mesh import SPLIT_PROFILE,Ed25519PrivateKey,pub,root,wire,sign,action,genesis,PAGE_BYTES
from wrp_runtime.mesh_sdk import CachedClient,intent


def trial(tmp,count):
    owner,restore,*keys=[Ed25519PrivateKey.generate() for _ in range(5)]
    plan=[SPLIT_PROFILE,'Archive',pub(owner),pub(restore),list(map(pub,keys)),{}]
    state=genesis(plan)
    records=[]
    for i in range(count):
        packet=intent(plan,owner,'move',[i,0,1])
        state,body=action(plan,state,packet)
        votes=[[pub(k),sign(k,['vote',plan[0],root(body)])] for k in keys[:2]]
        records.append([packet,[body,votes]])
    requests=[]
    def source(op,args):
        if op=='head':
            return [plan[4][0],count,root(state),0]
        assert op=='page'
        start,n,parent=args
        assert records[start-1][1][0][5]==parent
        requests.append(start)
        page=records[start-1:start-1+n]
        while len(wire(page))>PAGE_BYTES:
            page.pop()
        return page

    def interrupted(op,args):
        if op=='page' and args[0]>count//2:
            raise ConnectionError('injected disconnect')
        return source(op,args)
    path=tmp/'cache.db'
    start=perf_counter()
    first=CachedClient(plan,path)
    try:
        first.follow(interrupted)
    except ConnectionError:
        pass
    else:
        raise AssertionError('expected disconnect')
    prefix=len(first.log)
    del first
    second=CachedClient(plan,path)
    assert len(second.log)==prefix
    resume_index=len(requests)
    second.follow(source)
    assert requests[resume_index]==prefix+1 and second.state==state
    assert second.lookup(records[0][0])==records[0][1]
    assert second.lookup(records[-1][0])==records[-1][1]
    assert len(set(requests))==len(requests)
    return dict(profile=plan[0],source='in-memory signed decisions, local SQLite reader',
                records=count,interrupted_after=prefix,resumed_at=requests[resume_index],
                page_requests=len(requests),duplicate_page_requests=0,
                elapsed_replay_s=round(perf_counter()-start,3),cache_bytes=path.stat().st_size,
                final_digest=root(state))


if __name__=='__main__':
    if not __debug__ or len(sys.argv)!=2:
        raise SystemExit('mesh_history.py new-result.json')
    with TemporaryDirectory() as tmp:
        result=trial(Path(tmp),10001)
    with Path(sys.argv[1]).open('x',encoding='utf8') as out:
        json.dump(result,out,indent=2)
    print('PASS',result)
