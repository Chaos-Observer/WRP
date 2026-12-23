"""A -> B -> C -> A with independent local keys. No shared database."""
from contextlib import ExitStack
from io import BytesIO
from pathlib import Path
from tempfile import TemporaryDirectory
from zipfile import ZipFile,ZIP_DEFLATED
import json,sys,subprocess
ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT))
from custody_worker import call
from wrp_runtime.custody import encode,decode,digest,replay
from ssh_archive import connect,deploy,execute


def main():
    if not __debug__ or len(sys.argv)!=6:
        raise SystemExit('user@host pin user@host pin new-report.json')
    buffer=BytesIO()
    with ZipFile(buffer,'w',ZIP_DEFLATED) as z:
        for name in ['wrp_runtime/__init__.py','wrp_runtime/custody.py','conformance/custody_worker.py']:
            source = ROOT/'conformance'/'python'/name if name.startswith('wrp_runtime/') else ROOT/name
            z.writestr(name,source.read_bytes())
    with ExitStack() as stack:
        tmp=Path(stack.enter_context(TemporaryDirectory()))
        peers={k:deploy(stack,connect(stack,*sys.argv[i:i+2]),buffer.getvalue(),standby=True)
               for i,k in [(1,'B'),(3,'C')]}
        pins={}
        counts={'A':0,'B':0,'C':0}
        def rpc(name,op,*args):
            counts[name]+=1
            raw=encode([name,pins,op,args])
            if name=='A':
                return decode(call(tmp,raw))
            t,path=peers[name]
            return decode(execute(t,'cd '+path+' && PYTHONPATH=. python3 -B conformance/custody_worker.py',raw))
        pins.update({k:rpc(k,'init') for k in counts})
        assert len(set(pins.values()))==3
        asset=rpc('A','issue','mineral01','pilot',digest(['policy',1]))
        states=[]
        def sample(label,expected):
            views={k:rpc(k,'state',asset) for k in counts}
            assert [k for k,v in views.items() if v[0]=='active']==list(expected)
            states.append([label,views])
            print(label,views,flush=True)
        first=rpc('A','lock',asset,'B',0,'01'*16)
        ack=rpc('B','decide',first,'accept')
        assert ack==rpc('B','decide',first,'reject')
        sample('lost acknowledgement','B')
        for n,(a,b) in enumerate([('B','C'),('C','A')],1):
            lock=rpc(a,'lock',asset,b,n,str(n+1).zfill(2)*16)
            proof=rpc(b,'decide',lock,'accept')
            assert rpc(a,'finish',lock,proof)==b
            sample('received '+b,b)
        assert rpc('B','decide',first,'accept')==ack
        assert rpc('A','finish',first,ack)=='B'
        sample('late original reply','A')
        lock=rpc('A','lock',asset,'B',3,'04'*16)
        proof=rpc('B','decide',lock,'reject')
        assert rpc('B','decide',lock,'accept')==proof
        sample('rejected, awaiting proof','')
        assert rpc('A','finish',lock,proof)=='A'
        sample('restored','A')
        chain=rpc('A','evidence',asset)
        assert replay(pins,*chain)[0]=='A' and len(chain[1])==4
        report=dict(hosts=3,transport='lab SSH',calls=counts,states=states,pins=pins,chain=chain)
    with Path(sys.argv[5]).open('x',encoding='utf8') as out:
        json.dump(report,out,indent=2)
    print('PASS three stores, independent keys, four final decisions, cleanup',counts)


if __name__=='__main__':
    main()
