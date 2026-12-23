"""Local replicated write measurements. Never contact remote peers."""
from pathlib import Path
import sys,json,time,math,tempfile
sys.path.insert(0,str(Path(__file__).resolve().parents[2]/"conformance"/"python"))
from wrp_runtime.mesh import PROFILE,pub,Seat,root,Ed25519PrivateKey
from wrp_runtime.mesh_sdk import Client,intent,visible


def load(tmp,blocks,width):
    keys=[Ed25519PrivateKey.generate() for _ in range(5)]
    plan=[PROFILE,'Load',pub(keys[0]),pub(keys[1]),list(map(pub,keys[2:])),{}]
    peers=[Seat(tmp/(str(i)+'.db'),k,plan).handle for i,k in enumerate(keys[2:])]
    s=Client(plan)
    users=[keys[0]]
    for i in range(31):
        guest=Ed25519PrivateKey.generate()
        inv=intent(plan,keys[0],'invite',[pub(guest),1000])
        s.submit(inv,peers)
        s.submit(intent(plan,guest,'join',[inv[0][5],pub(Ed25519PrivateKey.generate())]),peers)
        users.append(guest)
    rows=[]
    start=time.monotonic()
    for block in range(blocks):
        times=[]
        for i in range(width):
            n=block*width+i
            t=time.monotonic()
            s.submit(intent(plan,users[n%32],'move',[(n%32)*100,n,-n]),peers)
            times.append((time.monotonic()-t)*1000)
        assert len(set(peer('head',None)[2] for peer in peers))==1
        assert len(visible(s.state,[0,n,-n],500))==5
        times.sort()
        rows.append(dict(height=s.state['height'],p50=round(times[(width-1)//2],2),
                         p95=round(times[math.ceil(width*.95)-1],2),
                         maximum=round(times[-1],2),bytes=sum(f.stat().st_size for f in tmp.glob('*.db'))))
        print(rows[-1],flush=True)
    return dict(users=32,local_seats=3,sequential_commands=blocks*width,seconds=round(time.monotonic()-start,2),blocks=rows)


if __name__=='__main__':
    if not __debug__:
        raise RuntimeError('requires assertions')
    with tempfile.TemporaryDirectory() as tmp:
        result=load(Path(tmp),10,64)
    with Path(sys.argv[1]).open('x',encoding='utf8') as out:
        json.dump(result,out,indent=2)
