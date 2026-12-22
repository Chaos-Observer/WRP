"""Public interoperability vectors and independent durable-domain tests."""
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from tempfile import TemporaryDirectory
import sys,json,subprocess
from copy import deepcopy
ROOT=Path(__file__).resolve().parents[2]
sys.path.insert(0,str(ROOT))
from wrp_runtime.custody import Domain,digest,pub,decode,encode,replay,sign
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey


def refused(fn,*args):
    try:
        fn(*args)
    except ValueError:
        return
    raise AssertionError('expected rejection')


def run(tmp):
    # Deterministic public test keys only, never use these outside this fixture.
    keys={k:Ed25519PrivateKey.from_private_bytes(bytes([i])*32) for i,k in enumerate('ABC',11)}
    pins={k:pub(v) for k,v in keys.items()}
    def open_domain(k):
        return Domain(tmp/(k+'.db'),k,keys[k],pins)
    a,b,c=map(open_domain,'ABC')
    root=a.issue('iron','traveler',digest(['v1']))
    refused(a.issue,'iron','another',digest(['v1']))
    req=a.lock(root,'B',0,'01'*16)
    assert a.lock(root,'B',0,'01'*16)==req
    refused(a.lock,root,'C',0,'01'*16)
    refused(a.lock,root,'C',0,'02'*16)
    refused(c.decide,req,'accept')
    ack=b.decide(req,'accept')
    b=open_domain('B')
    assert b.decide(req,'reject')==ack
    assert a.pending()==[req]
    req2=b.lock(root,'C',1,'02'*16)
    ack2=c.decide(req2,'accept')
    refused(a.finish,req,ack2)
    b.finish(req2,ack2)
    req3=c.lock(root,'A',2,'03'*16)
    a=open_domain('A')
    ack3=a.decide(req3,'accept')
    c.finish(req3,ack3)
    assert a.pending()==[]
    a.finish(req,ack)
    assert b.decide(req,'accept')==ack
    assert a.state(root)==('active',3)
    assert b.state(root)==('sent',2)
    assert c.state(root)==('sent',3)
    req4=a.lock(root,'B',3,'04'*16)
    proof=b.decide(req4,'reject')
    assert a.state(root)==('locked',3)
    assert b.decide(req4,'accept')==proof
    a.finish(req4,proof)
    assert a.state(root)==('active',4)
    chain=decode(a.evidence(root))
    invalid={}
    for name,idx,value in [('wrong_previous',2,'0'*64),('same_target',4,'A'),('reused_nonce',6,'01'*16),
                            ('unknown_target',4,'D'),('wrong_config',7,'f'*64),('wrong_generation',5,9)]:
        test=deepcopy(chain)
        body=test[1][-1][0][0]
        body[idx]=value
        lock=sign(keys['A'],body)
        test[1][-1]=[lock,sign(keys['B'],['final','reject',digest(lock)])]
        invalid[name]=test
        refused(replay,pins,*test)
    for name,body in [('other_lock',['final','accept',digest(decode(req)[2])]),
                      ('unknown_result',['final','pending',digest(decode(req4)[2])])]:
        test=deepcopy(chain)
        test[1][-1][1]=sign(keys['B'],body)
        invalid[name]=test
        refused(replay,pins,*test)
    refused(decode,encode(chain)+b' ')
    req5=a.lock(root,'C',4,'05'*16)
    with ThreadPoolExecutor(2) as pool:
        replies=list(pool.map(lambda x:open_domain('C').decide(req5,x),('accept','reject')))
    assert replies[0]==replies[1]
    a.finish(req5,replies[0])
    assert sum(x.state(root)[0]=='active' for x in [a,b,c])==1
    return dict(pins=pins,chain=chain,invalid=invalid)


if __name__=='__main__':
    if not __debug__:
        raise SystemExit('requires assertions')
    with TemporaryDirectory() as tmp:
        vector=run(Path(tmp))
    path=ROOT/'specs/v0.6/custody-1.json'
    if sys.argv[1:]==['--create']:
        with path.open('x',encoding='ascii') as f:
            json.dump(vector,f,indent=2)
    assert json.loads(path.read_text('ascii'))==vector
    subprocess.run(['node',str(ROOT/'conformance/node/custody_audit.mjs'),str(path)],check=True)
    print('PASS four handoffs, restart, pending lock repair, duplicate, concurrency and eight signed negative vectors')
