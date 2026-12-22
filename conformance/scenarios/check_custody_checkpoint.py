"""Verify the handover digest commits to in-flight locks and closed receipts."""
import sys
from pathlib import Path
from tempfile import TemporaryDirectory
from contextlib import closing
import sqlite3
sys.path.insert(0,str(Path(__file__).resolve().parents[2]))
from wrp_runtime.custody import Domain,digest,encode,pub
from wrp_runtime.custody_checkpoint import proposal,attest,confirm
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey


def rejects(fn,*args):
    try:
        fn(*args)
    except ValueError:
        return
    raise AssertionError('bad checkpoint accepted')


def check(tmp):
    keys={k:Ed25519PrivateKey.generate() for k in 'ABC'}
    pins={k:pub(v) for k,v in keys.items()}
    a,b,c=[Domain(tmp/(k+'.db'),k,keys[k],pins) for k in 'ABC']
    root=a.issue('resource','explorer',digest(['policy',1]))
    req=a.lock(root,'B',0,'12'*16)
    proof=b.decide(req,'accept')
    req2=b.lock(root,'C',1,'23'*16)
    snapshot=b.checkpoint()
    voters=[Ed25519PrivateKey.generate() for _ in range(4)]
    old=list(map(pub,voters[:3]))
    new=list(map(pub,voters[1:]))
    body=proposal(snapshot,7,old,new)
    frozen=[attest(k,'freeze',body,snapshot) for k in voters[:2]]
    # Host is quiescent throughout the copy, as required by the bounded test.
    with closing(sqlite3.connect(tmp/'B.db')) as src,closing(sqlite3.connect(tmp/'replica.db')) as dst:
        src.backup(dst)
    replica=Domain(tmp/'replica.db','B',keys['B'],pins)
    installed=[attest(k,'installed',body,replica.checkpoint()) for k in voters[2:]]
    envelope=encode([body,frozen,installed])
    assert confirm(envelope,proposal(replica.checkpoint(),7,old,new))==digest(snapshot)
    for table in ('inbox','outbox'):
        with closing(sqlite3.connect(tmp/'replica.db')) as db:
            db.execute('BEGIN IMMEDIATE')
            db.execute('DELETE FROM '+table)
            db.commit()
        rejects(attest,voters[3],'installed',body,replica.checkpoint())
        with closing(sqlite3.connect(tmp/'B.db')) as src,closing(sqlite3.connect(tmp/'replica.db')) as dst:
            src.backup(dst)
    rejects(confirm,encode([body,frozen[:1],installed]),body)
    rejects(confirm,encode([body,frozen,installed[:1]*2]),body)
    rejects(confirm,encode([body,frozen,frozen]),body)
    rejects(confirm,envelope,proposal(snapshot,8,old,new))
    assert replica.pending()==[req2] and replica.decide(req,'reject')==proof
    a.finish(req,proof)
    replica.finish(req2,c.decide(req2,'accept'))
    assert [x.state(root)[0] for x in (a,replica,c)]==['sent','sent','active']
    print('PASS frozen snapshot, predecessor and successor receipts, missing tables, stale epoch, resume')


if __name__=='__main__':
    if not __debug__:
        raise SystemExit('requires assertions')
    with TemporaryDirectory() as tmp:
        check(Path(tmp))
