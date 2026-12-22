"""No coordinator state is available after an interrupted ballot."""
import json,sys,tempfile
from pathlib import Path
from time import perf_counter
from random import Random
sys.path.insert(0,str(Path(__file__).resolve().parents[2]))
from wrp_runtime.mesh import PROFILE,Seat,Ed25519PrivateKey,pub
from wrp_runtime.mesh_sdk import Client,intent,visible
from wrp_runtime.mesh_space import Grid,chunk


def trial(folder):
    keys=[Ed25519PrivateKey.generate() for _ in range(5)]
    owner=keys[0]
    plan=[PROFILE,'Cold',pub(owner),pub(keys[1]),list(map(pub,keys[2:])),{}]
    def start():
        return [Seat(folder/(str(i)+'.db'),k,plan).handle for i,k in enumerate(keys[2:])]
    peers=start()
    first=intent(plan,owner,'move',[0,0,0])
    for peer in peers[:2]:
        peer('vote',first)
    peers[2]('vote',intent(plan,owner,'move',[10,10,10]))
    peers=start()
    fresh=Client(plan)
    decided=fresh.recover(peers)
    assert decided==fresh.lookup(first)
    assert len(set(peer('head',None)[2] for peer in peers))==1
    req=intent(plan,owner,'move',[1,2,3])
    def drop(peer):
        def call(op,data):
            if op=='install':
                raise ConnectionError('disconnect')
            return peer(op,data)
        return call
    fresh.submit(req,[drop(peer) for peer in peers])
    replacement=Client(plan)
    replacement.recover(start())
    assert replacement.state==fresh.state and replacement.lookup(req)
    for i,peer in enumerate(peers):
        peer('vote',intent(plan,owner,'move',[i,i,i]))
    try:
        replacement.recover(peers)
    except ValueError as exc:
        assert str(exc)=='split vote'
    else:
        raise AssertionError('ambiguous votes')
    assert all(p('head',None)[1]==2 for p in peers)
    print('PASS recovered majority, all installs lost, divergent minority repaired, 3-way split halted')


def space():
    edits={(0,0):321}
    a=chunk('field',-1,0,0,edits)
    b=chunk('field',0,0,0,edits)
    assert [row[-1] for row in a]==[row[0] for row in b] and b[0][0]==321
    assert chunk('field',0,0,3,edits)==[row[::8] for row in b[::8]]
    rand=Random(27)
    grid=Grid()
    for i in range(100000):
        grid.update(i,[rand.randint(-8192,8192) for _ in range(3)])
    centers=[[0,0,0],[-1,256,768],[4096,-5000,-15]]
    grid.update(0,[0,0,0])
    grid.update(0,centers[2])
    counts=[]
    for point in centers:
        nearby,work=grid.nearby(point,512)
        assert visible({'cells':grid.positions},point,512)==nearby
        counts.append([len(nearby),work])
    print('PASS 100000 spatial entries, matching/candidate counts',counts,'and adjacent terrain/LOD')


if __name__=='__main__':
    if not __debug__:
        raise RuntimeError('requires assertions')
    with tempfile.TemporaryDirectory() as tmp:
        trial(Path(tmp))
    space()
