"""Independent writers, interrupted ballots and durable restart checks."""
from concurrent.futures import ThreadPoolExecutor
from threading import Barrier
from tempfile import TemporaryDirectory
from pathlib import Path
import json,sys
sys.path.insert(0,str(Path(__file__).resolve().parents[2]))
from wrp_runtime.mesh import Seat,PROFILE,SPLIT_PROFILE,genesis,action,certificate,pub,root,wire,Ed25519PrivateKey
from wrp_runtime.mesh_sdk import intent,Client


def refused(call,*args):
    try:
        call(*args)
    except ValueError:
        return
    raise AssertionError('must refuse')


def test(tmp):
    owner,restore,*keys=[Ed25519PrivateKey.generate() for _ in range(5)]
    plan=[PROFILE,'Field',pub(owner),pub(restore),list(map(pub,keys)),{}]
    nodes=[Seat(tmp/f'{i}.db',k,plan) for i,k in enumerate(keys)]
    peers=[n.handle for n in nodes]
    # Concurrent coordinators contact different first voters then lose their links.
    # Their edits compete for the same version. The spare must break the tie.
    barrier=Barrier(2,timeout=10)
    def attempt(i):
        packet=intent(plan,owner,'edit',['tower',0,root(i)])
        def first(op,data):
            reply=peers[i](op,data)
            barrier.wait()
            return reply
        def offline(*args):
            raise ConnectionError()
        refused(Client(plan).submit,packet,[first,offline])
        return packet
    with ThreadPoolExecutor(2) as pool:
        packets=list(pool.map(attempt,range(2)))
    winner,loser=sorted(packets,key=root)
    fresh=Client(plan)
    refused(fresh.recover,peers[:2])
    assert peers[2]('pending',None) is None
    assert fresh.recover(peers[::-1])==fresh.lookup(winner)
    assert fresh.lookup(loser) is None and fresh.state['versions']=={'tower':1}
    refused(fresh.submit,loser,peers)
    assert len({p('head',None)[2] for p in peers})==1
    # Split recovery is opt-in and requires one independent immutable ballot per seat.
    split_plan=[SPLIT_PROFILE,'Split',pub(owner),pub(restore),list(map(pub,keys)),{}]
    seats=[Seat(tmp/f's{i}.db',k,split_plan) for i,k in enumerate(keys)]
    split_peers=[seat.handle for seat in seats]
    ballots=[intent(split_plan,owner,'move',[i+1,20,30]) for i in range(3)]
    for peer,packet in zip(split_peers,ballots):
        peer('vote',packet)
    resolver=Client(split_plan)
    result=resolver.recover(split_peers[::-1])
    expected=min(ballots,key=lambda p:root(action(split_plan,genesis(split_plan),p)[1]))
    assert result[0][6]==root(expected) and resolver.lookup(expected)
    assert len({p('head',None)[2] for p in split_peers})==1
    # Reusing attestations against a modified decision must fail.
    bad=json.loads(wire(result))
    bad[0][7]=['move','forged']
    try:
        certificate(bad[0],bad[1],seats[0].plan[4])
    except ValueError:
        pass
    else:
        raise AssertionError('altered split decision accepted')
    # Legacy profile refuses the same split.
    legacy=[PROFILE,'Legacy',pub(owner),pub(restore),list(map(pub,keys)),{}]
    nodes2=[Seat(tmp/f'l{i}.db',k,legacy) for i,k in enumerate(keys)]
    for i,node in enumerate(nodes2):
        node.handle('vote',intent(legacy,owner,'move',[i+1,40,50]))
    refused(Client(legacy).recover,[node.handle for node in nodes2])
    # A round-trip to disk must recheck the signed decision and derived state.
    for i,node in enumerate(nodes):
        with node.db() as db:
            if i==0:
                state=json.loads(db.execute('SELECT data FROM seats').fetchone()[0])
                state['versions']['tower']=9
                db.execute('UPDATE seats SET data=?',(wire(state),))
            elif i==1:
                record=json.loads(db.execute('SELECT record FROM history').fetchone()[0])
                record[1][1].pop()
                db.execute('UPDATE history SET record=?',(wire(record),))
            else:
                db.execute('DELETE FROM decided')
        refused(Seat,node.path,keys[i],plan)


if __name__=='__main__':
    if not __debug__:
        raise RuntimeError('requires assertions')
    with TemporaryDirectory() as folder:
        test(Path(folder))
    print('PASS simultaneous writers, unavailable tie-breaker, 1+1+idle recovery, stale edit refused, 3 restart faults refused, opt-in all-three split certificate resolves without changing votes')
