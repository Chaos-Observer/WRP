"""Split certificate recovery, atomic pages and disposable client history."""
from pathlib import Path
from contextlib import closing
from tempfile import TemporaryDirectory
from itertools import permutations
from copy import deepcopy
import sys,json,sqlite3
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from wrp_runtime.mesh import (Seat,SPLIT_PROFILE,PROFILE,genesis,action,certificate,root,wire,pub,Ed25519PrivateKey)
from wrp_runtime.mesh_sdk import Client,CachedClient,intent


def refused(call,*args):
    try:
        call(*args)
    except (ValueError,sqlite3.DatabaseError):
        return
    raise AssertionError('expected refusal')


def split(folder):
    owner,recovery,*keys=[Ed25519PrivateKey.generate() for _ in range(5)]
    for case,order in enumerate(permutations(range(3))):
        plan=[SPLIT_PROFILE,'S'+str(case),pub(owner),pub(recovery),list(map(pub,keys)),{}]
        seats=[Seat(folder/f's{case}-{i}.db',key,plan) for i,key in enumerate(keys)]
        peers=[seat.handle for seat in seats]
        choices=[intent(plan,owner,'move',[i,case,7]) for i in range(3)]
        for peer,packet in zip(peers,choices):
            peer('vote',packet)
        fresh=Client(plan)
        refused(fresh.recover,peers[:2])
        assert fresh.log==[]
        votes=[peer('pending',None) for peer in peers]
        def no_install(peer):
            def call(op,data):
                if op=='install':
                    raise ConnectionError('dropped response')
                return peer(op,data)
            return call
        result=fresh.recover([no_install(peers[i]) for i in order])
        winner=min(choices,key=lambda packet:root(action(plan,genesis(plan),packet)[1]))
        assert fresh.lookup(winner)==result and result[1][0]=='split'
        assert [peer('pending',None) for peer in peers]==votes
        # Partial installation followed by complete coordinator loss.
        peers[0]('install',[winner,result])
        reset=Client(plan)
        reset.recover(peers[::-1])
        assert reset.state==fresh.state
        assert len({p('head',None)[2] for p in peers})==1
        reopened=[Seat(seat.path,key,plan).handle for seat,key in zip(seats,keys)]
        replay=Client(plan)
        replay.follow(reopened[1])
        assert replay.lookup(winner)==result
        # Structural and context failures must all be rejected.
        for mutation in range(5):
            bad=deepcopy(result)
            if mutation==0:
                bad[1][1].pop()
            elif mutation==1:
                bad[1][1][1]=bad[1][1][0]
            elif mutation==2:
                bad[0][4]+=1
            elif mutation==3:
                bad[0][-1]='0'*64
            else:
                bad[0][0]=PROFILE
            refused(certificate,bad[0],bad[1],plan[4])
        later=intent(plan,owner,'move',[9,9,9])
        reset.submit(later,peers)
        assert reset.state['height']==2
    print('PASS 6 ballot orders, missing seat stalls, lost installs, partial recovery, restart and 30 invalid certificates')


def pages(folder):
    owner,recovery,*keys=[Ed25519PrivateKey.generate() for _ in range(5)]
    plan=[SPLIT_PROFILE,'P',pub(owner),pub(recovery),list(map(pub,keys)),{}]
    seats=[Seat(folder/f'p{i}.db',key,plan) for i,key in enumerate(keys)]
    client=Client(plan,page_size=4)
    for i in range(11):
        client.submit(intent(plan,owner,'move',[i,1,2]),[s.handle for s in seats[:2]])
    # A valid first record followed by a broken second record is rolled back as a unit.
    target=seats[2]
    bad=deepcopy(client.log[:2])
    bad[1][1][0][-1]='0'*64
    refused(target.handle,'install_page',bad)
    assert target.handle('head',None)[1]==0
    with target.db() as db:
        assert db.execute('SELECT count(*) FROM decided').fetchone()[0]==0
    client.catch_up(target.handle)
    assert target.handle('head',None)[2]==root(client.state)
    for args in [[0,4,root(genesis(plan))],[1,65,root(genesis(plan))],[1,4,'0'*64]]:
        refused(target.handle,'page',args)
    path=folder/'client.db'
    cached=CachedClient(plan,path,page_size=4)
    count=0
    def disconnect(op,args):
        nonlocal count
        if op=='page':
            count+=1
            if count==2:
                raise ConnectionError('disconnect')
        return seats[0].handle(op,args)
    try:
        cached.follow(disconnect)
    except ConnectionError:
        pass
    else:
        raise AssertionError('expected disconnect')
    assert len(cached.log)==4
    cached=CachedClient(plan,path,page_size=4)
    cached.follow(target.handle)
    assert cached.state==client.state
    for record in client.log:
        assert cached.lookup(record[0])==record[1]
    refused(CachedClient,[SPLIT_PROFILE,'Wrong',pub(owner),pub(recovery),plan[4],{}],path)
    assert CachedClient(plan,path).state==client.state
    with closing(sqlite3.connect(path)) as db, db:
        row=json.loads(db.execute('SELECT record FROM mesh_cache WHERE n=2').fetchone()[0])
        row[1][0][-1]='0'*64
        db.execute('UPDATE mesh_cache SET record=? WHERE n=2',(wire(row),))
    refused(CachedClient,plan,path)
    print('PASS bounded pages, atomic rollback, resumed cache, matching deduplication, wrong plan and damaged cache refused')


if __name__=='__main__':
    if not __debug__:
        raise RuntimeError('requires assertions')
    with TemporaryDirectory() as tmp:
        split(Path(tmp))
        pages(Path(tmp))
