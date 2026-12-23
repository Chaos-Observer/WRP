"""Multi-writer displacement, exact request recovery and durable refusal paths."""
from pathlib import Path
from tempfile import TemporaryDirectory
import json,os,sqlite3,subprocess,sys
from contextlib import closing
ROOT=Path(__file__).resolve().parents[1]/'python'
sys.path.insert(0,str(ROOT))
from wrp_runtime.mesh import PROFILE,SPLIT_PROFILE,TRANSPORT_PROFILE,pub,root,wire
from wrp_runtime.mesh_sdk import Client,intent
from wrp_runtime.mesh_journal import JournalClient
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from check_mesh_journal import fixture,opened,invocation,reject


def park(c,packet,peers,phase='prepared'):
    def stop(at):
        if at==phase: raise RuntimeError('test interruption')
    c.fault=stop
    try: c.submit(packet,peers[:3])
    except RuntimeError: pass
    else: raise AssertionError('interruption missed')
    c.fault=lambda _:None


def snapshot(c):
    with closing(sqlite3.connect(c.path)) as db:
        return [db.execute('SELECT * FROM '+table+' ORDER BY 1').fetchall()
                for table in ('journal_meta','journal_history','journal_work')]


def readonly(peer):
    def call(op,data):
        assert op in ('head','get','page'),op
        return peer(op,data)
    return call


def displaced(folder,profile):
    plan,keys,seats,peers=fixture(folder,profile)
    other=Client(plan)
    other.submit(intent(plan,keys[0],'move',[1,0,0]),[p for _,p in peers[:3]])
    c=JournalClient(plan,folder/'journal.db')
    c.follow(peers[0][1])
    packet=intent(plan,keys[0],'issue',['delayed',pub(keys[0])])
    park(c,packet,peers)
    other.submit(intent(plan,keys[0],'move',[2,0,0]),[p for _,p in peers[:3]])
    other.submit(packet,[p for _,p in peers[:3]])
    other.submit(intent(plan,keys[0],'move',[3,0,0]),[p for _,p in peers[:3]])
    return plan,keys,seats,peers,packet,other


def recoveries(tmp):
    for profile in (PROFILE,SPLIT_PROFILE,TRANSPORT_PROFILE):
        for page_size in (1,3):
            folder=tmp/(profile+str(page_size))
            plan,keys,seats,peers,packet,other=displaced(folder,profile)
            c=JournalClient(plan,folder/'journal.db',page_size=page_size)
            prefix=wire(c.log)
            decision=c.reconcile(peers[0][0],readonly(peers[0][1]))
            assert decision==other.log[2][1] and wire(c.log[:1])==prefix
            assert c.log==other.log and c.state==other.state and c.work is None
            c=JournalClient(plan,folder/'journal.db')
            assert c.submit(packet,peers[:3])==decision and len(c.log)==4
            assert len(c.state['assets'])==1
            c.submit(intent(plan,keys[0],'move',[4,0,0]),peers[:3])
            assert c.state['height']==5
    print('PASS displaced exact request in 2/2S/2T with record and page replay, nonempty prefix, original result, asset deduplication, reopen and next write')


def application(tmp):
    # AI budget consumption and identity recovery must not run a second time.
    for kind in ('ai','identity'):
        folder=tmp/kind;plan,keys,seats,peers=fixture(folder)
        other=Client(plan);rpc=[p for _,p in peers[:3]]
        if kind=='ai':
            grant=intent(plan,keys[0],'grant',[pub(keys[1]),2,'room'])
            other.submit(grant,rpc)
            packet=intent(plan,keys[1],'execute',[grant[0][5],'room',0,root('content')],actor=pub(keys[0]))
        else:
            packet=intent(plan,keys[1],'recover',[pub(keys[5])],actor=pub(keys[0]))
        c=JournalClient(plan,folder/'journal.db');c.follow(peers[0][1]);park(c,packet,peers)
        other.submit(intent(plan,keys[0],'move',[8,0,0]),rpc)
        result=other.submit(packet,rpc)
        assert c.reconcile(peers[0][0],readonly(peers[0][1]))==result
        assert c.submit(packet,peers[:3])==result and c.state==other.state
        if kind=='ai':
            assert c.state['tasks'][grant[0][5]][3]==1 and c.state['versions']['room']==1
        else:
            assert c.state['users'][pub(keys[0])][:2]==[pub(keys[5]),1]
    print('PASS delayed AI execution consumes one budget unit and delayed identity recovery advances one generation without resubmission')


def refusals(tmp):
    for kind in ('absent','nonce','edit','identity','ai'):
        folder=tmp/('refuse-'+kind);plan,keys,seats,peers=fixture(folder)
        other=Client(plan);rpc=[p for _,p in peers[:3]]
        if kind=='ai':
            grant=intent(plan,keys[0],'grant',[pub(keys[1]),1,'room']);other.submit(grant,rpc)
            packet=intent(plan,keys[1],'execute',[grant[0][5],'room',0,root('old')],actor=pub(keys[0]))
            winner=intent(plan,keys[0],'revoke',[grant[0][5]])
        elif kind=='identity':
            packet=intent(plan,keys[0],'move',[1,0,0])
            winner=intent(plan,keys[1],'recover',[pub(keys[5])],actor=pub(keys[0]))
        elif kind=='edit':
            packet=intent(plan,keys[0],'edit',['room',0,root('old')])
            winner=intent(plan,keys[0],'edit',['room',0,root('winner')])
        else:
            packet=intent(plan,keys[0],'move',[1,0,0])
            winner=intent(plan,keys[0],'move',[2,0,0],nonce=packet[0][5] if kind=='nonce' else None)
        c=JournalClient(plan,folder/'journal.db');c.follow(peers[0][1]);park(c,packet,peers)
        saved=snapshot(c);other.submit(winner,rpc)
        if kind in ('edit','identity','ai'): reject(other.submit,packet,rpc)
        reject(c.reconcile,peers[0][0],readonly(peers[0][1]))
        assert snapshot(c)==saved and c.work['packet']==packet
        assert JournalClient(plan,c.path).status()['phase']=='prepared'

    folder=tmp/'invalid-tail'
    plan,keys,seats,peers,packet,other=displaced(folder,PROFILE)
    c=JournalClient(plan,folder/'journal.db');saved=snapshot(c);seat,peer=peers[0]
    def corrupt(op,data):
        row=peer(op,data)
        if op=='get' and data==4:
            row=json.loads(wire(row));row[1][1]=row[1][1][:1]
        return row
    reject(c.reconcile,seat,corrupt);assert snapshot(c)==saved
    def false_epoch(op,data):
        row=peer(op,data)
        if op=='head': row[3]+=1
        return row
    reject(c.reconcile,seat,false_epoch);assert snapshot(c)==saved
    def disconnect(op,data):
        if op=='get' and data==4: raise OSError('lost after original request')
        return peer(op,data)
    try: c.reconcile(seat,disconnect)
    except OSError: pass
    else: raise AssertionError('disconnect missed')
    assert snapshot(c)==saved
    print('PASS missing request, nonce conflict, stale edit, obsolete device, revoked AI, invalid later proof, false epoch and late disconnect preserve durable work')


def certified_anchor(tmp):
    folder=tmp/'certified';plan,keys,seats,peers=fixture(folder)
    packet=intent(plan,keys[0],'move',[1,0,0])
    c=JournalClient(plan,folder/'journal.db');park(c,packet,peers,'certified')
    saved=snapshot(c)
    # Deliberately construct an alternate test branch with the same fixture keys.
    # Even a verifiable suffix must not relocate an already certified decision.
    # This is refusal testing, outside the honest-seat crash-fault assumption.
    branch=tmp/'branch';branch.mkdir()
    (branch/'fixture.json').write_bytes((folder/'fixture.json').read_bytes())
    _,_,_,alternate=opened(branch);other=Client(plan)
    other.submit(intent(plan,keys[0],'move',[2,0,0]),[p for _,p in alternate[:3]])
    other.submit(packet,[p for _,p in alternate[:3]])
    reject(c.reconcile,alternate[0][0],readonly(alternate[0][1]))
    assert snapshot(c)==saved and c.status()['phase']=='certified'
    print('PASS certified decision remains bound to its saved position despite byte-identical request later in a different valid test branch')


def child(folder,phase):
    plan,keys,seats,peers=opened(folder)
    def crash(at):
        if at==phase: os._exit(75)
    JournalClient(plan,folder/'journal.db',page_size=3,fault=crash).reconcile(*peers[0])
    raise AssertionError('crash missed')


def crashes(tmp):
    command,env=invocation();command[-1]=str(Path(__file__).resolve())
    for profile in (PROFILE,SPLIT_PROFILE,TRANSPORT_PROFILE):
        for phase in ('reconcile_verified','reconcile_writing','reconciled'):
            folder=tmp/(profile+phase)
            plan,keys,seats,peers,packet,other=displaced(folder,profile)
            c=JournalClient(plan,folder/'journal.db');saved=snapshot(c)
            result=subprocess.run(command+['--crash',str(folder),phase],env=env,capture_output=True,timeout=20)
            assert result.returncode==75,result.stderr.decode()
            c=JournalClient(plan,c.path)
            if phase=='reconciled': assert c.work is None and c.state==other.state
            else:
                assert snapshot(c)==saved and c.status()['phase']=='prepared'
                c.reconcile(*peers[0]);assert c.state==other.state
    print('PASS 9 real process exits before, during and after displaced-request resolution across 2/2S/2T')


if __name__=='__main__':
    if not __debug__: raise RuntimeError('requires assertions')
    if len(sys.argv)>1: child(Path(sys.argv[2]),sys.argv[3])
    else:
        with TemporaryDirectory() as tmp:
            tmp=Path(tmp);recoveries(tmp);application(tmp);refusals(tmp);certified_anchor(tmp);crashes(tmp)
