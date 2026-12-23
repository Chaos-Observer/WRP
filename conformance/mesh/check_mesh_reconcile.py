"""Verified journal recovery from another coordinator, with atomic crash tests."""
from pathlib import Path
from tempfile import TemporaryDirectory
import json,os,subprocess,sys
ROOT=Path(__file__).resolve().parents[1]/'python'
sys.path.insert(0,str(ROOT))
from wrp_runtime.mesh import PROFILE,SPLIT_PROFILE,TRANSPORT_PROFILE,root,pub,wire
from wrp_runtime.mesh_sdk import Client,intent
from wrp_runtime.mesh_journal import JournalClient
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from check_mesh_journal import fixture,opened,invocation,reject


def prepared(folder,profile,phase='prepared'):
    plan,keys,seats,peers=fixture(folder,profile)
    path=folder/'journal.db'
    packet=intent(plan,keys[0],'issue',['alloy',pub(keys[0])])
    (folder/'packet.json').write_bytes(wire(packet))
    def stop(at):
        if at==phase: raise RuntimeError('test interruption')
    c=JournalClient(plan,path,fault=stop)
    try: c.submit(packet,peers[:3])
    except RuntimeError: pass
    else: raise AssertionError('interruption missed')
    # A replacement coordinator certifies the same operation using two seats.
    # Its certificate bytes may differ while the decision body stays identical.
    other=Client(plan)
    other.submit(packet,[p for _,p in peers[:2]])
    for _,peer in peers[2:3]: other.catch_up(peer)
    other.submit(intent(plan,keys[0],'move',[9,8,7]),[p for _,p in peers[:3]])
    return plan,keys,seats,peers,packet,other


def recoveries(tmp):
    for profile in (PROFILE,SPLIT_PROFILE,TRANSPORT_PROFILE):
        for phase in ('prepared','certified'):
            folder=tmp/(profile+phase)
            plan,keys,seats,peers,packet,other=prepared(folder,profile,phase)
            c=JournalClient(plan,folder/'journal.db',page_size=2)
            assert c.status()['phase']==phase
            if phase=='certified':
                assert wire(c.log[0])!=wire(other.log[0])
                assert c.log[0][1][0]==other.log[0][1][0]
            decision=c.reconcile(*peers[0])
            assert decision==other.log[0][1]
            assert c.work is None and c.state==other.state and c.log==other.log
            c=JournalClient(plan,folder/'journal.db')
            assert c.submit(packet,peers[:3])==decision
            assert len(c.state['assets'])==1
            c.submit(intent(plan,keys[0],'move',[1,1,1]),peers[:3])
            assert c.state['height']==3
    print('PASS prepared and certified recovery in 2/2S/2T, alternate quorum proofs, suffix replay, original result, one asset and next write')


def refusals(tmp):
    folder=tmp/'refusals'
    plan,keys,seats,peers,packet,other=prepared(folder,PROFILE)
    c=JournalClient(plan,folder/'journal.db',page_size=1)
    before=c.status();peer=peers[0][1];seat=peers[0][0]
    def failure(call,expected=seat):
        reject(c.reconcile,expected,call)
        assert c.status()==before and c.work['packet']==packet and c.log==[]
    failure(peer,peers[1][0])
    def malformed(op,data):
        if op=='head': return [seat,True,'00'*32,0]
        return peer(op,data)
    failure(malformed)
    def wrong_tip(op,data):
        row=peer(op,data)
        if op=='head': row[2]='00'*32
        return row
    failure(wrong_tip)
    def truncated(op,data):
        if op=='get': return None
        return peer(op,data)
    failure(truncated)
    def interrupted(op,data):
        if op=='get' and data==2: raise OSError('connection lost')
        return peer(op,data)
    try: c.reconcile(seat,interrupted)
    except OSError: pass
    else: raise AssertionError('interruption missed')
    assert c.status()==before
    def tampered(op,data):
        row=peer(op,data)
        if op=='get' and data==1:
            row=json.loads(wire(row));row[1][1]=row[1][1][:1]
        return row
    failure(tampered)
    # A valid history at the same configuration still cannot silently discard
    # the original request if another operation occupied its saved position.
    conflict=tmp/'conflict';plan,keys,seats,peers=fixture(conflict)
    packet=intent(plan,keys[0],'move',[1,0,0],nonce='11'*16)
    def stop(at):
        if at=='prepared': raise RuntimeError('test stop')
    c=JournalClient(plan,conflict/'journal.db',fault=stop)
    try: c.submit(packet,peers[:3])
    except RuntimeError: pass
    other=Client(plan)
    other.submit(intent(plan,keys[0],'move',[2,0,0],nonce='11'*16),[p for _,p in peers[:3]])
    reject(c.reconcile,*peers[0]);assert c.status()['phase']=='prepared'
    assert c.work['packet']==packet
    print('PASS wrong identity, malformed head, divergent tip, incomplete history, disconnect, invalid certificate and conflicting original request preserve journal')


def child(folder,phase):
    plan,keys,seats,peers=opened(folder)
    def crash(at):
        if at==phase: os._exit(74)
    JournalClient(plan,folder/'journal.db',page_size=2,fault=crash).reconcile(*peers[0])
    raise AssertionError('crash missed')


def membership(tmp):
    folder=tmp/'membership';plan,keys,seats,peers=fixture(folder)
    packet=intent(plan,keys[0],'rotate',[list(map(pub,keys[3:]))])
    def stop(at):
        if at=='prepared': raise RuntimeError('test stop')
    c=JournalClient(plan,folder/'journal.db',fault=stop)
    try: c.submit(packet,peers)
    except RuntimeError: pass
    other=Client(plan);other.submit(packet,[p for _,p in peers])
    other.submit(intent(plan,keys[0],'move',[4,0,0]),[p for _,p in peers[1:]])
    reject(c.reconcile,*peers[0])
    assert c.status()['phase']=='prepared'
    result=c.reconcile(*peers[3])
    assert result==other.log[0][1] and c.state==other.state and c.state['epoch']==1
    print('PASS joint membership proof, retired source refusal and verified successor history recovery')


def crashes(tmp):
    command,env=invocation()
    command[-1]=str(Path(__file__).resolve())
    for profile in (PROFILE,SPLIT_PROFILE,TRANSPORT_PROFILE):
        for original_phase in ('prepared','certified'):
            for phase in ('reconcile_verified','reconcile_writing','reconciled'):
                folder=tmp/(profile+original_phase+phase)
                plan,keys,seats,peers,packet,other=prepared(folder,profile,original_phase)
                result=subprocess.run(command+['--crash',str(folder),phase],env=env,capture_output=True,timeout=20)
                assert result.returncode==74,result.stderr.decode()
                c=JournalClient(plan,folder/'journal.db')
                if phase=='reconciled':
                    assert c.status()['phase']=='idle' and c.state==other.state
                else:
                    assert c.status()['phase']==original_phase
                    assert len(c.log)==(1 if original_phase=='certified' else 0)
                    c.reconcile(*peers[0]);assert c.state==other.state
    print('PASS 18 real process exits for prepared/certified work around verified replay, in-transaction replacement and committed resolution')


if __name__=='__main__':
    if not __debug__: raise RuntimeError('requires assertions')
    if len(sys.argv)>1: child(Path(sys.argv[2]),sys.argv[3])
    else:
        with TemporaryDirectory() as tmp:
            tmp=Path(tmp);recoveries(tmp);refusals(tmp);membership(tmp);crashes(tmp)
