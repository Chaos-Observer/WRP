"""Durable coordinator crash recovery, refusal paths and shared application use."""
from contextlib import closing
from pathlib import Path
from tempfile import TemporaryDirectory
import json,os,sqlite3,subprocess,sys,sysconfig
ROOT=Path(__file__).resolve().parent/'python'
sys.path.insert(0,str(ROOT))
from wrp_runtime.mesh import Seat,PROFILE,SPLIT_PROFILE,TRANSPORT_PROFILE,Ed25519PrivateKey,pub,root,wire,inbox
from wrp_runtime.mesh_sdk import Client,intent,proposal
from wrp_runtime.mesh_journal import JournalClient
from cryptography.hazmat.primitives.serialization import Encoding,PrivateFormat,NoEncryption
from cryptography.fernet import Fernet


def reject(fn,*args):
    try: fn(*args)
    except (ValueError,sqlite3.DatabaseError): return
    raise AssertionError('expected refusal')


def fixture(folder,profile=PROFILE):
    folder.mkdir()
    keys=[Ed25519PrivateKey.generate() for _ in range(6)]
    plan=[profile,'Journal',pub(keys[0]),pub(keys[1]),list(map(pub,keys[2:5])),{}]
    # Ephemeral test keys stay in TemporaryDirectory and never enter evidence.
    raw=[k.private_bytes(Encoding.Raw,PrivateFormat.Raw,NoEncryption()).hex() for k in keys]
    (folder/'fixture.json').write_bytes(wire([plan,raw]))
    return opened(folder)


def opened(folder):
    plan,raw=json.loads((folder/'fixture.json').read_bytes())
    keys=[Ed25519PrivateKey.from_private_bytes(bytes.fromhex(k)) for k in raw]
    seats=[Seat(folder/(str(i)+'.db'),k,plan) for i,k in enumerate(keys[2:])]
    return plan,keys,seats,[(s.id,s.handle) for s in seats]


def child(folder,phase):
    plan,keys,seats,peers=opened(folder)
    packet=json.loads((folder/'packet.json').read_bytes())
    def crash(at):
        if at==phase: os._exit(73)
    JournalClient(plan,folder/'journal.db',fault=crash).submit(packet,peers[:3])
    raise AssertionError('crash injection missed')


def invocation():
    env=dict(os.environ,PYTHONUTF8='1',PYTHONPATH=str(ROOT))
    python=sys.executable
    if os.name=='nt' and sys.prefix!=sys.base_prefix:
        python=sys._base_executable
        env['PYTHONPATH']=os.pathsep.join([str(ROOT),sysconfig.get_paths()['purelib']])
    return [python,'-B',str(Path(__file__).resolve())],env


def crashes(tmp):
    command,env=invocation()
    for profile in (PROFILE,SPLIT_PROFILE,TRANSPORT_PROFILE):
        for phase in ('prepared','voted','certified','installed','receipts'):
            folder=tmp/(profile+'-'+phase)
            plan,keys,seats,peers=fixture(folder,profile)
            packet=intent(plan,keys[0],'transport',[['12'*32]]) if profile==TRANSPORT_PROFILE else intent(plan,keys[0],'issue',['ore',pub(keys[0])])
            (folder/'packet.json').write_bytes(wire(packet))
            result=subprocess.run(command+['--crash',str(folder),phase],env=env,capture_output=True,timeout=25)
            assert result.returncode==73,result.stderr.decode()
            c=JournalClient(plan,folder/'journal.db')
            assert c.status()['phase']==('prepared' if phase in ('prepared','voted') else 'installed' if phase=='receipts' else 'certified')
            if phase in ('prepared','voted'): reject(c.follow,peers[0][1])
            decision=c.resume(peers[:3])
            assert c.status()['phase']=='installed' and c.state['height']==1
            assert all(s.handle('head',None)[2]==root(c.state) for s in seats[:3])
            assert c.submit(packet,peers[:3])==decision
            assert JournalClient(plan,folder/'journal.db').state==c.state
    print('PASS 15 real process exits across prepared, voted, certified, installed and receipt phases on 2/2S/2T')


def faults(tmp):
    folder=tmp/'faults';plan,keys,seats,peers=fixture(folder)
    c=JournalClient(plan,folder/'journal.db')
    packet=intent(plan,keys[0],'move',[1,2,3],nonce='11'*16)
    def offline(op,data): raise OSError('offline')
    # A minority response leaves the original request available to retry.
    reject(c.submit,packet,[(peers[0][0],offline),peers[1]])
    assert c.status()['phase']=='prepared'
    reject(c.submit,intent(plan,keys[0],'move',[3,2,1],nonce='11'*16),peers[:3])
    reject(c.resume,[peers[0],peers[0]])
    reject(c.resume,[(pub(keys[0]),peers[0][1]),peers[1]])
    reject(c.resume,[(peers[0][0],peers[1][1]),peers[1]])
    c.resume(peers[:3]);assert c.status()['phase']=='installed'
    record=c.log[0]
    c.submit(intent(plan,keys[0],'move',[4,5,6]),peers[:3])
    tip=seats[0].handle('head',None)
    assert seats[0].handle('install',record)==record[1][0][-1]
    assert seats[0].handle('head',None)==tip
    bad=json.loads(wire(record));bad[1][1]=bad[1][1][:2]
    reject(seats[0].handle,'install',bad)
    assert seats[0].handle('head',None)==tip
    # The writer guard rejects a second owner before it sends network requests.
    with closing(sqlite3.connect(str(c.path)+'.writer',isolation_level=None)) as db:
        db.execute('BEGIN IMMEDIATE')
        reject(JournalClient,plan,c.path)
    altered=list(plan);altered[1]='Other'
    reject(JournalClient,altered,c.path)
    def corrupt(sql,value):
        with closing(sqlite3.connect(c.path)) as db,db: db.execute(sql,(value,))
    corrupt('UPDATE journal_work SET base_height=?',999)
    reject(JournalClient,plan,c.path)
    corrupt('UPDATE journal_work SET base_height=?',1)
    corrupt('UPDATE journal_work SET receipts=?',wire([[]]))
    reject(JournalClient,plan,c.path)
    corrupt('UPDATE journal_work SET receipts=?',wire([]))
    corrupt('UPDATE journal_history SET record=? WHERE n=1',wire(bad))
    # Valid alternate proof is still bound to the exact journal work/history.
    # Use an invalid proof to ensure replay independently rejects corruption.
    bad[1][1]=bad[1][1][:1]
    corrupt('UPDATE journal_history SET record=? WHERE n=1',wire(bad))
    reject(JournalClient,plan,c.path)
    print('PASS minority, active request conflict, duplicate/unregistered/wrong identity, historical retry, conflicting install, writer exclusion, configuration and damaged journal refusal')


def lost_replies(tmp):
    folder=tmp/'lost';plan,keys,seats,peers=fixture(folder)
    path=folder/'journal.db';packet=intent(plan,keys[0],'move',[1,0,0])
    def wrapper(peer):
        def call(op,data):
            if op=='install':
                peer(op,data)
                raise OSError('reply lost after durable installation')
            if op=='head': raise OSError('observation unavailable')
            return peer(op,data)
        return call
    lost=[(seat,wrapper(peer)) for seat,peer in peers[:3]]
    c=JournalClient(plan,path);decision=c.submit(packet,lost)
    assert c.status()['phase']=='certified' and all(s.handle('head',None)[1]==1 for s in seats[:3])
    reject(c.follow,peers[0][1])
    c=JournalClient(plan,path)
    assert c.resume(peers[:3])==decision and c.status()['phase']=='installed'
    assert all(s.handle('head',None)[1]==1 for s in seats[:3])
    # Explicit follow incorporates concurrent external progress after observation.
    other=Client(plan);other.follow(peers[0][1])
    other.submit(intent(plan,keys[0],'move',[2,0,0]),[p for _,p in peers[:3]])
    c.follow(peers[0][1]);assert c.status()['phase']=='idle' and c.state==other.state
    # A certified decision may already be installed when another coordinator
    # advances the replicas. Historical proof must count without requiring an
    # exact-height head response.
    folder=tmp/'advanced';plan,keys,seats,peers=fixture(folder)
    path=folder/'journal.db';first=intent(plan,keys[0],'move',[7,0,0])
    c=JournalClient(plan,path);c.submit(first,peers[:3])
    external=Client(plan);external.follow(peers[0][1])
    second=intent(plan,keys[0],'move',[8,0,0]);external.submit(second,[p for _,p in peers[:3]])
    c=JournalClient(plan,path)
    c.resume(peers[:3])
    assert c.status()['phase']=='installed' and c.status()['observed_installs']==sorted(x[0] for x in peers[:3])
    c.follow(peers[0][1])
    assert c.submit(second,peers[:3])==external.log[-1][1]
    assert c.status()['phase']=='idle' and c.state['height']==2
    print('PASS lost install replies, unavailable observations, certified restart, historical proof after peer advance and explicit synchronization')


def rotation(tmp):
    folder=tmp/'rotation';plan,keys,seats,peers=fixture(folder)
    c=JournalClient(plan,folder/'journal.db')
    # All four seats are caught up before joint membership change.
    packet=intent(plan,keys[0],'rotate',[list(map(pub,keys[3:]))])
    c.submit(packet,peers)
    assert c.status()['phase']=='installed' and len(c.status()['observed_installs'])==3
    assert peers[0][0] not in c.status()['observed_installs']
    c=JournalClient(plan,folder/'journal.db')
    c.submit(intent(plan,keys[0],'move',[2,0,0]),peers[1:])
    assert c.state['epoch']==1 and c.status()['phase']=='installed'
    print('PASS journal joint rotation counts successor members and reopens with retired-seat delivery')


def applications(tmp):
    folder=tmp/'apps';plan,keys,seats,peers=fixture(folder)
    owner,restore=keys[:2];guest,guest_restore,agent=[Ed25519PrivateKey.generate() for _ in range(3)]
    who,person=pub(owner),pub(guest)
    path=folder/'journal.db'
    def run(key,verb,args,**kw):
        packet=intent(plan,key,verb,args,**kw)
        c=JournalClient(plan,path)
        decision=c.submit(packet,peers[:3])
        assert c.status()['phase']=='installed'
        return packet,decision
    invite,_=run(owner,'invite',[person,20])
    run(guest,'join',[invite[0][5],pub(guest_restore)])
    run(guest,'follow',[who])
    cipher=Fernet(Fernet.generate_key());sealed=cipher.encrypt(b'hello').decode()
    message,decision=run(owner,'message',[person,0,{person:[0,sealed]}])
    c=JournalClient(plan,path);assert cipher.decrypt(inbox(c.state,person)[1][0][-1].encode())==b'hello'
    assert c.submit(message,peers[:3])==decision and len(c.state['messages'])==1
    _,issue=run(owner,'issue',['alloy',who]);asset=issue[0][7][1]
    assert JournalClient(plan,path).state['assets'][asset]==[who,0,'active']
    grant,_=run(owner,'grant',[pub(agent),2,'garden'])
    c=JournalClient(plan,path)
    draft,packet=proposal(plan,c.state,grant[0][5],agent,lambda *_:'tree','22'*16)
    c.submit(packet,peers[:3]);c=JournalClient(plan,path)
    assert c.state['tasks'][grant[0][5]][3]==1 and c.state['edits']['garden'][0]==root(draft)
    run(owner,'revoke',[grant[0][5]])
    fresh=intent(plan,agent,'execute',[grant[0][5],'garden',1,root('late')],actor=who)
    reject(JournalClient(plan,path).submit,fresh,peers[:3])
    # An independent client follows the same history without a portal process.
    standalone=Client(plan);standalone.follow(peers[0][1])
    assert standalone.state==JournalClient(plan,path).state
    freshpath=folder/'follower.db';follower=JournalClient(plan,freshpath,page_size=3)
    follower.follow(peers[0][1]);assert follower.state==standalone.state
    assert JournalClient(plan,freshpath).state==follower.state
    print('PASS durable identity, social consent, sealed message deduplication, assets, AI budget/revocation, paged synchronization and independent portal-free client')


if __name__=='__main__':
    if not __debug__: raise RuntimeError('requires assertions')
    if len(sys.argv)>1:
        child(Path(sys.argv[2]),sys.argv[3])
    else:
        with TemporaryDirectory() as tmp:
            tmp=Path(tmp);crashes(tmp);faults(tmp);lost_replies(tmp);rotation(tmp);applications(tmp)
