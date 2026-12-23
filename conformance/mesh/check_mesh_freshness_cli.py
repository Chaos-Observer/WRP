"""Three independent 2T CLI processes, per-seat TLS, and lagged revocation."""
from contextlib import ExitStack
from pathlib import Path
import json,os,socket,subprocess,sys,sysconfig,tempfile
from secrets import token_hex
from cryptography.hazmat.primitives.serialization import Encoding,PrivateFormat,BestAvailableEncryption
ROOT=Path(__file__).resolve().parents[1]/'python'
sys.path.insert(0,str(ROOT))
from wrp_runtime.mesh import TRANSPORT_PROFILE,Ed25519PrivateKey,pub,root
from wrp_runtime.mesh_sdk import Client,intent
from wrp_runtime.mesh_journal import JournalClient
from wrp_runtime.mesh_transport import Link,context,identity_pin
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from check_orbit_peer import credentials


def denied(link,op='head',data=None):
    try:
        link(op,data)
    except (ValueError,ConnectionError,OSError):
        return
    raise AssertionError('request should fail closed')


def exercise(tmp):
    env=dict(os.environ,PYTHONPATH=str(ROOT),PYTHONUTF8='1')
    python=sys.executable
    if os.name=='nt' and sys.prefix!=sys.base_prefix:
        python=sys._base_executable
        env['PYTHONPATH']=os.pathsep.join([str(ROOT),sysconfig.get_paths()['purelib']])
    harness=tmp/'entry.py'
    harness.write_text("""import getpass,sys,os
getpass.getpass=lambda prompt:sys.stdin.readline().strip()
from wrp_runtime.mesh_journal import JournalClient
original=JournalClient.__init__
def initialize(self,*args,**kwargs):
    def fault(phase):
        if phase==os.environ.get('WRP_TEST_JOURNAL_EXIT'): os._exit(73)
    kwargs['fault']=fault
    original(self,*args,**kwargs)
JournalClient.__init__=initialize
from wrp_runtime.mesh_cli import main
main()
""",encoding='utf8')
    invoke=[python,'-B',str(harness)]
    secret=token_hex(16)
    owner,recovery,*members=[Ed25519PrivateKey.generate() for _ in range(5)]
    plan=[TRANSPORT_PROFILE,'Freshness',pub(owner),pub(recovery),list(map(pub,members)),{}]
    planfile=tmp/'plan.json';planfile.write_text(json.dumps(plan))
    app=tmp/'app';app.mkdir()
    credentials(app,protocol='wrp-mesh/1',keep_server_key=True,keep_client_key=True,keep_guest_key=True,self_signed=True)
    old_pin=identity_pin(app/'reader.test.pem');new_pin=identity_pin(app/'guest.test.pem')
    folders=[];ports=[]
    for i,key in enumerate(members):
        folder=tmp/str(i);folder.mkdir();folders.append(folder)
        credentials(folder,protocol='wrp-mesh/1',keep_server_key=True,keep_client_key=True,self_signed=True)
        (folder/'ca.pem').unlink()
        (folder/'seat.pem').write_bytes(key.private_bytes(Encoding.PEM,PrivateFormat.PKCS8,BestAvailableEncryption(secret.encode())))
        with socket.socket(socket.AF_INET6) as reservation:
            reservation.bind(('::1',0));ports.append(reservation.getsockname()[1])
    for i,folder in enumerate(folders):
        (folder/'allowed.json').write_text(json.dumps([old_pin]))
        trusts=[str(app/'reader.test.pem'),str(app/'guest.test.pem')]+[str(other/'reader.test.pem') for j,other in enumerate(folders) if i!=j]
        (folder/'trust.json').write_text(json.dumps(trusts))
        rows=[[pub(members[j]),'::1',ports[j],identity_pin(other/'writer.test.pem'),str(other/'writer.test.pem'),identity_pin(other/'reader.test.pem')] for j,other in enumerate(folders) if i!=j]
        (folder/'peers.json').write_text(json.dumps(rows))
    with ExitStack() as stack:
        open_links=[]
        children={}
        def start(i):
            folder=folders[i]
            args=['serve',str(planfile),'--pin',root(plan),'--tls',str(folder),'--client-keys',str(folder/'allowed.json'),'--client-certs',str(folder/'trust.json'),'--fresh-peers',str(folder/'peers.json'),'--key',str(folder/'seat.pem'),'--store',str(folder/'seat.db'),'--port',str(ports[i])]
            child=subprocess.Popen(invoke+args,cwd=tmp,env=env,stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE)
            def cleanup():
                if child.poll() is None: child.terminate()
                child.communicate(timeout=10)
            stack.callback(cleanup)
            child.stdin.write((secret+'\n').encode());child.stdin.flush()
            ready=child.stdout.readline().decode().split()
            if not ready and child.poll() is None: child.wait(timeout=3)
            assert len(ready)==4 and ready[3]==pub(members[i]),child.stderr.read().decode() if child.poll() is not None else ready
            children[i]=child
        def connect(i,new=False):
            folder=folders[i]
            link=Link(context(app,False,[folder/'writer.test.pem'],'guest.test' if new else 'reader.test'),('::1',ports[i]),identity_pin(folder/'writer.test.pem'))
            open_links.append(link)
            stack.callback(link.close)
            return link
        start(0)  # Must not require already-running peers to announce listener.
        denied(connect(0))
        start(1);start(2)
        assert all(connect(i)('head',None)[1]==0 for i in range(3))
        coordinator=Client(plan)
        enrollment=intent(plan,owner,'transport',[sorted([old_pin,new_pin])])
        coordinator.submit(enrollment,[connect(i) for i in range(3)])
        assert all(connect(i,True)('head',None)[1]==1 for i in range(3))
        # Commit the revocation on A+B, deliberately leave C behind.
        revoke=intent(plan,owner,'transport',[[new_pin]])
        coordinator.submit(revoke,[connect(i,True) for i in (0,1)])
        record=coordinator.log[-1]
        denied(connect(2))
        denied(connect(2,True))
        # A malicious or corrupted install still fails Seat certificate checks.
        forged=[record[0],[record[1][0],record[1][1][:1]]]
        denied(connect(2,True),'install',forged)
        # Validated installation remains available despite freshness mismatch.
        assert connect(2,True)('install',record)==root(coordinator.state)
        assert connect(2,True)('head',None)[1]==2
        denied(connect(2))
        # Restart a peer at the same endpoint. HealthPeer must make a new TLS
        # connection and never reuse an old health response or socket.
        children[1].terminate();children[1].wait(timeout=10)
        start(1)
        assert connect(0,True)('head',None)[1]==2
        assert connect(1,True)('head',None)[1]==2
        assert connect(2,True)('head',None)[1]==2
        for link in open_links:
            link.close()
        open_links.clear()
        # Production CLI submit/resume, with a test-only process exit hook.
        newtls=tmp/'new-client';newtls.mkdir()
        for ext in ('pem','key'):
            (newtls/('reader.test.'+ext)).write_bytes((app/('guest.test.'+ext)).read_bytes())
        journal=tmp/'coordinator.db';endpoints=tmp/'journal-peers.json'
        endpoints.write_bytes(json.dumps([[pub(key),'::1',ports[i],identity_pin(folders[i]/'writer.test.pem'),str(folders[i]/'writer.test.pem')] for i,key in enumerate(members)]).encode())
        common=[str(planfile),'--pin',root(plan),'--tls',str(newtls),'--peers',str(endpoints),'--journal',str(journal)]
        def command(action,extra=(),crash=None):
            current=dict(env)
            if crash: current['WRP_TEST_JOURNAL_EXIT']=crash
            result=subprocess.run(invoke+[action]+common+list(extra),cwd=tmp,env=current,capture_output=True,timeout=45)
            assert result.returncode==(73 if crash else 0),result.stderr.decode()
            return result
        assert json.loads(command('sync').stdout)['height']==2
        for phase in ('voted','certified','installed'):
            journal=tmp/(phase+'-journal.db')
            common=[str(planfile),'--pin',root(plan),'--tls',str(newtls),'--peers',str(endpoints),'--journal',str(journal)]
            before=json.loads(command('sync').stdout)['height']
            height=before+1
            packet=intent(plan,owner,'transport',[[new_pin]])
            packetfile=tmp/(phase+'.json');packetfile.write_text(json.dumps(packet))
            command('submit',['--packet',str(packetfile)],crash=phase)
            if phase=='voted':
                # Pending transport ballots fence normal head queries. Resume
                # succeeds by replaying the durable original request directly.
                for i in range(3): denied(connect(i,True))
            command('resume')
            report=subprocess.run(invoke+['journal-status',str(planfile),'--pin',root(plan),'--journal',str(journal)],cwd=tmp,env=env,capture_output=True,timeout=10)
            assert report.returncode==0,report.stderr.decode()
            status=json.loads(report.stdout)
            assert status['phase']=='installed' and status['height']==height, (phase,before,status,report.stderr.decode())
            assert len(status['observed_installs'])==3
            assert all(connect(i,True)('head',None)[1]==height for i in range(3))
            command('submit',['--packet',str(packetfile)])
            assert all(connect(i,True)('head',None)[1]==height for i in range(3))
            for link in open_links: link.close()
            open_links.clear()
        # Another coordinator finishes the request after this CLI disappears.
        # Reconcile must verify the installed suffix and original request, even
        # when that coordinator used a different valid set of quorum votes.
        for crash in ('prepared','voted','certified'):
            journal=tmp/('external-'+crash+'.db')
            common=[str(planfile),'--pin',root(plan),'--tls',str(newtls),'--peers',str(endpoints),'--journal',str(journal)]
            before=json.loads(command('sync').stdout)['height']
            other=Client(plan)
            other.follow(connect(0,True))
            packet=intent(plan,owner,'transport',[[new_pin]])
            packetfile=tmp/('external-'+crash+'.json');packetfile.write_text(json.dumps(packet))
            command('submit',['--packet',str(packetfile)],crash=crash)
            if crash=='prepared':
                # No vote was sent before process death. Another writer wins
                # this position, then explicitly submits the original signed
                # request at a later position. Recovery only reads that result.
                other.submit(intent(plan,owner,'move',[before,1,0]),[connect(i,True) for i in range(3)])
            result=other.submit(packet,[connect(i,True) for i in (0,1)])
            # The lagging seat's head is deliberately fenced by 2T.
            # Deliver the independently certified record without head-first sync.
            assert connect(2,True)('install',other.log[-1])==root(other.state)
            other.submit(intent(plan,owner,'move',[before,0,0]),[connect(i,True) for i in range(3)])
            for link in open_links: link.close()
            open_links.clear()
            # Installed history carries majority proof even if only one of
            # the client's configured endpoints can be reached. Health peers
            # continue running, so normal 2T authorization still applies.
            limited=tmp/('limited-'+crash+'.json')
            rows=json.loads(endpoints.read_bytes())[:2]
            with socket.socket(socket.AF_INET6) as unavailable:
                unavailable.bind(('::1',0))
                rows[1][2]=unavailable.getsockname()[1]
                limited.write_text(json.dumps(rows))
                common=[str(planfile),'--pin',root(plan),'--tls',str(newtls),'--peers',str(limited),'--journal',str(journal)]
                recovered=json.loads(command('reconcile').stdout)
            common=[str(planfile),'--pin',root(plan),'--tls',str(newtls),'--peers',str(endpoints),'--journal',str(journal)]
            assert recovered==result
            status=JournalClient(plan,journal).status()
            expected_height=before+(3 if crash=='prepared' else 2)
            assert status['phase']=='idle' and status['height']==expected_height
            assert JournalClient(plan,journal).log==other.log
            command('submit',['--packet',str(packetfile)])
            assert JournalClient(plan,journal).status()['height']==expected_height
            for link in open_links: link.close()
            open_links.clear()
        denied(connect(0))
        bad=subprocess.run(invoke+['serve',str(planfile),'--pin',root(plan),'--tls',str(folders[0]),'--client-keys',str(folders[0]/'allowed.json'),'--client-certs',str(folders[0]/'trust.json'),'--key',str(folders[0]/'seat.pem'),'--store',str(tmp/'bad.db')],cwd=tmp,env=env,capture_output=True,timeout=10)
        assert bad.returncode!=0 and b'requires --fresh-peers' in bad.stderr
    print('PASS 3 independent 2T IPv6 CLI processes, unique replica TLS identities, isolated startup, quorum enrollment, lagged revocation denial, invalid certificate refusal, valid install recovery, peer restart, durable CLI exits after votes/certificate/install, head-fenced direct resume, repeated submit, alternate-coordinator and displaced-request history reconciliation and missing-config refusal')


if __name__=='__main__':
    if not __debug__: raise RuntimeError('requires assertions')
    with tempfile.TemporaryDirectory() as tmp: exercise(Path(tmp))
