"""Four independent 2T processes, joint rotation, partial install and restart."""
from contextlib import ExitStack
from pathlib import Path
from secrets import token_hex
import json,os,queue,socket,subprocess,sys,sysconfig,tempfile,threading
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
    try: link(op,data)
    except (ValueError,ConnectionError,OSError): return
    raise AssertionError('expected refusal')


def exercise(tmp):
    env=dict(os.environ,PYTHONPATH=str(ROOT),PYTHONUTF8='1')
    python=sys.executable
    if os.name=='nt' and sys.prefix!=sys.base_prefix:
        python=sys._base_executable
        env['PYTHONPATH']=os.pathsep.join([str(ROOT),sysconfig.get_paths()['purelib']])
    harness=tmp/'entry.py'
    harness.write_text("import getpass,sys\ngetpass.getpass=lambda prompt:sys.stdin.readline().strip()\nfrom wrp_runtime.mesh_cli import main\nmain()\n",encoding='utf8')
    invoke=[python,'-B',str(harness)]
    secret=token_hex(16)
    owner,recovery,*keys=[Ed25519PrivateKey.generate() for _ in range(6)]
    plan=[TRANSPORT_PROFILE,'Dynamic',pub(owner),pub(recovery),list(map(pub,keys[:3])),{}]
    planfile=tmp/'plan.json';planfile.write_text(json.dumps(plan))
    app=tmp/'app';app.mkdir()
    credentials(app,protocol='wrp-mesh/1',keep_server_key=True,keep_client_key=True,keep_guest_key=True,self_signed=True)
    old_pin=identity_pin(app/'reader.test.pem');new_pin=identity_pin(app/'guest.test.pem')
    folders=[];ports=[]
    for i,key in enumerate(keys):
        folder=tmp/('seat-'+str(i));folder.mkdir();folders.append(folder)
        credentials(folder,protocol='wrp-mesh/1',keep_server_key=True,keep_client_key=True,self_signed=True)
        (folder/'ca.pem').unlink()
        (folder/'seat.pem').write_bytes(key.private_bytes(Encoding.PEM,PrivateFormat.PKCS8,BestAvailableEncryption(secret.encode())))
        with socket.socket(socket.AF_INET6) as reservation:
            reservation.bind(('::1',0));ports.append(reservation.getsockname()[1])
    for i,folder in enumerate(folders):
        peers=[j for j in range(4) if j!=i]
        (folder/'allowed.json').write_text(json.dumps([old_pin]))
        trusted=[str(app/'reader.test.pem'),str(app/'guest.test.pem')]+[str(folders[j]/'reader.test.pem') for j in peers]
        (folder/'trust.json').write_text(json.dumps(trusted))
        rows=[[pub(keys[j]),'::1',ports[j],identity_pin(folders[j]/'writer.test.pem'),str(folders[j]/'writer.test.pem'),identity_pin(folders[j]/'reader.test.pem')] for j in peers]
        (folder/'peers.json').write_text(json.dumps(rows))
    with ExitStack() as stack:
        children={};links=[]
        def start(i):
            folder=folders[i]
            args=['serve',str(planfile),'--pin',root(plan),'--tls',str(folder),'--client-keys',str(folder/'allowed.json'),'--client-certs',str(folder/'trust.json'),'--fresh-peers',str(folder/'peers.json'),'--key',str(folder/'seat.pem'),'--store',str(folder/'seat.db'),'--port',str(ports[i])]
            if i==3: args.append('--standby')
            child=subprocess.Popen(invoke+args,cwd=tmp,env=env,stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE)
            def cleanup():
                if child.poll() is None: child.terminate()
                child.communicate(timeout=10)
            stack.callback(cleanup)
            child.stdin.write((secret+'\n').encode());child.stdin.flush()
            output=queue.Queue()
            threading.Thread(target=lambda:output.put(child.stdout.readline()),daemon=True).start()
            try: ready=output.get(timeout=15).decode().split()
            except queue.Empty:
                child.terminate();_,err=child.communicate(timeout=10)
                raise AssertionError('node startup timeout '+err.decode(errors='replace'))
            assert len(ready)==4 and ready[3]==pub(keys[i]),ready
            children[i]=child
        def connect(i,new=False):
            ctx=context(app,False,[folders[i]/'writer.test.pem'],'guest.test' if new else 'reader.test')
            link=Link(ctx,('::1',ports[i]),identity_pin(folders[i]/'writer.test.pem'))
            links.append(link);stack.callback(link.close)
            return link
        def close_links():
            for link in links: link.close()
            links.clear()
        def read_only(i,new=False):
            link=connect(i,new)
            def call(op,data):
                assert op in ('head','get','page'),op
                return link(op,data)
            return call
        for i in range(4): start(i)
        denied(connect(3))
        denied(connect(3),'vote',intent(plan,owner,'move',[0,0,0]))
        other=Client(plan)
        other.submit(intent(plan,owner,'transport',[sorted([old_pin,new_pin])]),[connect(i) for i in range(3)])
        # A stale standby cannot co-sign even a valid admission proposal.
        rotation=intent(plan,owner,'rotate',[[pub(keys[j]) for j in (0,1,3)]])
        denied(connect(3),'vote',rotation)
        assert connect(3)('install',other.log[-1])==root(other.state)
        close_links()
        journal=JournalClient(plan,tmp/'coordinator.db')
        journal.follow(read_only(0))
        # Collect the old and successor majorities, deliberately lose every
        # install before delivery. The journal preserves the certified result.
        def no_install(peer):
            def call(op,data):
                if op=='install': raise OSError('installation delivery interrupted')
                return peer(op,data)
            return call
        peers=[(pub(keys[i]),no_install(connect(i))) for i in (0,1,3)]
        journal.submit(rotation,peers)
        record=journal.log[-1]
        assert journal.status()['phase']=='certified'
        assert {row[0] for row in record[1][1]}=={pub(keys[j]) for j in (0,1,3)}
        # Only A installs. Neither its successor view nor the remaining old
        # seats may serve while the highest observed head lacks a majority.
        assert connect(0)('install',record)==root(journal.state)
        for i in range(4): denied(connect(i))
        denied(connect(3),'vote',rotation)
        # A+B install the decision. D is still behind and cannot serve.
        assert connect(1)('install',record)==root(journal.state)
        assert connect(0)('head',None)[3]==1
        assert connect(1)('head',None)[3]==1
        denied(connect(3))
        assert connect(3)('install',record)==root(journal.state)
        assert connect(3)('head',None)[3]==1
        # Old C remains on its old database. It sees the advanced old majority
        # and refuses service. Installation then makes its retirement explicit.
        denied(connect(2))
        assert connect(2)('install',record)==root(journal.state)
        denied(connect(2))
        close_links()
        assert journal.reconcile(pub(keys[3]),read_only(3))==record[1]
        assert journal.status()['phase']=='idle'
        peers=[(pub(keys[i]),connect(i)) for i in (0,1,3)]
        journal.submit(intent(plan,owner,'move',[8,0,0]),peers)
        assert journal.status()['phase']=='installed'
        close_links()
        # Restart B and D using the original genesis plan plus their persisted
        # new-member history. No portal or rewritten genesis is required.
        for i in (1,3):
            children[i].terminate();children[i].wait(timeout=10);start(i)
            assert connect(i)('head',None)[3]==1
        journal.submit(intent(plan,owner,'transport',[[new_pin]]),[(pub(keys[i]),connect(i)) for i in (0,1,3)])
        for i in (0,1,3): denied(connect(i))
        close_links()
        # Explicitly authorized replacement transport identity operates through
        # the new roster. The old identity never receives a fallback grant.
        journal.submit(intent(plan,owner,'move',[9,0,0]),[(pub(keys[i]),connect(i,True)) for i in (0,1,3)])
        assert journal.state['height']==5 and journal.state['epoch']==1
        assert all(connect(i,True)('head',None)[2]==root(journal.state) for i in (0,1,3))
        close_links()
    print('PASS four independent 2T IPv6 processes, stale standby and unrelated vote denied, joint journal rotation, interrupted installation, old/new minority fencing, retired source denial, successor reconciliation, B/D restart, transport revocation and next writes without portal')


if __name__=='__main__':
    if not __debug__: raise RuntimeError('requires assertions')
    with tempfile.TemporaryDirectory() as tmp: exercise(Path(tmp))
