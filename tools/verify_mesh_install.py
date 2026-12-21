"""Install the mesh extra into a fresh venv and verify it outside the checkout.

This is an explicit network-enabled source-install check, never part of the
ordinary conformance suite. It does not publish or create a release archive.
"""
import argparse,hashlib,json,os,subprocess,sys,tempfile,venv
from pathlib import Path

ROOT=Path(__file__).resolve().parents[1]


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--report',type=Path,required=True)
    args=parser.parse_args()
    if args.report.exists(): parser.error('report already exists')
    env=dict(os.environ,PYTHONUTF8='1',PYTHONDONTWRITEBYTECODE='1')
    for name in ('PYTHONPATH','PYTHONHOME'): env.pop(name,None)
    with tempfile.TemporaryDirectory(prefix='wrp-mesh-install-') as tmp:
        folder=Path(tmp);environment=folder/'venv'
        venv.EnvBuilder(with_pip=True).create(environment)
        binary=environment/('Scripts/python.exe' if os.name=='nt' else 'bin/python')
        entry=environment/('Scripts/wrp-mesh.exe' if os.name=='nt' else 'bin/wrp-mesh')
        # pip may build an internal wheel to install from the source checkout.
        # Setuptools may also refresh source-tree build metadata. No release
        # archive is retained or published by this check.
        install=subprocess.run([str(binary),'-m','pip','install','--disable-pip-version-check',str(ROOT)+'[mesh]'],cwd=folder,env=env,capture_output=True,text=True,encoding='utf8',timeout=240)
        if install.returncode:
            raise RuntimeError(install.stderr[-3000:])
        program=r'''
import hashlib,json,sys,importlib.metadata
from pathlib import Path
from wrp_runtime.mesh import PROFILE,Seat,Ed25519PrivateKey,pub,root
from wrp_runtime.mesh_sdk import Client,intent
from wrp_runtime.mesh_journal import JournalClient
from wrp_runtime.mesh_transport import QuorumFreshness
keys=[Ed25519PrivateKey.generate() for _ in range(5)]
plan=[PROFILE,'Installed',pub(keys[0]),pub(keys[1]),list(map(pub,keys[2:])),{}]
seats=[Seat(Path(str(i)+'.db'),k,plan) for i,k in enumerate(keys[2:])]
peers=[(s.id,s.handle) for s in seats]
c=JournalClient(plan,'journal.db')
packet=intent(plan,keys[0],'issue',['ore',pub(keys[0])])
c.submit(packet,peers)
c=JournalClient(plan,'journal.db')
assert c.status()['phase']=='installed' and len(c.state['assets'])==1
assert all(s.handle('head',None)[2]==root(c.state) for s in seats)
# Verify the installed journal can recover an exact request displaced by a
# different writer, without rewriting or submitting it during reconciliation.
packet=intent(plan,keys[0],'issue',['alloy',pub(keys[0])])
def stop(phase):
    if phase=='prepared': raise RuntimeError('test interruption')
c.fault=stop
try: c.submit(packet,peers)
except RuntimeError: pass
else: raise AssertionError('interruption missed')
other=Client(plan);other.follow(seats[0].handle)
other.submit(intent(plan,keys[0],'move',[1,0,0]),[s.handle for s in seats])
decision=other.submit(packet,[s.handle for s in seats])
other.submit(intent(plan,keys[0],'move',[2,0,0]),[s.handle for s in seats])
c=JournalClient(plan,'journal.db',page_size=3)
assert c.reconcile(*peers[0])==decision
c=JournalClient(plan,'journal.db')
assert c.status()['phase']=='idle' and c.state==other.state and len(c.state['assets'])==2
assert c.submit(packet,peers)==decision and c.state['height']==4
# Exercise the candidate read-response adapter from the installed package.
# This proves packaging and local persistence, without claiming replicated
# authorization ordering or independent-operator consensus.
from wrp_runtime.read_permit import ReadPermit,ReadRequest,ReadResponse,authorize_request
from wrp_runtime.read_permit_store import ReadPermitStore
from wrp_runtime.read_permit_replica import (ReadReplicaError,response_record,attest,
    certificate,install_certificate,load_certified_response)
permit=ReadPermit('installed','auth','data','reader','device','query','snapshot',
    'filter','permit-1',11,1000,1100,1,4096)
request=ReadRequest('installed','data','reader','device','query','snapshot','filter')
binding=authorize_request(permit,request,now_earliest_ms=1010,now_latest_ms=1015,
    max_clock_uncertainty_ms=5)
payload=b'installed response'
response=ReadResponse('permit-1','query','snapshot','filter',0,'content',len(payload))
record=response_record(binding,response,payload)
members=[k.public_key().public_bytes_raw().hex() for k in keys[2:]]
cert=certificate(record,[attest(k,record,members,threshold=2) for k in keys[2:4]],members,threshold=2)
alternate=members[:2]+[Ed25519PrivateKey.generate().public_key().public_bytes_raw().hex()]
try:
    from wrp_runtime.read_permit_replica import verify_certificate
    verify_certificate(cert,alternate,threshold=2)
except ReadReplicaError:
    pass
else:
    raise AssertionError('response certificate replayed across member rosters')
store=ReadPermitStore(Path('read-responses.db'))
options=dict(threshold=2,now_earliest_ms=1010,now_latest_ms=1015,max_clock_uncertainty_ms=5)
installed=install_certificate(store,permit,request,binding,response,payload,cert,members,**options)
assert installed.payload==payload and installed.certificate is not None
store=ReadPermitStore(Path('read-responses.db'))
assert load_certified_response(store,permit,binding,members)==installed
assert install_certificate(store,permit,request,binding,response,payload,cert,members,**options)==installed
try:
    install_certificate(store,permit,request,binding,response,b'x'*len(payload),cert,members,**options)
except ReadReplicaError:
    pass
else:
    raise AssertionError('certificate accepted changed response payload')
assert store.get_response(permit,binding)==installed
packaged={str(f).replace(chr(92),'/') for f in importlib.metadata.distribution('wrp-workshop').files}
assert all('wrp_runtime/'+name in packaged for name in
    ('read_permit.py','read_permit_store.py','read_permit_replica.py','call_contract.py'))
assert not any(n.startswith(('conformance','check_','WRP-Platform')) for n in sys.modules)
module=Path(sys.modules['wrp_runtime.mesh'].__file__).resolve()
assert Path(sys.prefix).resolve() in module.parents
print(json.dumps(dict(passed=True,height=c.state['height'],phase=c.status()['phase'],seats=3,displaced_reconciliation=True,read_response_certificate=True,read_response_persistence=True,read_response_replay=True,certificate_persistence=True,certificate_reverification=True,changed_payload_rejected=True,configuration_bound_signatures=True,cross_roster_replay_rejected=True,dependencies={n:importlib.metadata.version(n) for n in ('wrp-workshop','cryptography','pip')},source='installed site-packages',portal=False,conformance_imports=False,installed_sha256={name:hashlib.sha256((module.parent/name).read_bytes()).hexdigest() for name in ('__init__.py','custody.py','mesh.py','mesh_sdk.py','mesh_journal.py','mesh_transport.py','mesh_cli.py','call_contract.py','read_permit.py','read_permit_store.py','read_permit_replica.py')})))
'''
        result=subprocess.run([str(binary),'-I','-c',program],cwd=folder,env=env,capture_output=True,text=True,encoding='utf8',timeout=40)
        if result.returncode: raise RuntimeError(result.stderr[-3000:])
        check=json.loads(result.stdout)
        for name,digest in check['installed_sha256'].items():
            assert hashlib.sha256((ROOT/'wrp_runtime'/name).read_bytes()).hexdigest()==digest
        check['pyproject_sha256']=hashlib.sha256((ROOT/'pyproject.toml').read_bytes()).hexdigest()
        help_result=subprocess.run([str(entry),'--help'],cwd=folder,env=env,capture_output=True,text=True,encoding='utf8',timeout=15)
        assert help_result.returncode==0 and 'reconcile' in help_result.stdout
        freeze=subprocess.run([str(binary),'-m','pip','freeze'],cwd=folder,env=env,capture_output=True,text=True,encoding='utf8',timeout=20)
        assert freeze.returncode==0
        check.update(scope='one host, clean source install, no portal or checkout import path',python=sys.version.split()[0],entrypoint='wrp-mesh',requirements=[line for line in freeze.stdout.splitlines() if not line.startswith('wrp-workshop')])
    args.report.parent.mkdir(parents=True,exist_ok=True)
    with args.report.open('x',encoding='utf8') as report: json.dump(check,report,indent=2)
    print('PASS clean source install, console entrypoint, three persistent local seats, displaced request reconciliation and installed read-response certificate adapter')


if __name__=='__main__': main()
