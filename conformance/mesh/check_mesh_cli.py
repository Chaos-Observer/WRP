"""Offline identity and three IPv6 TLS processes, from outside the project directory."""
from contextlib import ExitStack
from pathlib import Path
import sys,os,json,subprocess,tempfile,sysconfig
ROOT=Path(__file__).resolve().parents[1]/'python'
sys.path.insert(0,str(ROOT))
from wrp_runtime.mesh import PROFILE,root
from wrp_runtime.mesh_transport import Link,context,identity_pin
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from check_orbit_peer import credentials
from secrets import token_hex


def exercise(tmp):
    env=dict(os.environ,PYTHONPATH=str(ROOT),PYTHONUTF8='1')
    python=sys.executable
    if os.name=='nt' and sys.prefix!=sys.base_prefix:
        # Terminate the actual server, not the Windows venv launcher.
        python=sys._base_executable
        env['PYTHONPATH']=os.pathsep.join([str(ROOT),sysconfig.get_paths()['purelib']])
    secret=token_hex(16)
    # Test-only input bridge. Interactive use keeps secrets in getpass.
    harness=tmp/'entry.py'
    harness.write_text("import getpass,sys\ngetpass.getpass=lambda prompt:sys.stdin.readline().strip()\nfrom wrp_runtime.mesh_cli import main\nmain()\n",encoding='utf8')
    invoke=[python,'-B',str(harness)]
    def run(*args):
        return subprocess.check_output(invoke+list(args),cwd=tmp,env=env,
                input=((secret+'\n')*2).encode(),timeout=20).decode().strip()
    keys=[run('identity',str(i)+'.pem') for i in range(6)]
    plan=[PROFILE,'Lab',keys[0],keys[1],keys[2:5],{}]
    (tmp/'plan.json').write_text(json.dumps(plan))
    pin=run('inspect','plan.json')
    assert pin==root(plan)
    credentials(tmp,protocol='wrp-mesh/1',keep_client_key=True,keep_server_key=True,self_signed=True)
    (tmp/'ca.pem').unlink()
    (tmp/'client-keys.json').write_text(json.dumps([identity_pin(tmp/'reader.test.pem')]))
    (tmp/'client-certs.json').write_text(json.dumps(['reader.test.pem']))
    opts=['plan.json','--pin',pin]
    with ExitStack() as stack:
        def start(i):
            child=stack.enter_context(subprocess.Popen(invoke+['serve',*opts,'--tls','.','--client-keys','client-keys.json','--client-certs','client-certs.json',
                '--key',str(i)+'.pem','--store',str(i)+'.db',*(['--standby'] if i==5 else [])],env=env,cwd=tmp,
                stdin=subprocess.PIPE,stdout=subprocess.PIPE))
            stack.callback(child.terminate)
            child.stdin.write((secret+'\n').encode())
            child.stdin.flush()
            ready=child.stdout.readline().decode().split()
            assert ready[3]==keys[i]
            return child,['::1',int(ready[2]),identity_pin(tmp/'writer.test.pem'),str(tmp/'writer.test.pem')]
        children,addresses=map(list,zip(*(start(i) for i in range(2,5))))
        (tmp/'peers.json').write_text(json.dumps(addresses))
        (tmp/'request.json').write_text(json.dumps(dict(verb='move',args=[1,2,3])))
        run('sign',*opts,'--key','0.pem','--request','request.json','--output','move.json')
        params=[*opts,'--tls','.','--peers','peers.json']
        # Keep a second client connected while the CLI submits.
        watch=Link(context(tmp,False,[tmp/'writer.test.pem']),tuple(addresses[0][:2]),addresses[0][2])
        stack.callback(watch.close)
        assert watch('head',None)[1]==0
        proof=run('submit',*params,'--packet','move.json')
        assert watch('head',None)[1]==1
        assert run('submit',*params,'--packet','move.json')==proof
        assert json.loads(run('sync',*params))['height']==1
        cache=tmp/'history-cache.db'
        paged=subprocess.run(invoke+['sync',*opts,'--tls','.','--peers','peers.json',
                                     '--page-size','4','--cache',str(cache)],
                             cwd=tmp,env=env,input=((secret+'\n')*2).encode(),
                             capture_output=True,timeout=30)
        assert paged.returncode==0,paged.stderr.decode()
        cached=subprocess.run(invoke+['sync',*opts,'--tls','.','--peers','peers.json',
                                      '--page-size','4','--cache',str(cache)],
                              cwd=tmp,env=env,input=((secret+'\n')*2).encode(),
                              capture_output=True,timeout=30)
        assert cached.returncode==0,cached.stderr.decode()
        children[2].terminate()
        children[2].wait(timeout=10)
        run('sign',*opts,'--key','0.pem','--request','request.json','--output','second.json')
        decision=json.loads(run('submit',*params,'--packet','second.json'))
        assert len(decision[1])==2 and decision[0][4]==2
        children[1].terminate()
        children[1].wait(timeout=10)
        state=json.loads(run('sync',*params))
        assert not state['quorum'] and state['height']==2
        run('sign',*opts,'--key','0.pem','--request','request.json','--output','third.json')
        failure=subprocess.run(invoke+['submit',*params,'--packet','third.json'],
                               cwd=tmp,env=env,capture_output=True,timeout=20)
        assert failure.returncode and b'no quorum' in failure.stderr
        assert watch('pending',None) is None
        for i in [1,2]:
            children[i],addresses[i]=start(i+2)
        (tmp/'peers.json').write_text(json.dumps(addresses))
        watch('vote',json.loads((tmp/'third.json').read_bytes()))
        repaired=json.loads(run('repair',*params))
        assert repaired['height']==3 and repaired['quorum']
        assert json.loads(run('submit',*params,'--packet','third.json'))[0][4]==3
        for address in addresses:
            observer=Link(context(tmp,False,[tmp/'writer.test.pem']),tuple(address[:2]),address[2])
            stack.callback(observer.close)
            assert observer('head',None)[1:3]==[3,repaired['digest']]
        _,standby=start(5)
        (tmp/'peers.json').write_text(json.dumps([*addresses,standby]))
        (tmp/'rotate.json').write_text(json.dumps(dict(verb='rotate',args=[keys[3:6]])))
        run('sign',*opts,'--key','0.pem','--request','rotate.json','--output','change.json')
        joint=json.loads(run('submit',*params,'--packet','change.json'))
        assert len(joint[1])==4 and joint[0][4]==4
        run('sign',*opts,'--key','0.pem','--request','request.json','--output','fourth.json')
        votes=json.loads(run('submit',*params,'--packet','fourth.json'))[1]
        assert [vote[0] for vote in votes]==keys[3:6]
        assert json.loads(run('repair',*params))['epoch']==1
        assert watch('head',None)[1]==5


if __name__=='__main__':
    if not __debug__:
        raise RuntimeError('requires assertions')
    with tempfile.TemporaryDirectory() as tmp:
        exercise(Path(tmp))
    print('PASS three separate CLI processes, pinned plan, encrypted key files, IPv6 mTLS, concurrent reader, offline quorum, minority refusal, restart, repair, retry, paged cached sync, joint replacement with fourth process and cleanup')
