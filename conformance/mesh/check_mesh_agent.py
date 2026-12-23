"""Exercise restart, independent SDK import, content receipt and revocation."""
from pathlib import Path
import sys,subprocess,shutil,tempfile
from threading import Event,Thread
ROOT=Path(__file__).resolve().parents[2]


def run(tmp):
    from wrp_runtime.mesh import Seat,PROFILE,pub,Ed25519PrivateKey,root
    from wrp_runtime.mesh_sdk import Client,intent
    from wrp_runtime.mesh_agent import Runner
    keys=[Ed25519PrivateKey.generate() for _ in range(6)]
    owner,restore,agent=keys[:3]
    plan=[PROFILE,'Demo',pub(owner),pub(restore),list(map(pub,keys[3:])),{}]
    peers=[Seat(tmp/(str(i)+'.db'),k,plan).handle for i,k in enumerate(keys[3:])]
    client=Client(plan)
    grant=intent(plan,owner,'grant',[pub(agent),2,'workshop'])
    client.submit(grant,peers)
    calls=[]
    def model(name,n):
        calls.append(n)
        return name+'-'+str(n)
    path=tmp/'agent.db'
    runner=Runner(path,agent,model)
    try:
        runner.cycle(client,peers[:1])
    except ValueError as e:
        assert str(e)=='no quorum'
    else:
        raise AssertionError('missing quorum')
    recovered=Client(plan)
    recovered.follow(peers[0])
    runner=Runner(path,agent,model)
    runner.cycle(recovered,peers)
    assert calls==[0] and recovered.state['edits']['workshop'][0]==root('workshop-0')
    stop=Event()
    worker=Thread(target=runner.run,args=(recovered,peers,stop,.1))
    worker.start()
    try:
        for _ in range(100):
            if recovered.state['height']==3:
                break
            stop.wait(.05)
    finally:
        stop.set()
        worker.join()
    assert calls==[0,1] and recovered.state['versions']['workshop']==2
    more=intent(plan,owner,'grant',[pub(agent),1,'dock'])
    recovered.submit(more,peers)
    recovered.submit(intent(plan,owner,'revoke',[more[0][5]]),peers)
    assert runner.cycle(recovered,peers) is None
    print('PASS SDK without portal or conformance imports, durable draft, restart, two edits, revocation')


if __name__=='__main__':
    if not __debug__:
        raise RuntimeError('requires assertions')
    if sys.argv[1:]==['worker']:
        sys.path.insert(0,str(Path.cwd()))
        run(Path.cwd())
    else:
        with tempfile.TemporaryDirectory() as tmp:
            target=Path(tmp)/'wrp_runtime'
            target.mkdir()
            for name in ['__init__','mesh','mesh_agent','mesh_sdk','custody']:
                shutil.copyfile(ROOT/'conformance'/'python'/'wrp_runtime'/(name+'.py'),target/(name+'.py'))
            shutil.copyfile(__file__,Path(tmp)/'run.py')
            subprocess.run([sys.executable,'-I','-B','run.py','worker'],cwd=tmp,check=True)
