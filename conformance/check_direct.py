"""Direct TLS peers. Bootstrap runs no W1 relay, including during the primary outage."""
from contextlib import ExitStack
from pathlib import Path
from tempfile import TemporaryDirectory
import json,subprocess,sys

from check_orbit_peer import credentials
from direct_node import ALPN,NAMES,token_bytes,scope,cbor

HERE = Path(__file__).resolve().parent


class Local:
    def __init__(self,folder):
        self.folder = folder
        folder.mkdir()

    def put(self,name,data):
        (self.folder/name).write_bytes(data)

    def start(self,mode,slot,*args):
        self.p = subprocess.Popen([sys.executable,'-Bu',str(HERE/'direct_node.py'),mode,str(slot),*args],
                                  cwd=self.folder,stdout=subprocess.PIPE)
        return self

    def line(self):
        return self.p.stdout.readline().decode().strip()

    def done(self,expected=0):
        assert self.p.wait(timeout=24)==expected

    def close(self):
        if hasattr(self,'p') and self.p.poll() is None:
            self.p.kill()
            self.p.wait()


def exercise(tmp,stack,host='::1',remote=None,fault='exit'):
    nodes = [Local(tmp/'0')]+(remote or [Local(tmp/'1'),Local(tmp/'2')])
    for n in nodes:
        stack.callback(n.close)
    creds = credentials(tmp,protocol=ALPN,keep_server_key=True,keep_client_key=True,keep_guest_key=True)
    pins = [creds[i][1] for i in [1,0,2]]
    keys = []
    for i,node in enumerate(nodes):
        for f in ('ca.pem',NAMES[i]+'.pem',NAMES[i]+'.key'):
            node.put(f,(tmp/f).read_bytes())
        node.start('new',i)
        keys.append([bytes.fromhex(x) for x in json.loads(node.line())])
        node.done()
    plan = [token_bytes(32),keys[2][1],token_bytes(32),token_bytes(32),100]
    fields = [scope(plan),'A',[k[0] for k in keys],[k[1] for k in keys[:2]]]
    info = dict(fault=fault,binding=cbor([plan,fields]).hex(),host=host,port=0,pins=pins)
    main,a,b = nodes
    a.put('config.json',json.dumps(info).encode())
    a.start('serve',1,host)
    info['port'] = int(a.line())
    for node in [main,b]:
        node.put('config.json',json.dumps(info).encode())
    if remote:
        b.start('agent',2)
        main.start('primary',0)
    else:
        main.start('primary',0)
        b.start('agent',2)
    if fault=='exit':
        main.done(78)
    # The only operation here is to wait for the survivors' result.
    assert a.line()=='continued'
    if fault=='partial':
        main.done()
    if fault not in ('silent','rotate'):
        main.start('return',0)
    data = json.loads(a.line())
    for node in nodes:
        node.done()
    labels = [event[1] for event in data['events']]
    assert ('heartbeat-timeout' in labels)==(fault!='exit')
    assert ('same-session' in labels)==(fault in ('silent','rotate'))
    assert labels.index('no-quorum')<labels.index('adopted')<labels.index('stale-refused')
    data['network'] = 'private IPv4' if remote else 'loopback IPv6'
    return data


def check(data,path):
    with path.open('x',encoding='utf8') as f:
        json.dump(data,f,indent=2)
    subprocess.run(['node',str(HERE / 'node' / 'audit_direct.mjs'),str(path),data['root']],check=True)
    print('PASS: direct',data['network'],data['root'],data['events'])


if __name__=='__main__':
    if not __debug__:
        raise RuntimeError('requires assertions')
    with TemporaryDirectory() as temp,ExitStack() as stack:
        root = Path(temp)
        check(exercise(root,stack),root/'result.json')
