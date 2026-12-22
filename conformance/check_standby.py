"""Autonomous standby integration. Relay routes messages, never chooses an election term."""
from contextlib import ExitStack
import json
from pathlib import Path
from queue import Queue
from secrets import token_bytes
import subprocess,sys
from tempfile import TemporaryDirectory
from threading import Thread
from time import monotonic
from check_live_votes import key,public,scope,message,Group,cbor,decode,replay

HERE = Path(__file__).resolve().parent


class Link:
    def __init__(self,slot,q,folder,remote=None):
        self.slot,self.queue,self.folder,self.remote = slot,q,folder,remote
        self.closed = True

    def start(self):
        if self.remote:
            t,path = self.remote
            self.proc = t.open_session(timeout=10)
            self.proc.settimeout(60)
            self.proc.exec_command('cd '+path+' && timeout 75 python3 -Bu conformance/standby_node.py '+str(self.slot))
            self.input = self.proc.makefile('rb')
        else:
            self.proc = subprocess.Popen([sys.executable,'-Bu',str(HERE/'standby_node.py'),str(self.slot)],
                                         stdin=subprocess.PIPE,stdout=subprocess.PIPE,cwd=self.folder)
            self.input = self.proc.stdout
        self.closed = False
        def listen():
            try:
                while True:
                    line = self.input.readline()
                    if not line:
                        break
                    self.queue.put((self.slot,json.loads(line)))
            finally:
                self.queue.put((self.slot,['exit']))
        self.reader = Thread(target=listen,daemon=True)
        self.reader.start()

    def send(self,*args):
        raw = (json.dumps(args)+'\n').encode()
        if self.remote:
            self.proc.sendall(raw)
        else:
            self.proc.stdin.write(raw)
            self.proc.stdin.flush()

    def close(self,crash=False):
        if self.closed:
            return
        self.closed = True
        try:
            if not crash:
                self.send('stop')
            self.reader.join(6)
            if self.remote:
                assert self.proc.status_event.wait(5)
                code = self.proc.recv_exit_status()
                if code:
                    raise RuntimeError(self.proc.makefile_stderr('rb').read(1024))
            else:
                code = self.proc.wait(6)
            assert code==(78 if crash else 0),code
        finally:
            if self.remote:
                self.proc.close()
            else:
                if self.proc.poll() is None:
                    self.proc.kill()
                    self.proc.wait()


def scenario(remotes=None):
    with ExitStack() as stack:
        q = Queue()
        nodes = []
        for i in range(3):
            folder = stack.enter_context(TemporaryDirectory())
            node = Link(i,q,folder,remotes[i-1] if remotes and i else None)
            nodes.append(node)
            node.start()
            stack.callback(node.close)
        def collect(name):
            got = {}
            for _ in range(3):
                i,(op,*rest) = q.get(timeout=15)
                assert op==name and i not in got,(op,i)
                got[i] = rest
            return [got[i] for i in range(3)]
        keys = collect('hello')
        agent = key(token_bytes(32))
        plan = [token_bytes(32),public(agent),public(key(token_bytes(32))),public(key(token_bytes(32))),100]
        fields = [scope(plan),'A',[bytes.fromhex(k[0]) for k in keys],[bytes.fromhex(k[1]) for k in keys[:2]]]
        group = Group(fields)
        binding = cbor([plan,fields]).hex()
        for node in nodes:
            node.send('bind',binding)
        assert collect('ready')==[[0,0,0]]*3
        actions = [message(agent,scope(plan),'consume',i,[[bytes([i])*32,n]]).hex()
                   for i,n in [(1,24),(2,8),(2,9),(3,90),(4,6)]]
        nodes[1].send('start',actions)
        nodes[0].send('start',actions)
        pulses = 0
        seen = 0
        denied = False
        unavailable = True
        blocked = False
        failed = False
        certs,events,decisions = [],[],[]
        start = monotonic()
        while monotonic()-start<38:
            i,(op,*args) = q.get(timeout=12)
            if op=='rpc':
                target,seq,raw = args
                if i==1 and target==2 and unavailable:
                    nodes[i].send('result',seq,None)
                else:
                    nodes[target].send('vote',i,seq,raw)
            elif op=='reply':
                peer,seq,value = args
                nodes[peer].send('result',seq,value)
            elif op=='pulse':
                pulses += 1
                nodes[1].send('pulse',*args)
                if pulses==1:
                    nodes[1].send('pulse',*args)  # duplicate must not extend the timeout
            elif op=='seen':
                seen += 1
                assert args[0]==seen
                if args[0]==4:
                    nodes[0].send('cut')
            elif op=='exit':
                assert i==0 and not failed
                nodes[0].close(crash=True)
                failed = True
            elif op=='suspect':
                assert i==1 and failed and args[0]>=1600
            elif op=='blocked':
                assert failed and i==1 and args==[2,'quorum'] and len(certs)==2
                blocked = True
                unavailable = False
            elif op in ('adopted','decision'):
                term,h,v = decode(bytes.fromhex(args[-1]))
                root = group.certificate(term,h,v)
                state,result = replay(plan,h)
                if i==1:
                    assert blocked
                if op=='decision':
                    assert args[0]==state.balance
                    decisions.append([args[0],args[1]])
                certs.append(args[-1])
                args = [term,len(h),state.balance]
            elif op=='continued':
                assert failed and blocked and len(certs)==7
                nodes[0].start()
            elif op=='hello':
                assert i==0 and args==keys[0]
                nodes[0].send('bind',binding)
            elif op=='ready':
                assert i==0 and args==[1,1,2]
                nodes[0].send('old')
            elif op=='old':
                nodes[1].send('probe',args[0])
                args = []
            elif op=='refusal':
                assert args==[False,'stale']
                denied = True
                nodes[1].send('return')
            elif op=='joined':
                assert denied and len(v)==3 and term==6 and len(h)==7
            else:
                raise AssertionError((i,op,args))
            if op not in ('rpc','reply','seen','pulse','hello'):
                events.append([round((monotonic()-start)*1000),i,op,args])
            if op=='joined':
                break
        assert op=='joined' and pulses>=4
        for n in nodes:
            n.send('inspect')
        final = collect('stored')
        assert final==[[6,6,7,62,state.encode().hex()]]*3
        assert decisions==[[76,['DECIDED',[1]]],[68,['REPLAY',[1]]],[68,'ID_CONFLICT'],
                           [68,['DECIDED',[0]]],[62,['DECIDED',[1]]],[62,['REPLAY',[1]]]]
        return dict(binding=binding,commits=certs,events=events,decisions=decisions,
                    root=root.hex(),final=final,pulses=pulses,hosts=3 if remotes else 1)


def check(data,path):
    with path.open('x',encoding='utf8') as f:
        json.dump(data,f,indent=2)
    subprocess.run(['node',str(HERE / 'node' / 'audit_standby.mjs'),str(path),data['root']],check=True)
    print('PASS: standby automatic recovery, blocked minority, stale leader refused, 3 matching logs',data['root'])


if __name__=='__main__':
    if not __debug__:
        raise RuntimeError('requires assertions')
    with TemporaryDirectory() as tmp:
        check(scenario(),Path(tmp)/'result.json')
