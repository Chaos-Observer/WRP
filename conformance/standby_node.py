"""One isolated W1/O1 voter per process. stdin is the lab's trusted relay."""
from pathlib import Path
from secrets import token_bytes
from threading import Thread,Event,Lock
from time import monotonic
import os,sys,json

from check_live_votes import replay,worker
from check_identity import public
from check_escrow import key
from core_wire import cbor,decode
from witness_wire import Coordinator,Group
from wrp.witness import Witness,require
from identity_log import verify

# Per-role limits for this small two-writer lab. Suspicions never authorize writes.
INTERVAL = .25
DEADLINE = 1.6
WAIT = 1.1


class Node:
    def __init__(self,slot):
        self.slot = slot
        self.path = Path.cwd()
        self.lock = Lock()
        self.halt = Event()
        self.changed = Event()
        self.seq = 0
        self.reply = None
        self.pending = Lock()
        self.started = False
        self.role = 'idle'
        self.term = 0

    def send(self,*fields):
        with self.lock:
            print(json.dumps(fields,separators=(',',':')),flush=True)

    def seed(self):
        file = self.path/'writer.seed'
        if not file.exists():
            with file.open('xb') as f:
                f.write(token_bytes(32))
        self.writer = key(file.read_bytes())
        secret = self.path/'local.seed'
        member = (public(key(secret.read_bytes())) if secret.exists()
                  else worker(self.path,cbor(['new',None])))
        self.send('hello',member.hex(),public(self.writer).hex())

    def bind(self,raw):
        self.plan,fields = decode(raw)
        self.group = Group(fields)
        if self.slot<2:
            require(public(self.writer)==self.group.writers[self.slot],'writer')
        file = self.path/'group.cbor'
        if file.exists():
            require(file.read_bytes()==raw,'config')
        else:
            worker(self.path,cbor(['bind',raw]))
        member = public(key((self.path/'local.seed').read_bytes()))
        require(member==self.group.members[self.slot],'member')
        self.store = Witness(self.path/'votes.db',self.group.config,member)
        promised,accepted,history = self.position()
        self.role = 'voter'
        self.send('ready',promised,accepted,len(history))

    def position(self):
        with self.store.transaction() as db:
            return self.store._load(db)

    def accept(self,raw):
        return worker(self.path,cbor(['vote',raw]))

    def rpc(self,index,raw):
        if index==self.slot:
            response = self.accept(raw)
        else:
            with self.pending:
                self.changed.clear()
                self.seq += 1
            self.send('rpc',index,self.seq,raw.hex())
            if not self.changed.wait(WAIT) or self.reply is None:
                raise TimeoutError
            response = bytes.fromhex(self.reply)
        ok,value = decode(response)
        if not ok:
            raise ValueError(value)
        return value

    def candidate(self,peers):
        promised = self.position()[0]
        term = max(self.term,promised)+1
        if (term-1)%2!=self.slot:
            term += 1
        self.term = term
        w = Coordinator(self.group,self.writer,self.path/'cert.cbor',self.rpc,
                        lambda history:replay(self.plan,history))
        self.role = 'recovering'
        n = w.recover(term,peers)
        self.role = 'active'
        self.send('adopted',term,n,w.commit.hex())
        return w

    def propose(self,w,raw,peers):
        state,result = w.propose(raw,peers)
        self.send('decision',state.balance,result,w.commit.hex())

    def primary(self,actions):
        w = self.candidate([0,1])
        self.propose(w,actions[0],[0,1])
        # Keep the primary alive long enough to exercise multiple heartbeat rounds.
        while not self.halt.wait(INTERVAL):
            if getattr(self,'cut',False):
                # Both voters accept. Terminate before the writer can publish the reply.
                term,history,proof = decode(w.commit)
                req = self.group.request(self.writer,term,'append',history+[actions[1]],proof)
                votes = [decode(self.rpc(i,req)) for i in (0,1)]
                self.group.certificate(term,history+[actions[1]],votes)
                (self.path/'old.request').write_bytes(req)
                os._exit(78)
            if self.position()[0]!=w.term:
                self.role = 'fenced'
                return
            self.counter = getattr(self,'counter',0)+1
            pulse = [self.group.config,self.counter,w.commit]
            self.send('pulse',self.counter,w.commit.hex(),
                      self.writer.sign(b'WRP-STANDBY-PULSE\0'+cbor(pulse)).hex())

    def standby(self,actions):
        while not self.halt.wait(.05):
            if self.last is None or monotonic()-self.last<DEADLINE:
                continue
            break
        if self.halt.is_set():
            return
        self.send('suspect',round((monotonic()-self.last)*1000))
        while not self.halt.is_set():
            try:
                w = self.candidate([1,2])
                break
            except (TimeoutError,ConnectionError,ValueError) as exc:
                self.role = 'fenced'
                self.send('blocked',self.term,str(exc))
                if self.halt.wait(.65):
                    return
        if self.halt.is_set():
            return
        # Client-signed queue already present before failure. The driver sends no election command.
        for entry in actions[1:]:
            self.propose(w,entry,[1,2])
        self.send('continued')
        while not self.halt.wait(.15):
            if not getattr(self,'returned',False):
                continue
            w = self.candidate([1,2,0])
            self.propose(w,actions[-1],[1,2,0])
            self.send('joined')
            return

    def run(self,actions):
        try:
            (self.primary if self.slot==0 else self.standby)(actions)
        except Exception as exc:
            self.role = 'fenced'
            self.send('failure',type(exc).__name__,str(exc))

    def command(self,msg):
        op,*args = msg
        if op=='bind':
            self.bind(bytes.fromhex(args[0]))
        elif op=='start':
            require(self.slot<2 and not self.started,'start')
            self.started = True
            self.last = None
            self.pulses = 0
            Thread(target=self.run,args=([bytes.fromhex(a) for a in args[0]],),daemon=True).start()
        elif op=='pulse':
            n,hex_cert,signature = args
            if self.slot==1 and self.started and self.term==0 and type(n) is int and n>self.pulses:
                verify(self.group.writers[0],b'WRP-STANDBY-PULSE\0',
                       [self.group.config,n,bytes.fromhex(hex_cert)],bytes.fromhex(signature))
                t,h,p = decode(bytes.fromhex(hex_cert))
                self.group.certificate(t,h,p)
                require(t==1 and self.position()[0]==1,'heartbeat term')
                self.last = monotonic()
                self.pulses = n
                self.send('seen',self.pulses)
        elif op=='vote':
            sender,n,raw = args
            self.send('reply',sender,n,self.accept(bytes.fromhex(raw)).hex())
        elif op=='result':
            n,value = args
            with self.pending:
                if n==self.seq and not self.changed.is_set():
                    self.reply = value
                    self.changed.set()
        elif op=='cut':
            self.cut = True
        elif op=='return':
            self.returned = True
        elif op=='old':
            self.send('old',(self.path/'old.request').read_bytes().hex())
        elif op=='probe':
            self.send('refusal',*decode(self.accept(bytes.fromhex(args[0]))))
        elif op=='inspect':
            promised,accepted,history = self.position()
            state,_ = replay(self.plan,history)
            self.send('stored',promised,accepted,len(history),state.balance,state.encode().hex())
        else:
            raise ValueError(op)

    def main(self):
        self.seed()
        for line in sys.stdin.buffer:
            msg = json.loads(line)
            if msg==['stop']:
                break
            self.command(msg)
        self.halt.set()


if __name__=='__main__':
    Node(int(sys.argv[1])).main()
