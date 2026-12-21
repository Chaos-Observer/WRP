"""Direct two-survivor W1 experiment. Only the bootstrap process uses SSH."""
from contextlib import closing
from hashlib import sha256
from pathlib import Path
from secrets import token_bytes
import json,os,socket,sys
from time import monotonic,sleep

from check_live_votes import Group,Coordinator,Witness,key,public,cbor,decode,worker,replay,message,scope,require
from identity_log import verify
from peer_tls import context
from wrp.liveness import HeartbeatWindow

ROOT = Path.cwd()
ALPN = 'wrp-direct-test/1'
LIVE = b'WRP-DIRECT-AFTER\0'
PULSE = b'WRP-DIRECT-PULSE\0'
LIMIT = 65536
NAMES = ['reader.test','writer.test','guest.test']


def send(stream,value):
    raw = cbor(value)
    require(0<len(raw)<=LIMIT,'frame')
    stream.sendall(len(raw).to_bytes(4,'big')+raw)


def receive(stream,window=None):
    def read(n):
        buf = bytearray()
        while len(buf)<n:
            if window is not None:
                window.arm(stream)
            part = stream.recv(n-len(buf))
            if not part:
                raise EOFError
            buf.extend(part)
        return bytes(buf)
    n = int.from_bytes(read(4),'big')
    require(0<n<=LIMIT,'frame')
    result = decode(read(n))
    if window is not None:
        window.arm(stream)
    return result


def initialize(slot):
    member = worker(ROOT,cbor(['new',None]))
    with (ROOT/'role.seed').open('xb') as out:
        out.write(token_bytes(32))
    return [member.hex(),public(key((ROOT/'role.seed').read_bytes())).hex()]


class Endpoint:
    def __init__(self,slot):
        self.slot = slot
        self.signer = key((ROOT/'role.seed').read_bytes())
        info = json.loads((ROOT/'config.json').read_text())
        self.fault = info.get('fault','exit')
        require(self.fault in ('exit','silent','partial','rotate'),'fault')
        self.binding = bytes.fromhex(info['binding'])
        self.plan,self.fields = decode(self.binding)
        self.group = Group(self.fields)
        self.pins = info['pins']
        self.address = (info['host'],info['port'])
        self.secret = key((ROOT/'local.seed').read_bytes())
        require(self.group.members[slot]==public(self.secret),'member')
        require(public(self.signer)==(self.plan[1] if slot==2 else self.group.writers[slot]),'role')
        if not (ROOT/'group.cbor').exists():
            worker(ROOT,cbor(['bind',self.binding]))
        require((ROOT/'group.cbor').read_bytes()==self.binding,'binding')
        self.log = Witness(ROOT/'votes.db',self.group.config,public(self.secret))
        self.streams = {}
        self.events = []
        self.adoptions = []
        self.zero = monotonic()
        name = NAMES[slot]
        self.ctx = context(name+'.pem',name+'.key','ca.pem',server=slot==1,protocol=ALPN)

    def event(self,label,*values):
        self.events.append([round((monotonic()-self.zero)*1000),label,*values])

    def pin(self,stream):
        require(stream.version()=='TLSv1.3' and stream.selected_alpn_protocol()==ALPN,'protocol')
        fp = sha256(stream.getpeercert(binary_form=True)).hexdigest()
        require(fp in self.pins,'peer')
        return self.pins.index(fp)

    def connect(self):
        raw = socket.create_connection(self.address,timeout=12)
        with closing(raw):
            s = self.ctx.wrap_socket(raw,server_hostname=NAMES[1])
        try:
            require(self.pin(s)==1,'server')
            return s
        except BaseException:
            s.close()
            raise

    def accept(self,listener,expected):
        until = monotonic()+18
        while monotonic()<until:
            listener.settimeout(until-monotonic())
            raw,_ = listener.accept()
            with closing(raw):
                raw.settimeout(6)
                try:
                    s = self.ctx.wrap_socket(raw,server_side=True)
                except OSError:
                    continue
            try:
                i = self.pin(s)
                require(i in expected,'peer order')
                s.settimeout(12)
                self.streams[i] = s
                self.event('tls',i)
                return i
            except ValueError:
                s.close()
        raise TimeoutError

    def vote(self,raw):
        return worker(ROOT,cbor(['vote',raw]))

    def rpc(self,i,raw):
        if self.fault=='rotate' and i==self.slot:
            _,verb,_ = self.group.inspect(raw)
            if verb=='adopt':
                self.adoptions.append(raw)
        if self.slot==i:
            result = self.vote(raw)
        else:
            s = self.streams[i]
            send(s,['vote',raw])
            try:
                result = receive(s)
            except EOFError as exc:
                raise ConnectionError from exc
        ok,value = decode(result)
        if not ok:
            raise ValueError(value)
        return value

    def writer(self):
        return Coordinator(self.group,self.signer,ROOT/'commit.cbor',self.rpc,
                           lambda history:replay(self.plan,history))

    def position(self):
        with self.log.transaction() as db:
            promised,accepted,h = self.log._load(db)
        state,_ = replay(self.plan,h)
        return [promised,accepted,len(h),state.balance,state.encode().hex()]

    def primary(self):
        with self.connect() as s:
            self.streams[1] = s
            send(s,['initial'])
            first,second = receive(s)
            w = self.writer()
            w.recover(1,[0,1])
            initial = w.commit
            state,_ = w.propose(first,[0,1])
            require(state.balance==76,'balance')
            send(s,['base',initial,w.commit])
            for n in range(1,4):
                body = [self.group.config,n,w.commit]
                send(s,['pulse',body,self.signer.sign(PULSE+cbor(body))])
                require(receive(s)==n,'heartbeat')
                sleep(.15)
            term,h,p = decode(w.commit)
            raw = self.group.request(self.signer,term,'append',h+[second],p)
            votes = [decode(self.rpc(i,raw)) for i in (0,1)]
            self.group.certificate(term,h+[second],votes)
            (ROOT/'old.cbor').write_bytes(raw)
            if self.fault=='exit':
                os._exit(78)
            if self.fault=='partial':
                s.sendall((120).to_bytes(4,'big')+b'x')
                sleep(2.1)
                return
            # Remain connected without heartbeats. Retry on the same TLS session.
            require(receive(s)==['resume'],'resume')
            send(s,['return',raw])
            self.witness(s)

    def witness(self,s,cut=False):
        while True:
            msg = receive(s)
            if msg[0]=='vote':
                result = self.vote(msg[1])
                if cut:
                    require(decode(result)[0] is True,'prepare')
                    return
                send(s,result)
            elif msg[0]=='fresh' and self.slot==2:
                _,cert,nonce = msg
                term,h,p = decode(cert)
                self.group.certificate(term,h,p)
                require(term==4 and h==self.initial and len(nonce)==32,'adoption')
                # Issue the remaining commands only after verifying the new majority.
                actions = [self.spend(2,9),self.spend(3,90),self.spend(4,6)]
                body = [self.group.config,cert,nonce,actions]
                send(s,[actions,self.signer.sign(LIVE+cbor(body))])
            elif msg[0]=='handover' and self.slot==0 and self.fault=='rotate':
                self.take_turn(s,*msg[1:])
            elif msg[0]=='issue' and self.slot==2 and self.fault=='rotate':
                _,cert,seq,units = msg
                self.group.certificate(*decode(cert))
                send(s,self.spend(seq,units))
            elif msg==['finish']:
                send(s,self.position())
                return
            else:
                raise ValueError('unexpected message')

    def take_turn(self,s,prior,action):
        # The returning writer must adopt the current certified prefix before appending.
        previous,h,p = decode(prior)
        self.group.certificate(previous,h,p)
        require(previous>=self.position()[0] and previous%2==0,'handover term')
        self.streams[1] = s
        w = self.writer()
        require(w.recover(previous+1,[0,1])==len(h),'handover length')
        require(decode(w.commit)[1]==h,'handover prefix')
        adopted = w.commit
        state,result = w.propose(action,[0,1])
        require(result==('DECIDED',(1,)),'spend')
        send(s,['complete',adopted,w.commit,self.adoptions[-1]])

    def delegate(self,w,action,certs):
        # Participant 2 remains a member but misses this round.
        peer = self.streams[0]
        send(peer,['handover',w.commit,action])
        while True:
            msg = receive(peer)
            if msg[0]=='vote':
                send(peer,self.vote(msg[1]))
                continue
            kind,adopted,commit,request = msg
            require(kind=='complete','return')
            break
        term,h,_ = decode(w.commit)
        t,verb,selected = self.group.inspect(request)
        require(t==term+1 and verb=='adopt' and selected==h,'wrong adoption')
        for raw,history in ((adopted,h),(commit,h+[action])):
            current,entries,proof = decode(raw)
            require(current==t and entries==history,'rotation')
            self.group.certificate(current,entries,proof)
        # Old writer has a real certificate but its term must now be fenced.
        old = self.group.request(self.signer,term,'append',h+[action],decode(w.commit)[2])
        require(decode(self.vote(old))==[False,'stale'],'old writer')
        w.state = 'FENCED'
        self.adoptions.append(request)
        certs.extend([adopted,commit])
        self.event('handover',t,len(h)+1,self.position()[3])

    def spend(self,i,n):
        return message(self.signer,scope(self.plan),'consume',i,[[bytes([i])*32,n]])

    def agent(self):
        self.initial = [self.spend(1,24),self.spend(2,8)]
        with self.connect() as s:
            send(s,self.initial)
            self.witness(s,cut=True)
        with self.connect() as s:
            self.witness(s)

    def rejoin(self):
        with self.connect() as s:
            send(s,['return',(ROOT/'old.cbor').read_bytes()])
            self.witness(s)

    def serve(self,host):
        with socket.create_server((host,0),family=socket.AF_INET6 if ':' in host else socket.AF_INET) as listener:
            print(listener.getsockname()[1],flush=True)
            try:
                return self.backup(listener)
            finally:
                for s in self.streams.values():
                    s.close()

    def backup(self,listener):
        first = self.accept(listener,[0,2])
        self.accept(listener,[2-first])
        initial = receive(self.streams[2])
        primary = self.streams[0]
        require(receive(primary)==['initial'],'initial')
        send(primary,initial)
        window = HeartbeatWindow(1,1.6)
        reason = 'primary-eof'
        certs = []
        while True:
            try:
                msg = receive(primary,window)
            except TimeoutError:
                reason = 'heartbeat-timeout'
                break
            except (EOFError,ConnectionResetError):
                break
            if msg[0]=='vote':
                response = self.vote(msg[1])
                if self.fault=='rotate' and self.group.inspect(msg[1])[1]=='adopt':
                    self.adoptions.append(msg[1])
                window.arm(primary)
                send(primary,response)
            elif msg[0]=='base':
                for cert in msg[1:]:
                    self.group.certificate(*decode(cert))
                    certs.append(cert)
            elif msg[0]=='pulse':
                _,body,sig = msg
                verify(self.group.writers[0],PULSE,body,sig)
                config,counter,cert = body
                require(config==self.group.config and cert==certs[-1],'pulse')
                term,_,_ = decode(cert)
                require(window.pulse(term,counter),'pulse order')
                self.event('pulse',counter)
                window.arm(primary)
                send(primary,counter)
            else:
                raise ValueError('primary')
        require(window.counter==3 and len(certs)==2,'primary incomplete')
        # The detector never needs to know whether the transport closed or timed out.
        self.event(reason)
        if self.fault not in ('silent','rotate'):
            primary.close()
        sleep(window.remaining())
        self.event('suspect')
        def campaign(peers):
            term = self.position()[0]+1
            if term%2:
                term += 1
            w = self.writer()
            n = w.recover(term,peers)
            certs.append(w.commit)
            self.event('adopted',term,n)
            return w
        try:
            campaign([1,2])
        except ValueError as exc:
            require(str(exc)=='quorum','expected lost reply')
            self.event('no-quorum')
        else:
            raise AssertionError('minority active')
        self.streams[2].close()
        self.accept(listener,[2])
        w = campaign([1,2])
        nonce = token_bytes(32)
        b = self.streams[2]
        send(b,['fresh',w.commit,nonce])
        actions,sig = receive(b)
        verify(self.plan[1],LIVE,[self.group.config,w.commit,nonce,actions],sig)
        self.event('fresh-signed-batch')
        results = []
        for action in [initial[1],*actions]:
            state,outcome = w.propose(action,[1,2])
            certs.append(w.commit)
            results.append([state.balance,outcome])
            self.event('decision',state.balance)
        require(state.balance==62 and state.last==4,'continued')
        print('continued',flush=True)
        if self.fault in ('silent','rotate'):
            primary.settimeout(10)
            send(primary,['resume'])
            self.event('same-session')
        else:
            self.accept(listener,[0])
        kind,old = receive(self.streams[0])
        require(kind=='return' and decode(self.vote(old))==[False,'stale'],'fence')
        self.event('stale-refused')
        w = campaign([1,2,0])
        tail = actions[-1]
        if self.fault=='rotate':
            for seq,units in [(5,7),(6,3),(7,11)]:
                send(b,['issue',w.commit,seq,units])
                tail = receive(b)
                self.delegate(w,tail,certs)
                w = campaign([1,2])
                state,again = w.propose(tail,[1,2])
                require(again==('REPLAY',(1,)),'retry')
                certs.append(w.commit)
                self.event('recovered',w.term,seq,state.balance)
            w = campaign([1,2,0])
        state,again = w.propose(tail,[1,2,0])
        expected = [14,14,13,41] if self.fault=='rotate' else [6,6,7,62]
        require(again==('REPLAY',(1,)) and state.balance==expected[3],'replay')
        certs.append(w.commit)
        final = [self.position()]
        for i in (0,2):
            send(self.streams[i],['finish'])
            final.append(receive(self.streams[i]))
        require(final==[[*expected,state.encode().hex()]]*3,'matching state')
        self.event('joined')
        root = self.group.certificate(*decode(w.commit))
        return dict(adoptions=[x.hex() for x in self.adoptions],fault=self.fault,binding=self.binding.hex(),commits=[c.hex() for c in certs],
                    challenge=nonce.hex(),batch_signature=sig.hex(),events=self.events,
                    final=final,results=results,root=root.hex())


if __name__=='__main__':
    op,slot = sys.argv[1],int(sys.argv[2])
    if op=='new':
        print(json.dumps(initialize(slot)))
    else:
        node = Endpoint(slot)
        if op=='serve':
            print(json.dumps(node.serve(sys.argv[3])),flush=True)
        else:
            {'agent':node.agent,'primary':node.primary,'return':node.rejoin}[op]()
