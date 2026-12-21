"""Three-member recovery lab. A leaves, B and C run a bounded direct session."""
from contextlib import ExitStack, closing
from getpass import getpass
from hashlib import sha256
import hmac
import json
import os
from pathlib import Path
import sys
from tempfile import TemporaryDirectory
from threading import Thread
from uuid import uuid4

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from check_quorum import persist, verified, vote_input
from check_replicas import command, python_step, view
from check_craft import audit, OP
from core_wire import cbor
from craft_domain import connect, initialize
from ssh_quorum import Host, Stdio, encode, decode, LIMIT
from ipv6_transport import connect6, endpoint, login, tcp6, validate_targets


def canonical(obj):
    return json.dumps(obj, sort_keys=True, separators=(',', ':'))


def identity(path):
    path=path/'peer.key'
    if not path.exists():
        with path.open('xb') as file:
            file.write(os.urandom(32))
    key=Ed25519PrivateKey.from_private_bytes(path.read_bytes())
    return key,key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)


class Replica:
    def __init__(self, folder, name, members):
        self.key, pub=identity(folder)
        if set(members)!=set('ABC') or len(set(members.values()))!=3 or members[name]!=pub:
            raise ValueError('invalid configuration')
        self.folder=folder
        self.name=name
        self.keys={n:Ed25519PublicKey.from_public_bytes(key) for n,key in members.items()}
        self.config=sha256(cbor(members)).digest()
        self.db=connect(folder/'peer.db')
        self.db.executescript("""
          PRAGMA journal_mode=WAL;
          CREATE TABLE IF NOT EXISTS votes(slot INTEGER PRIMARY KEY,promise INTEGER,ballot INTEGER,entry TEXT);
          CREATE TABLE IF NOT EXISTS decisions(slot INTEGER PRIMARY KEY,packet BLOB NOT NULL);
          CREATE TABLE IF NOT EXISTS settings(config BLOB PRIMARY KEY);
        """)
        old=self.db.execute('SELECT config FROM settings').fetchone()
        if old and old[0]!=self.config:
            self.close()
            raise ValueError('membership changed')
        self.db.execute('INSERT OR IGNORE INTO settings VALUES(?)',(self.config,))

    def close(self):
        self.db.close()

    def vote(self,kind,slot,number,entry=None):
        if kind not in ('prepare','accept'):
            raise ValueError('bad vote')
        prior=self.db.execute('SELECT packet FROM decisions WHERE slot=?',(slot,)).fetchone()
        if prior:
            return ['DECIDED',self.verify(decode(prior[0]),slot)]
        reply=persist(self.db,kind,slot,number,entry)
        if reply=='ACK':
            data=vote_input(self.config,slot,number,entry)
            return [self.name,self.key.sign(data)]
        return reply

    def verify(self,packet,expected):
        slot,ballot,entry,proof=packet
        if slot!=expected or not verified(self.keys,vote_input(self.config,slot,ballot,entry),proof):
            raise ValueError('invalid decision certificate')
        return entry

    def learn(self,packet):
        slot=packet[0]
        entry=self.verify(packet,slot)
        with self.db:
            self.db.execute('BEGIN IMMEDIATE')
            prior=self.db.execute('SELECT packet FROM decisions WHERE slot=?',(slot,)).fetchone()
            if prior:
                if self.verify(decode(prior[0]),slot)!=entry:
                    raise ValueError('fork')
                return
            if self.db.execute('SELECT count(*) FROM decisions').fetchone()[0]+1!=slot:
                raise ValueError('gap')
            self.db.execute('INSERT INTO decisions VALUES(?,?)',(slot,encode(packet)))

    def history(self):
        result=[]
        for row in self.db.execute('SELECT packet FROM decisions ORDER BY slot'):
            packet=decode(row[0])
            self.verify(packet,len(result)+1)
            result.append(packet)
        return result

    def projection(self):
        # Replay only checked records into an isolated projection, never publish side effects.
        history=self.history()
        path=self.folder/(uuid4().hex+'.db')
        initialize(path)
        replies=[python_step(path,json.loads(p[2])) for p in history]
        audit(path)
        state=view(path)
        if len(history)==4:
            assert replies[0]!= 'INVALID' and replies[0]==replies[2]
            assert replies[1]==replies[3]=='COMPLETED'
            assert state[0]==[[0,1,1]] and state[2]==[[OP]]
            assert len(state[1])==1 and len(state[3])==len(state[4])==2
        return [len(history),sha256(encode([replies,state])).hexdigest()]


class Session:
    # One fresh secret per run, assigned via pinned SSH. Only public lab data travels here.
    def __init__(self,sock,secret,sender):
        self.sock=sock
        self.reader=sock.makefile('rb')
        self.secret=secret
        self.role=sender
        self.index=0

    def tag(self,sender,data):
        return hmac.digest(self.secret,sender.encode()+self.index.to_bytes(8,'big')+data,'sha256')

    def send(self,obj):
        data=encode(obj)
        self.sock.sendall(self.tag(self.role,data).hex().encode()+data)
        self.index+=1

    def recv(self):
        raw=self.reader.readline(LIMIT+1)
        if len(raw)>LIMIT or len(raw)<=64:
            raise ValueError('missing frame')
        tag=self.tag('C' if self.role=='B' else 'B',raw[64:])
        if not hmac.compare_digest(raw[:64],tag.hex().encode()):
            raise ValueError('invalid peer authentication')
        self.index+=1
        return decode(raw[64:])


def exchange(replica, sock, secret):
    sock.settimeout(10)
    peer=Session(sock,secret,replica.name)
    with closing(peer.reader):
        if replica.name=='C':
            for slot in range(1,5):
                kind,n,b,entry=peer.recv()
                if (kind,n,b,entry)!=('prepare',slot,2,None):
                    raise ValueError('unexpected prepare')
                peer.send(replica.vote(kind,n,b))
                kind,n,b,entry=peer.recv()
                if (kind,n,b)!=('accept',slot,2):
                    raise ValueError('unexpected accept')
                peer.send(replica.vote(kind,n,b,entry))
                replica.learn(peer.recv())
                peer.send(replica.projection())
            return
        for slot,req in enumerate([command('competing'),dict(kind='finish',op=OP),
                                   command(),dict(kind='finish',op=OP)],1):
            peer.send(['prepare',slot,2,None])
            votes=[replica.vote('prepare',slot,2),peer.recv()]
            accepted,previous=max(votes,key=lambda pair:pair[0])
            entry=previous if accepted else canonical(req)
            if slot==1:
                assert entry==canonical(command()) and accepted==1
            peer.send(['accept',slot,2,entry])
            proof=[replica.vote('accept',slot,2,entry),peer.recv()]
            packet=[slot,2,entry,proof]
            replica.learn(packet)
            peer.send(packet)
            assert peer.recv()==replica.projection()


def remote():
    io=Stdio()
    folder=Path.cwd()
    io.send(identity(folder)[1])
    name,members,secret,bind=io.recv()
    with closing(Replica(folder,name,members)) as replica:
        if name=='B':
            assert replica.vote('prepare',1,1)==(0,None)
            io.send(replica.vote('accept',1,1,canonical(command())))
        io.send('ready')
        start=io.recv()
        if start=='listen':
            with tcp6() as listener:
                listener.settimeout(9)
                listener.bind((endpoint(bind),0))
                listener.listen(1)
                io.send(listener.getsockname()[1])
                sock,peer_addr=listener.accept()
                try:
                    endpoint(peer_addr[0])
                except ValueError:
                    sock.close()
                    raise
        else:
            sock=connect6(*start,timeout=6)
        with sock:
            exchange(replica,sock,secret)
    with closing(Replica(folder,name,members)) as restored:
        io.send([restored.projection(),restored.history()])


class PeerHost(Host):
    def launch(self):
        self.sftp.put(str(Path(__file__)),self.folder+'/peer_recovery.py')
        self.writer,self.reader,self.errors=self.client.exec_command(
            'cd '+self.folder+' && umask 077 && exec timeout 50s python3 -Bu peer_recovery.py --worker',
            timeout=35)
        self.channel=self.reader.channel
        return self.receive()


def check_rejoin(root,members,records):
    assert len(records)==4
    with closing(Replica(root,'A',members)) as a:
        assert a.history()==[]
        for index,record in enumerate(records,1):
            a.verify(record,index)
        for bad in [records[1], [1,2,records[0][2]+' ',records[0][3]],
                    [1,2,records[0][2],records[0][3][:1]]]:
            try:
                a.learn(bad)
            except ValueError:
                pass
            else:
                raise AssertionError('bad replay accepted')
        assert a.history()==[]
        for packet in records:
            a.learn(packet)
            a.learn(packet)
        assert a.vote('prepare',1,3)==['DECIDED',canonical(command())]
        assert a.vote('accept',1,3,canonical(command('other')))[0]=='DECIDED'
    with closing(Replica(root,'A',members)) as a:
        return a.projection()


def offline(root,members):
    with closing(Replica(root,'A',members)) as a:
        assert a.vote('prepare',1,1)==(0,None)
        assert a.vote('accept',1,1,canonical(command()))[0]=='A'
        assert a.history()==[]


def local(root):
    folders={n:root/n for n in 'ABC'}
    for folder in folders.values():
        folder.mkdir()
    members={n:identity(path)[1] for n,path in folders.items()}
    offline(folders['A'],members)
    secret=os.urandom(32)
    with closing(Replica(folders['B'],'B',members)) as b, closing(Replica(folders['C'],'C',members)) as c:
        b.vote('prepare',1,1)
        b.vote('accept',1,1,canonical(command()))
        with tcp6() as listener:
            listener.bind(('::1',0))
            listener.listen(1)
            left=tcp6()
            left.connect(listener.getsockname())
            right,_=listener.accept()
        with left,right:
            def receive():
                with closing(Replica(folders['C'],'C',members)) as peer:
                    exchange(peer,right,secret)
            thread=Thread(target=receive)
            thread.start()
            exchange(b,left,secret)
            thread.join(12)
            assert not thread.is_alive()
        assert b.history()==c.history()
        assert b.projection()==c.projection()==check_rejoin(folders['A'],members,b.history())
        b.db.execute("UPDATE decisions SET packet=? WHERE slot=1",
                     (encode([1,2,'changed',b.history()[0][3]]),))
        try:
            b.projection()
        except ValueError:
            print('PASS local peer exchange, rejoin, corrupt stored certificate refused')
        else:
            raise AssertionError('corrupt replay')


def live(root):
    validate_targets(sys.argv[1:5:2])
    passwords=[getpass('Password %d -> '%i) for i in (1,2)]
    with ExitStack() as stack:
        hosts={n:PeerHost(stack,addr,pin,pw) for n,addr,pin,pw in
               zip('BC',sys.argv[1:5:2],sys.argv[2:5:2],passwords)}
        del passwords
        addresses=dict(zip('BC',[login(a)[1] for a in sys.argv[1:5:2]]))
        members={'A':identity(root)[1]}
        members.update({n:h.launch() for n,h in hosts.items()})
        secret=os.urandom(32)
        for n,h in hosts.items():
            h.send([n,members,secret,addresses[n]])
        offline(root,members)
        assert hosts['B'].receive()[0]=='B'
        assert all(h.receive()=='ready' for h in hosts.values())
        listener,client=('C','B') if '--reverse' in sys.argv else ('B','C')
        hosts[listener].send('listen')
        port=hosts[listener].receive()
        hosts[client].send([addresses[listener],port])
        print('A closed. Waiting for direct peer exchange',client,'to',listener)
        results=[hosts[n].receive() for n in (client,listener)]
        assert results[0]==results[1]
        summary,records=results[0]
        assert check_rejoin(root,members,records)==summary
        print('PASS direct B+C majority, 4 persisted certificates, A replay, 1 panel')
        print('State digest',summary[1])


if __name__=='__main__':
    if not __debug__:
        raise SystemExit('assertions required')
    if sys.argv[1:]==['--worker']:
        remote()
    else:
        with TemporaryDirectory() as tmp:
            if len(sys.argv)==1:
                local(Path(tmp))
            elif len(sys.argv) in (5,6):
                live(Path(tmp))
            else:
                raise SystemExit('use two user@host SHA256:pin pairs, optional --reverse')
