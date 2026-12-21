"""Three local durable Paxos acceptors and Craft learners. Trusted test pipes only.

The driver controls proposals and delivery, not the choice of accepted value.
Each child owns one persistent log. Craft databases are disposable projections.
"""
from contextlib import closing
import json
from multiprocessing import get_context
from pathlib import Path
from tempfile import TemporaryDirectory
from uuid import uuid4

from check_replicas import command, python_step, view
from check_craft import audit, OP
from craft_domain import connect, initialize
from hashlib import sha256
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from core_wire import unpack, NOW, WORLD, DOMAIN, cbor


def vote_input(config, slot, ballot, entry):
    return b'WRP-LAB-VOTE-1\x00' + cbor([WORLD, DOMAIN, 'history-1', config,
                                       slot, ballot, sha256(entry.encode()).digest()])


def verified(keys, data, proof):
    seen = set()
    for name, signature in proof:
        if name not in keys or name in seen:
            return False
        try:
            keys[name].verify(signature, data)
        except InvalidSignature:
            return False
        seen.add(name)
    return len(seen) >= 2


def persist(db, action, slot, ballot, value):
    # One Paxos instance per log slot. Ballots in the harness are globally unique
    # per proposal within each slot, and never recycled after a proposer dies.
    with db:
        db.execute("BEGIN IMMEDIATE")
        db.execute("INSERT OR IGNORE INTO votes VALUES(?,0,0,NULL)", (slot,))
        promised, accepted, prior = db.execute(
            "SELECT promise,ballot,entry FROM votes WHERE slot=?", (slot,)).fetchone()
        if ballot < promised:
            return 'STALE'
        if action == 'prepare':
            db.execute("UPDATE votes SET promise=? WHERE slot=?", (ballot, slot))
            return accepted, prior
        if action != 'accept' or ballot != promised:
            return 'NEED_PREPARE'
        if accepted == ballot and prior != value:
            return 'CONFLICT'
        db.execute("UPDATE votes SET ballot=?,entry=? WHERE slot=?", (ballot,value,slot))
        return 'ACK'


def worker(directory, pipe, seed, members):
    signing_key=Ed25519PrivateKey.from_private_bytes(seed)
    keys={n:Ed25519PublicKey.from_public_bytes(key) for n,key in members.items()}
    config=sha256(cbor(members)).digest()
    # On restart replay only contiguous chosen entries, never speculative votes.
    path = directory/(uuid4().hex+'.db')
    initialize(path)
    with closing(connect(directory/'journal.db')) as db, pipe:
        db.executescript("""
            PRAGMA journal_mode=WAL;
            CREATE TABLE IF NOT EXISTS votes(
              slot INTEGER PRIMARY KEY,promise INTEGER,ballot INTEGER,entry TEXT);
            CREATE TABLE IF NOT EXISTS chosen(slot INTEGER PRIMARY KEY,entry TEXT);
        """)
        results = []

        def catch_up():
            while True:
                row=db.execute('SELECT entry FROM chosen WHERE slot=?',(len(results)+1,)).fetchone()
                if not row:
                    break
                results.append(python_step(path,json.loads(row[0])))

        catch_up()
        pipe.send('READY')
        while True:
            action, slot, ballot, entry=pipe.recv()
            if action=='stop':
                return
            if action=='inspect':
                audit(path)
                reply=(results,view(path))
            elif action=='learn':
                entry,proof=entry
                if not verified(keys,vote_input(config,slot,ballot,entry),proof):
                    pipe.send('BAD_PROOF')
                    continue
                with db:
                    db.execute("BEGIN IMMEDIATE")
                    db.execute("INSERT OR IGNORE INTO chosen VALUES(?,?)",(slot,entry))
                    prior=db.execute("SELECT entry FROM chosen WHERE slot=?",(slot,)).fetchone()
                    if prior!=(entry,):
                        raise RuntimeError('conflicting decisions')
                catch_up()
                reply=len(results)
            else:
                reply=persist(db,action,slot,ballot,entry)
                if reply=='ACK':
                    reply=signing_key.sign(vote_input(config,slot,ballot,entry))
            pipe.send(reply)


class Cluster:
    def __init__(self, root):
        self.root=root
        self.nodes={}
        keys={n:Ed25519PrivateKey.generate() for n in 'ABC'}
        self.seeds={n:key.private_bytes_raw() for n,key in keys.items()}
        self.members={n:key.public_key().public_bytes_raw() for n,key in keys.items()}
        self.proofs={}

    def start(self, name):
        directory=self.root/name
        directory.mkdir(exist_ok=True)
        ctx=get_context('spawn')
        parent, child=ctx.Pipe()
        proc=ctx.Process(target=worker,args=(directory,child,self.seeds[name],self.members))
        proc.start()
        child.close()
        self.nodes[name]=(proc,parent)
        assert parent.poll(15) and parent.recv()=='READY'

    def call(self, node, action, slot=0, ballot=0, entry=None):
        proc,pipe=self.nodes[node]
        pipe.send((action,slot,ballot,entry))
        if not pipe.poll(10):
            raise TimeoutError((node,action,proc.exitcode))
        return pipe.recv()

    def stop(self, node, hard=False):
        proc,pipe=self.nodes[node]
        if hard:
            proc.kill()
        elif proc.is_alive():
            pipe.send(('stop',0,0,None))
        proc.join(5)
        if proc.is_alive():
            proc.kill()
            proc.join()
        pipe.close()
        del self.nodes[node]
        if not hard and proc.exitcode:
            raise RuntimeError((node,proc.exitcode))

    def propose(self, slot, ballot, req, reachable, *, deliveries=None, interrupt=False):
        replies={}
        for node in set(reachable):
            result=self.call(node,'prepare',slot,ballot)
            if result!='STALE':
                replies[node]=result
        if len(replies)<2:
            return None
        accepted,previous=max(replies.values(),key=lambda r:r[0])
        entry=previous if accepted else json.dumps(req,sort_keys=True)
        votes=[]
        for n in replies:
            acknowledgement=self.call(n,'accept',slot,ballot,entry)
            if isinstance(acknowledgement,bytes):
                votes.append((n,acknowledgement))
        if len(votes)<2 or interrupt:
            return None
        self.proofs[slot]=(ballot,entry,votes)
        for node in (reachable if deliveries is None else deliveries):
            assert isinstance(self.deliver(node,slot),int)
        return entry

    def deliver(self,node,slot):
        ballot,entry,proof=self.proofs[slot]
        return self.call(node,'learn',slot,ballot,(entry,proof))


def scenario(c):
    for node in 'ABC':
        c.start(node)
    # A single reachable member or duplicate response cannot authorize a debit.
    assert c.propose(1,1,command('minority'),'AA') is None
    assert c.call('A','inspect')[1][0]==[[3,1,1]]
    assert c.propose(1,2,command(),'AB',interrupt=True) is None
    assert c.call('B','inspect')[0]==[]
    c.stop('A',hard=True)
    # No saved decision from the earlier coordinator: recover via intersection B.
    one=c.propose(1,3,command('competitor'),'BC',deliveries='B')
    assert json.loads(one)==command()
    assert c.call('B','accept',1,2,one)=='STALE'
    assert c.call('C','accept',1,3,'different')=='CONFLICT'
    assert c.call('B','inspect')[1][0]==[[0,1,1]]
    ballot,entry,proof=c.proofs[1]
    bad_sig=bytes([proof[1][1][0]^1])+proof[1][1][1:]
    for pos,number,data,cert in (
            (1,ballot,entry,proof[:1]),
            (1,ballot,entry,proof[:1]*2),
            (1,ballot,entry,[proof[0],('D',proof[1][1])]),
            (1,ballot,entry,[proof[0],(proof[1][0],bad_sig)]),
            (1,ballot,entry+' ',proof),
            (2,ballot,entry,proof),
            (1,ballot+1,entry,proof)):
        assert c.call('C','learn',pos,number,(data,cert))=='BAD_PROOF'
        assert c.call('C','inspect')[0]==[]
    two=c.propose(2,4,dict(kind='revoke'),'BC')
    assert c.call('C','inspect')[0]==[]  # gap at slot 1
    assert c.deliver('C',1)==2
    assert c.deliver('C',1)==2
    assert c.call('C','inspect')==c.call('B','inspect')
    c.start('A')
    assert c.call('A','inspect')[0]==[]
    assert c.propose(1,2,command('stale'),'AB') is None
    assert c.propose(1,5,command('other'),'AC')==one
    assert c.propose(2,6,dict(kind='finish',op=OP),'AB')==two
    c.propose(3,7,dict(kind='finish',op=OP),'ABC')
    assert c.call('A','inspect')[0][-1]=='REVOKED'
    assert c.call('A','inspect')[1][0]==[[3,2,1]]
    # New authorization. Finish chosen, but the notification is lost again.
    c.propose(4,8,command('panel',epoch=2),'ABC')
    finish=dict(kind='finish',op='panel')
    assert c.propose(5,9,finish,'AC',interrupt=True) is None
    c.stop('C',hard=True)
    five=c.propose(5,10,dict(kind='cancel',op='panel'),'AB')
    assert json.loads(five)==finish
    c.start('C')
    assert c.call('C','inspect')[1][2]==[]
    assert c.call('C','accept',5,8,five)=='STALE'
    assert c.propose(5,11,dict(kind='cancel',op='panel'),'BC')==five
    c.propose(6,12,command('panel',epoch=2,msg='reconnect'),'ABC')
    c.propose(7,13,finish,'ABC')
    results,state=c.call('B','inspect')
    assert results[-1]=='COMPLETED'
    assert state[0]==[[0,2,1]] and state[2]==[['panel']]
    assert len(state[3])==len(state[4])==4
    receipts=[unpack(bytes.fromhex(results[i]),'Receipt',NOW)[1] for i in (3,5)]
    assert receipts[0]['position']==receipts[1]['position']==3
    assert receipts[0]['request_digest']==receipts[1]['request_digest']
    for node in 'ABC':
        assert c.call(node,'inspect')==(results,state)
        c.stop(node,hard=True)
    for node in 'ABC':
        c.start(node)
        assert c.call(node,'inspect')==(results,state)
    print('PASS: 3 durable processes, 7 slots, 2 lost decisions recovered, '
          '7 invalid proofs rejected, reordered delivery, stale votes, restart, 1 panel')


if __name__=='__main__':
    if not __debug__:
        raise RuntimeError('enable assertions')
    with TemporaryDirectory() as folder:
        cluster=Cluster(Path(folder))
        try:
            scenario(cluster)
        finally:
            for member in list(cluster.nodes):
                cluster.stop(member)
