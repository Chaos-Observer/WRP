"""W1 recovery gate for E1 regional spending and transfers. No external effects during replay."""
from contextlib import closing
import json
import os
from pathlib import Path
from secrets import token_bytes
import sqlite3
import sys
from tempfile import TemporaryDirectory

from agent_wire import SCOPE, issue, command, revoke
from check_identity import public
from check_escrow import key
from core_wire import NOW, cbor, decode
from escrow_wire import Region, allocate, SHARES
from witness_wire import Coordinator, Group, digest
from wrp.escrow import reconcile, regional_scope
from wrp.witness import head, require

CRASH = 74


def rejects(reason, func, *args):
    try:
        func(*args)
    except ValueError as exc:
        assert str(exc) == reason, (str(exc),reason)
    else:
        raise AssertionError('expected '+reason)


def worker(folder, msg):
    secret = folder/'member.seed'
    if msg[0]=='key':
        with secret.open('xb') as f:
            f.write(token_bytes(32))
        return public(key(secret.read_bytes())).hex()
    group = Group(decode(bytes.fromhex(msg[1])))
    try:
        response = group.process(folder/'member.db',key(secret.read_bytes()),
                                 bytes.fromhex(msg[2]),create=msg[0]=='init')
    except ValueError as exc:
        return 'error:'+str(exc)
    if msg[0]=='crash':
        os._exit(CRASH)
    return response.hex()


def execute(region,raw):
    verb,*args = decode(raw)
    if verb == 'reserve':
        result = region.agent.submit(*args, lambda:NOW)['status']
    elif verb == 'revoke':
        region.agent.revoke(*args)
        result = 'REVOKED'
    elif verb == 'send':
        result = region.send(*args)
    elif verb == 'ack':
        region.acknowledge(*args)
        result = 'ACKED'
    elif verb == 'receive':
        result = region.receive(*args)
    else:
        raise ValueError('entry')
    return result


class Projection:
    """Rebuild a disposable regional database only from W1 entries, without dispatching moves."""
    def __init__(self, region_key, owner, manifest):
        self.args = ('A',region_key,owner,manifest)

    def __call__(self, history):
        with TemporaryDirectory() as folder:
            region = Region(Path(folder)/'view.db',*self.args,create=True)
            result = None
            for raw in history:
                result = execute(region,raw)
            return result,region.store.snapshot(),region.pending()


def scenario(root, remote=None, fixed=False):
    def seed(n):
        return bytes([n])*32 if fixed else token_bytes(32)
    owner,agent,region_a,region_b,region_c = [key(seed(i)) for i in range(1,6)]
    region_keys = dict(zip('ABC',map(public,(region_a,region_b,region_c))))
    manifest = allocate(owner,region_keys,seed(6))
    replay = Projection(region_a,public(owner),manifest)
    b = Region(root/'B.db','B',region_b,public(owner),manifest,create=True)
    c = Region(root/'C.db','C',region_c,public(owner),manifest,create=True)
    writers = [key(seed(7)),key(seed(8))]
    members = []
    for i in range(3):
        if i==1 and remote:
            members.append(bytes.fromhex(remote(['key'])))
        else:
            folder = root/str(i)
            folder.mkdir()
            material = seed(10+i)
            (folder/'member.seed').write_bytes(material)
            members.append(public(key(material)))
    group = Group([digest(manifest),'A',members,list(map(public,writers))])
    started,drop = set(),set()
    packets, certificates = [],[]

    def call(i, request):
        task = 'init' if i not in started else 'vote'
        if i==1 and remote and i in drop:
            task = 'crash'
        message = [task,group.fields.hex(),request.hex()]
        reply = remote(message) if i==1 and remote else worker(root/str(i),message)
        if reply.startswith('error:'):
            raise ValueError(reply[6:])
        started.add(i)
        if i in drop:
            if task=='crash':
                assert reply=='exited'
            raise TimeoutError
        packets.append([i,request.hex(),reply])
        return bytes.fromhex(reply)

    def writer(index, name):
        return Coordinator(group,writers[index],root/(name+'.cbor'),call,replay)

    def record(writer):
        assert writer.state=='ACTIVE'
        certificates.append(writer.commit.hex())

    plan = digest(manifest)
    scope = regional_scope(SCOPE,plan,'A')
    grant = issue(owner,public(agent),seed(20),40,NOW,NOW+1000,scope)
    def spend(op,units):
        return cbor(['reserve',grant,command(agent,grant,op,units)])

    first = writer(0,'leader')
    assert first.recover(1,[0,1])==0
    record(first)
    genesis = first.commit
    assert first.propose(spend('build',24),[0,1])[0]=='COMMITTED'
    record(first)
    saved = first.commit
    move,view,_ = first.propose(cbor(['send','B','handoff',8]),[0,1])
    assert view['balance']==8
    record(first)
    receipt = b.receive('A',move)
    # Both acceptors persist revocation, both replies disappear.
    t,h,p = decode(first.commit)
    revoked = cbor(['revoke',revoke(owner,grant,scope)])
    request = group.request(writers[0],t,'append',h+[revoked],p)
    drop.update([0,1])
    rejects('quorum',first.propose,revoked,[0,1])
    drop.clear()
    assert first.state=='FENCED'
    first.cache.write_bytes(saved)
    restarted = writer(0,'leader')
    rejects('inactive',restarted.propose,spend('late',2),[0,1])
    rejects('stale',restarted.recover,1,[0,1])
    # Different majority, including the rebooted remote witness, must adopt the revocation.
    second = writer(1,'successor')
    assert second.recover(2,[1,2])==3
    record(second)
    assert decode(second.commit)[1][-1]==revoked
    rejects('stale',call,1,request)
    rejects('fork',call,0,group.request(writers[0],1,'append',h+[spend('late',1)],p))
    status,view,pending = second.propose(spend('build',24),[1,2])
    assert status=='DENIED' and view['used']==24 and pending==[move]
    record(second)
    assert b.receive('A',pending[0])==receipt
    assert b.store.snapshot()['balance']==43
    assert second.propose(cbor(['ack','B',receipt]),[1,2])[2]==[]
    record(second)
    # A single durable tail can be selected by a later quorum, but cannot return a MOVE now.
    tentative = cbor(['send','C','uncertain',5])
    rejects('quorum',second.propose,tentative,[1])
    assert second.state=='FENCED'
    rejects('inactive',second.propose,tentative,[1,2])
    second.cache.unlink()
    third = writer(0,'recovered')
    third.cache.write_bytes(genesis)
    assert third.recover(3,[0,1])==6
    record(third)
    assert decode(third.commit)[1][-1]==tentative
    recovered,view,pending = third.propose(tentative,[0,1])
    record(third)
    assert view['balance']==3 and pending==[recovered]
    proof = c.receive('A',recovered)
    _,view,pending = third.propose(cbor(['ack','C',proof]),[0,1])
    record(third)
    assert not pending
    # Transfers can also originate elsewhere. Bind both the signed input and replayed output.
    back = b.send('A','return',4)
    ack,view,_ = third.propose(cbor(['receive','B',back]),[0,1])
    record(third)
    b.acknowledge('A',ack)
    assert view['balance']==7
    summary = reconcile(plan, SHARES,[view,b.store.snapshot(),c.store.snapshot()])
    assert summary==dict(available=76,reserved=24,in_transit=0)
    term,history,votes = decode(third.commit)
    rejects('quorum',group.certificate,term,history,votes[:1])
    rejects('member',group.certificate,term,history,[votes[0],votes[0]])
    rejects('binding',group.certificate,term+1,history,votes)
    rejects('cursor',group.certificate,term,history[:-1],votes)
    rejects('cursor',group.certificate,term,[spend('edited',24),*history[1:]],votes)
    invalid = decode(third.commit)[2]
    invalid[1][2] = bytes(64)
    rejects('signature',group.certificate,term,history,invalid)
    rejects('owner',group.request,writers[1],3,'prepare')
    third.cache.write_bytes(saved)
    rejects('cache changed',third.propose,spend('late',2),[0,1])
    assert third.state=='FENCED'
    # Corrupt a local witness, never silently reset it to an empty history.
    with closing(sqlite3.connect(root/'0'/'member.db')) as db, db:
        db.execute('DELETE FROM history WHERE pos=2')
    rejects('gap',call,0,group.request(writers[1],4,'prepare'))
    fourth = writer(1,'repair')
    assert fourth.recover(4,[1,2])==len(history)
    record(fourth)
    assert replay(decode(fourth.commit)[1])[1]==view
    return dict(generator='check_witness.py/1',group=group.fields.hex(),owner=public(owner).hex(),
                manifest=manifest.hex(),packets=packets,certificates=certificates,
                final_root=head(group.config,history).hex(),view=view)


if __name__=='__main__':
    if sys.flags.optimize:
        raise RuntimeError('requires assertions')
    if sys.argv[1:]==['--worker']:
        print(json.dumps(worker(Path.cwd(),json.loads(sys.stdin.buffer.readline(65536)))))
    else:
        path = Path(__file__).resolve().parents[1]/'specs/v0.6/witness-1.json'
        with TemporaryDirectory() as folder:
            result = scenario(Path(folder),fixed=True)
            encoded = json.dumps(result,indent=2)+'\n'
            if sys.argv[1:]==['--generate']:
                path.write_text(encoded,encoding='utf8')
            else:
                assert json.loads(encoded)==json.loads(path.read_text(encoding='utf8'))
        if not sys.argv[1:]:
            with TemporaryDirectory() as folder:
                trace = scenario(Path(folder))
                print('PASS: W1 four terms, stale cache fenced, two lost votes, minority tail, damaged disk,',
                      len(trace['certificates']),'certificates')
