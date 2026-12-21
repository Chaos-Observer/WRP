"""W2 multi-segment recovery, E1 retries across cuts, and active tail handoff."""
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
from check_witness import rejects, CRASH
from core_wire import NOW, cbor, decode
from escrow_wire import Region, allocate, SHARES
from segment_wire import Projection, Replica, SegmentGroup, SegmentWriter, seal_bytes, snapshot, verifier
from witness_wire import Group, digest
from wrp.escrow import reconcile, regional_scope
from wrp.segments import Archive, RecoveryAnchor, Segment, state_hash


def worker(folder, msg):
    path = folder/'member.seed'
    if msg[0]=='key':
        with path.open('xb') as f:
            f.write(token_bytes(32))
        return public(key(path.read_bytes())).hex()
    secret = key(path.read_bytes())
    task,fields,*args = msg
    try:
        fields = decode(bytes.fromhex(fields))
        genesis = Segment.genesis(Group(fields).config)
        anchor = RecoveryAnchor(folder/'checkpoint.db',genesis,create=task=='init')
        replica = Replica(folder,fields,secret,create=task=='init',anchor=anchor)
        if task=='init':
            return 'ok'
        if task=='read':
            return replica.archive.read(bytes.fromhex(args[0])).hex()
        raw, state = bytes.fromhex(args[0]),bytes.fromhex(args[1]) if args[1] else None
        if task=='install':
            return replica.install(raw,state)
        reply = replica.vote(raw,state)
        if task=='crash':
            os._exit(CRASH)
        return reply.hex()
    except ValueError as exc:
        return 'error:'+str(exc)


def scenario(root,remote=None,*,fixed=False):
    def seed(i):
        return bytes([i])*32 if fixed else token_bytes(32)

    owner,agent,a,b,c = [key(seed(i)) for i in range(1,6)]
    manifest = allocate(owner,dict(zip('ABC',map(public,(a,b,c)))),seed(6))
    plan = digest(manifest)
    args = ('A',a,public(owner),manifest)
    other = Region(root/'B.db','B',b,public(owner),manifest,create=True)
    third = Region(root/'C.db','C',c,public(owner),manifest,create=True)
    writers = [key(seed(7)),key(seed(8))]
    members,local = [],{}
    for i in range(3):
        if i==1 and remote:
            members.append(bytes.fromhex(remote(['key'])))
        else:
            (root/str(i)).mkdir()
            local[i] = key(seed(10+i))
            members.append(public(local[i]))
    fields = [plan,'A',members,list(map(public,writers))]
    genesis = Segment.genesis(Group(fields).config)
    pins = {i:RecoveryAnchor(root/('checkpoint-'+str(i)+'.db'),genesis,create=True) for i in local}
    replicas = {i:Replica(root/str(i),fields,k,create=True,anchor=pins[i]) for i,k in local.items()}
    if remote:
        assert remote(['init',cbor(fields).hex()])=='ok'

    def contact(i,verb,raw,state=None):
        if i not in local:
            response = remote([verb,cbor(fields).hex(),raw.hex(),state.hex() if state else None])
            if response=='exited':
                raise TimeoutError
            if type(response) is str and response.startswith('error:'):
                raise ValueError(response[6:])
            return response if verb=='install' else bytes.fromhex(response)
        member = replicas[i]
        if verb=='read':
            return member.archive.read(raw)
        if verb=='install':
            return member.install(raw,state)
        response = member.vote(raw,state)
        if verb=='crash':
            raise TimeoutError
        return response

    genesis = cursor = Segment.genesis(Group(fields).config)
    verify = verifier(fields)
    archive = Archive(root/'coordinator.db',genesis,create=True)
    backup = Archive(root/'stale.db',genesis,create=True)
    trace = []
    fail = False

    def call(i,raw,seal_state):
        return contact(i,'crash' if fail and i==1 else 'vote',raw,seal_state)

    scope = regional_scope(SCOPE,plan,'A')
    grants = [issue(owner,public(agent),seed(i),30,NOW,NOW+60000,scope) for i in (19,20)]
    def spend(g,op,n):
        return cbor(['reserve',grants[g],command(agent,grants[g],op,n)])
    def cancel(g):
        return cbor(['revoke',revoke(owner,grants[g],scope)])

    base = expected = None
    stale_request = None
    for segment in range(3):
        group = SegmentGroup(fields,cursor)
        view = Projection(root/f'projection-{segment}.db',args,cursor,base,expected)
        writer = SegmentWriter(group,writers[0],root/'leader.cbor',call,view)
        assert writer.recover(1,[0,1,2])==0
        if stale_request:
            rejects('configuration',contact,0,'vote',stale_request)

        def append(raw):
            return writer.propose(raw,[0,2])

        if segment==0:
            assert append(spend(0,'build',24))=='COMMITTED'
            move = append(cbor(['send','B','keep',8]))
            receipt = other.receive('A',move)
            assert append(cancel(0))=='REVOKED'
            assert append(spend(0,'build',24))=='DENIED'
        elif segment==1:
            assert view.region.pending()==[move] and other.receive('A',move)==receipt
            assert append(cbor(['ack','B',receipt]))=='ACKED'
            assert append(spend(0,'build',24))=='DENIED'
            assert append(spend(1,'panel',4))=='COMMITTED'
            assert append(spend(1,'over',20))=='REJECTED'
        else:
            assert append(spend(1,'panel',4))=='COMMITTED'
            assert append(spend(1,'panel',3))=='ID_CONFLICT'
            assert append(spend(1,'over',20))=='REJECTED'
            assert append(cancel(1))=='REVOKED'
        for j in range(11):
            op = f'swap-{segment}-{j:02}'
            incoming = other.send('A',op,1)
            ack = append(cbor(['receive','B',incoming]))
            other.acknowledge('A',ack)
            outgoing = append(cbor(['send','B',op,1]))
            assert append(cbor(['ack','B',other.receive('A',outgoing)]))=='ACKED'
            assert append(cbor(['receive','B',incoming]))==ack
        assert len(view.applied)==48
        state = snapshot(view.region)
        seal = seal_bytes(cursor,view.applied,state)
        # A member missing the payload must not vote for a snapshot it cannot supply.
        term,entries,proof = decode(writer.commit)
        request = group.request(writers[0],term,'append',entries+[seal],proof)
        rejects('snapshot digest',contact,2,'vote',request,state+b'!')
        if segment==1:
            fail = True
            rejects('quorum',writer.seal,[0,1])
            fail = False
            assert writer.state=='FENCED'
            # Only the rebooted member intersects the original accepting majority.
            seal_state = contact(1,'read',state_hash(state))
            assert seal_state==state
            view = Projection(root/'handoff.db',args,cursor,base,expected)
            writer = SegmentWriter(group,writers[1],root/'second.cbor',call,view)
            assert writer.recover(2,[1,2])==49
            assert writer.staged==seal_state
        else:
            writer.seal([0,1])
        assert writer.state=='SEALED'
        rejects('inactive',writer.propose,spend(0,'late',1),[0,1])
        term,entries,proof = decode(writer.commit)
        stale_request = group.request(writers[term-1],term,'append',entries+[spend(0,'late',1)],proof)
        rejects('sealed',contact,0,'vote',stale_request)
        header = group.header(writer.commit)
        following,expected = verify(cursor,header)
        broken = decode(header)
        broken[2] = [proof[0],proof[0]]
        rejects('member',verify,cursor,cbor(broken))
        rejects('corrupt',archive.advance,cursor,header,verify)
        archive.stage(state)
        if segment==0:
            backup.stage(state)
            backup.advance(cursor,header,verify)
        for i in (0,1,2):
            assert contact(i,'install',header,state)==following.start
        assert contact(0,'install',header,state)==following.start
        assert archive.advance(cursor,header,verify)==following
        trace.append(dict(header=header.hex(),snapshot=state.hex(),certificate=writer.commit.hex()))
        cursor,base = archive.recover(genesis,verify,floor=following)
        assert base==state
        with closing(sqlite3.connect(root/'0'/(str(cursor.start-48)+'.db'))) as old:
            assert old.execute('SELECT count(*) FROM history').fetchone()==(0,)

    assert cursor.start==144
    rejects('rollback',lambda: backup.recover(genesis,verify,floor=cursor))
    rejects('segment',verify,genesis,bytes.fromhex(trace[-1]['header']))
    rejects('binding',verify,genesis,bytes.fromhex(trace[1]['header']))
    rejects('snapshot digest',Projection,root/'bad.db',args,cursor,base+b'!',expected)
    # Tail is committed but the old coordinator and its projection are discarded.
    group = SegmentGroup(fields,cursor)
    view = Projection(root/'tail.db',args,cursor,base,expected)
    writer = SegmentWriter(group,writers[0],root/'tail.cbor',call,view)
    writer.recover(1,[0,2])
    assert writer.propose(spend(1,'panel',4),[0,2])=='DENIED'
    transfer = writer.propose(cbor(['send','C','finish',3]),[0,2])
    receipt = third.receive('A',transfer)
    # Restore using another member's snapshot and the certified active tail only.
    restored = contact(1,'read',expected)
    replay = Projection(root/'recovered.db',args,cursor,restored,expected)
    resume = SegmentWriter(group,writers[1],root/'leader.cbor',call,replay)
    rejects('inactive',resume.propose,cbor(['ack','C',receipt]),[1,2])
    assert resume.recover(2,[1,2])==2
    assert replay.region.pending()==[transfer]
    assert third.receive('A',transfer)==receipt
    assert resume.propose(cbor(['ack','C',receipt]),[1,2])=='ACKED'
    assert resume.propose(spend(0,'build',24),[1,2])=='DENIED'
    final = replay.region.store.snapshot()
    summary = reconcile(plan,SHARES,[final,other.store.snapshot(),third.store.snapshot()])
    assert summary==dict(available=72,reserved=28,in_transit=0)
    assert final['balance']==1 and not replay.region.pending()
    # A valid archive alone cannot reconstruct the latest promises of a voter.
    active = replicas[0].log
    saved = active.with_suffix('.saved')
    active.rename(saved)
    try:
        rejects('missing active log',Replica,root/'0',fields,local[0])
        assert not active.exists()
    finally:
        saved.rename(active)
    rejects('binding',Replica,root/'0',fields,local[2])
    assert Replica(root/'0',fields,local[0]).cursor==cursor
    # No old state bodies are needed once the final checkpoint is trusted.
    with closing(archive.open()) as db:
        db.execute('DELETE FROM states WHERE id<>?',(expected,))
    assert archive.recover(genesis,verify,floor=cursor)==(cursor,base)
    with closing(archive.open()) as db:
        db.execute('UPDATE states SET value=? WHERE id=?',(bytes(32),expected))
    rejects('corrupt',archive.recover,genesis,verify)
    return dict(generator='check_segments.py/1',group=cbor(fields).hex(),owner=public(owner).hex(),
                manifest=manifest.hex(),segments=trace,tail=resume.commit.hex(),position=148,
                view=final,summary=summary)


if __name__=='__main__':
    if sys.flags.optimize:
        raise RuntimeError('requires assertions')
    if sys.argv[1:]==['--worker']:
        print(json.dumps(worker(Path.cwd(),json.loads(sys.stdin.buffer.readline(131072)))))
    else:
        path = Path(__file__).resolve().parents[1]/'specs/v0.6/segments-1.json'
        with TemporaryDirectory() as folder:
            data = scenario(Path(folder),fixed=True)
            text = json.dumps(data,indent=2)+'\n'
            if sys.argv[1:]==['--generate']:
                path.write_text(text,encoding='utf8')
            else:
                assert json.loads(text)==json.loads(path.read_text(encoding='utf8'))
                print('PASS: W2 three seals, 148 operations, recovered snapshot at 144 + 2 entries, 28 reserved')
