"""W3-C1 logical reserve under log, state and manifest pressure."""
from concurrent.futures import ThreadPoolExecutor
from hashlib import sha256
import json
from pathlib import Path
import sys
from tempfile import TemporaryDirectory
from threading import Barrier

from agent_wire import SCOPE, command, issue, revoke
from capacity_wire import CapacityProjection, CapacityReplica, is_revocation
from check_escrow import key
from check_identity import public
from check_retention import inventory
from check_witness import rejects
from chunk_wire import ChunkWriter, deliver, genesis, snapshot, unpack, record
from core_wire import NOW, cbor
from escrow_wire import allocate
from segment_wire import SegmentGroup
from wrp.capacity import (CapacityArchive, check_capacity, MAX_HELD_ROOTS, NORMAL_MANIFESTS,
                          REVOKE_BYTES, REVOKE_GROWTH, SEAL_BYTES)
from wrp.chunks import BLOCK_SIZE, Manifest, MAX_SNAPSHOT
from wrp.escrow import regional_scope
from wrp.retention import RetainedArchive
from wrp.segments import RecoveryAnchor
from wrp.witness import MAX_LOG


def seed(n):
    return bytes([n])*32


owner,agent,a,b,c = [key(seed(i)) for i in range(1,6)]
allocation = allocate(owner,dict(zip('ABC',map(public,(a,b,c)))),seed(6))
plan = sha256(allocation).digest()
args = ('A',a,public(owner),allocation)
writers = [key(seed(i)) for i in (7,8)]
members = [key(seed(i)) for i in (10,11,12)]
fields = [plan,'A',list(map(public,members)),list(map(public,writers))]
origin = genesis(fields)
scope = regional_scope(SCOPE,plan,'A')
grant = issue(owner,public(agent),seed(19),30,NOW,NOW+60000,scope)
control = cbor(['revoke',revoke(owner,grant,scope)])


def spend(name):
    return cbor(['reserve',grant,command(agent,grant,name,1)])


def limits():
    n = MAX_LOG-SEAL_BYTES-REVOKE_BYTES
    size = MAX_SNAPSHOT-REVOKE_GROWTH
    check_capacity(126,n,size,4095)
    rejects('control log reserve',check_capacity,127,n,size,4095)
    rejects('control log reserve',check_capacity,126,n+1,size,4095)
    rejects('control state reserve',check_capacity,126,n,size+1,4095)
    rejects('control state reserve',check_capacity,126,n,size,4096)
    rejects('capacity fields',check_capacity,True,n,size,4095)
    check_capacity(127,n+REVOKE_BYTES,MAX_SNAPSHOT,4096,revocation=True)
    assert len(cbor(['revoke',bytes(1024)]))<=REVOKE_BYTES
    assert len(record([bytes(32)]))==39
    for i in (23,24,255,256,4095):
        assert len(cbor(i+1))-len(cbor(i))<=1
    assert len(control)*2<=REVOKE_BYTES
    assert is_revocation(control,public(owner),scope)
    rejects('signature',is_revocation,cbor(['revoke',revoke(agent,grant,scope)]),public(owner),scope)
    rejects('scope',is_revocation,cbor(['revoke',revoke(owner,grant)]),public(owner),scope)


def competing(root):
    path = root/'race.db'
    archive = CapacityArchive(path,origin,create=True)
    rejects('retention schema',RetainedArchive,path,origin)
    old = root/'old.db'
    RetainedArchive(old,origin,create=True)
    rejects('retention schema',CapacityArchive,old,origin)
    for i in range(MAX_HELD_ROOTS):
        archive.hold(seed(i),archive.stage(seed(i)))
    gate = Barrier(4)
    def admit(i):
        gate.wait(timeout=10)
        try:
            return archive.stage(seed(i))
        except ValueError as exc:
            assert str(exc)=='reserved inventory'
    with ThreadPoolExecutor(max_workers=4) as pool:
        results = list(pool.map(admit,range(40,44)))
    only, = [v for v in results if v]
    assert len(inventory(archive)['states'])==NORMAL_MANIFESTS
    rejects('held roots',archive.hold,seed(50),only)
    archive.hold(seed(50),archive.stage(seed(0)))
    assert archive.release(seed(0))==1
    rejects('held roots',archive.hold,seed(51),only)
    archive.release(seed(50))
    archive.hold(seed(51),only)
    assert CapacityArchive(path,origin).read(only)==archive.read(only)


def state_pressure(root):
    # Synthetic local projections isolate byte and row limits from signature history.
    view = CapacityProjection(root/'rows.db',args,origin)
    with view.region.store.pool.journal.transaction() as db:
        db.executemany('INSERT INTO revoked VALUES(?)',[(i.to_bytes(32,'big'),) for i in range(4095)])
    trial = view.check(control)
    assert len(unpack(trial)[2][2])==4096 and view([control])=='REVOKED'
    before = snapshot(view.region)
    rejects('control state reserve',view.check,spend('rows'))
    assert snapshot(view.region)==before
    view = CapacityProjection(root/'bytes.db',args,origin)
    normal = spend('a')
    # Build exactly 1 MiB minus 40 bytes after a valid spend, including a CBOR count transition.
    with view.region.store.pool.journal.transaction() as db:
        db.executemany('INSERT INTO revoked VALUES(?)',[(i.to_bytes(32,'big'),) for i in range(23)])
        db.executemany('INSERT INTO outgoing VALUES(?,?,?,?)',
                       [(f'x{i:04}'+'y'*123,'B',1,'REJECTED') for i in range(4000)])
        actor = 'wrp:agent:'+'a'*64
        world,domain = scope.fields()[1:3]
        def row(i):
            return (i,world,domain,actor,f'id{i:04}'+'z'*122,'0'*64,'REJECTED')
        db.executemany('INSERT INTO wrp_decision VALUES(?,?,?,?,?,?,?)',[row(i) for i in range(1,1001)])
    gap = MAX_SNAPSHOT-REVOKE_GROWTH-len(view.check(normal))
    width = len(record(list(row(1001))))
    count = (gap+width-1)//width
    shrink = count*width-gap
    assert count>0
    with view.region.store.pool.journal.transaction() as db:
        db.executemany('INSERT INTO wrp_decision VALUES(?,?,?,?,?,?,?)',
                       [row(i) for i in range(1001,1001+count)])
        # Keep identifiers in the same CBOR length class while adjusting payload bytes.
        for i in range(10):
            if not shrink:
                break
            amount = min(shrink,90)
            db.execute('UPDATE outgoing SET op=? WHERE op=?',
                       (f'x{i:04}'+'y'*(123-amount),f'x{i:04}'+'y'*123))
            shrink -= amount
        assert shrink==0
    before = snapshot(view.region)
    rejects('control state reserve',view.check,spend('ab'))
    assert snapshot(view.region)==before
    assert len(view.check(normal))==MAX_SNAPSHOT-REVOKE_GROWTH
    assert view([normal])=='COMMITTED'
    assert len(view.check(control))==MAX_SNAPSHOT
    assert view([normal,control])=='REVOKED'
    state = snapshot(view.region)
    assert len(state)==MAX_SNAPSHOT
    item = Manifest.from_state(state)
    restored = CapacityProjection(root/'restored.db',args,origin,state,item.root)
    assert snapshot(restored.region)==state
    print('PASS: C1 synthetic 4096 revoked rows and exact 1 MiB after a 40-byte revocation')


def pressure(root,*,make_peer=None):
    def peer(i,create=False):
        if make_peer is not None:
            return make_peer(root,i,create)
        folder = root/str(i)
        if create:
            folder.mkdir()
        anchor = RecoveryAnchor(root/f'pin-{i}.db',origin,create=create)
        return CapacityReplica(folder,fields,members[i],owner=public(owner),create=create,anchor=anchor)
    peers = [peer(i,True) for i in range(3)]
    for replica in peers:
        for i in range(NORMAL_MANIFESTS):
            replica.archive.stage(seed(i))
        rejects('reserved inventory',replica.archive.stage,b'overflow')
    sent = []
    requests = []
    def call(i,raw,manifest,state):
        sent.append(i)
        if manifest:
            requests.append(raw)
            if i in partial:
                peers[i].receive(raw,manifest)
                raise TimeoutError
        return deliver(peers[i],raw,manifest,state)
    def start(term,indices):
        view = CapacityProjection(root/f'projection-{term}.db',args,origin)
        writer = ChunkWriter(SegmentGroup(fields,origin),writers[(term-1)%2],
                             root/f'commit-{term}.cbor',call,view)
        writer.recover(term,indices)
        return writer
    partial = set()
    writer = start(1,[0,1,2])
    for i in range(80):
        before = snapshot(writer.projection.region),writer.commit,len(sent)
        try:
            assert writer.propose(spend(f'op-{i}'),[0,1,2])=='COMMITTED'
        except ValueError as exc:
            assert str(exc)=='control log reserve'
            assert writer.state=='ACTIVE'
            assert before==(snapshot(writer.projection.region),writer.commit,len(sent))
            break
    else:
        raise AssertionError('missing admission cutoff')
    accepted = i
    bad = cbor(['revoke',revoke(agent,grant,scope)])
    rejects('signature',writer.propose,bad,[0,1,2])
    assert before==(snapshot(writer.projection.region),writer.commit,len(sent))
    # Minority accepts an ordinary seal. The other peers receive only its manifest.
    partial = {0,1}
    rejects('quorum',writer.seal,[0,1,2])
    for replica in peers:
        assert len(inventory(replica.archive)['states'])==14
    writer = start(2,[0,1])
    assert writer.propose(control,[0,1])=='REVOKED'
    partial = {2}
    rejects('quorum',writer.seal,[2])
    assert len(inventory(peers[2].archive)['states'])==15
    # The ordinary path must refuse new roots even if the caller retries under pressure.
    rejects('reserved inventory',peers[2].archive.stage,b'late')
    partial = set()
    writer = start(3,[0,1])
    more = cbor(['revoke',revoke(owner,b'other-grant',scope)])
    assert writer.propose(more,[0,1])=='REVOKED'
    header,state = writer.seal([0,1])
    item = Manifest.from_state(state)
    assert len(inventory(peers[0].archive)['states'])==15
    lag = peers[2] = peer(2)
    before = inventory(lag.archive)
    rejects('reserved inventory',lag.receive,requests[-1],item.encode())
    bad = header[:-1]+bytes([header[-1]^1])
    rejects('signature',lag.receive_certified,bad,item.encode())
    rejects('snapshot digest',lag.receive_certified,header,Manifest.from_state(b'wrong').encode())
    assert inventory(lag.archive)==before
    assert lag.receive_certified(header,item.encode())==item.root
    assert len(inventory(lag.archive)['states'])==16
    lag = peers[2] = peer(2)
    assert lag.receive_certified(header,item.encode())==item.root
    rejects('missing block',lag.install,header,item.encode())
    for i in lag.archive.missing(item.root):
        lag.archive.put(item.root,i,state[i*BLOCK_SIZE:(i+1)*BLOCK_SIZE])
    for replica in peers:
        assert replica.install(header,item.encode())==accepted+2
        report = replica.collect()
        assert report['retained_manifests']==1
        assert replica.base==state
    sealed = writer.commit
    cold = peer(2)
    rejects('segment',cold.receive_certified,header,item.encode())
    view = CapacityProjection(root/'cold.db',args,cold.cursor,cold.base,item.root)
    writer = ChunkWriter(SegmentGroup(fields,cold.cursor),writers[0],root/'cold.cbor',call,view)
    assert writer.recover(1,[0,2])==0
    assert writer.propose(spend('after-restart'),[0,2])=='DENIED'
    assert view.region.store.pool.audit()['balance']==40-accepted
    vector = dict(generator='check_control_capacity.py/1',group=cbor(fields).hex(),
                  owner=public(owner).hex(),allocation=allocation.hex(),ordinary=accepted,
                  refused=spend(f'op-{accepted}').hex(),certificate=sealed.hex(),
                  header=header.hex(),snapshot=state.hex(),tail=writer.commit.hex())
    target = Path(__file__).resolve().parents[1]/'specs/v0.6/control-capacity-1.json'
    if sys.argv[1:]==['--generate']:
        target.write_text(json.dumps(vector,indent=2)+'\n',encoding='utf8')
    else:
        assert json.loads(target.read_text(encoding='utf8'))==vector
    print('PASS: C1',accepted,'ordinary entries, 2 revocations, 3 terms, 13/14/15/16 manifests, cold denial')


if __name__=='__main__':
    if sys.flags.optimize:
        raise RuntimeError('requires assertions')
    with TemporaryDirectory() as temp:
        path = Path(temp)
        limits()
        competing(path)
        pressure(path)
        state_pressure(path)
