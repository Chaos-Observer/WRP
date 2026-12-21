"""W3-R1 retention, quorum takeover, shared chunks and abrupt SQLite exits."""
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
import json
import os
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
from threading import Barrier

from agent_wire import SCOPE, issue, command
from check_identity import public
from check_escrow import key
from check_witness import CRASH, rejects
from core_wire import NOW, cbor, decode
from escrow_wire import allocate
from segment_wire import SegmentGroup
from chunk_wire import ChunkProjection, ChunkWriter, deliver, genesis, snapshot, w3_verifier
from retention_wire import RetainedReplica
from witness_wire import digest
from wrp.chunks import ChunkArchive, Manifest, BLOCK_SIZE, MAX_MANIFESTS
from wrp.escrow import regional_scope
from wrp.retention import RetainedArchive, MAX_HOLDS
from wrp.segments import RecoveryAnchor


def vector():
    file = Path(__file__).resolve().parents[1]/'specs/v0.6/chunks-1.json'
    data = json.loads(file.read_text(encoding='utf8'))
    fields = decode(bytes.fromhex(data['group']))
    row = data['segments'][0]
    return (genesis(fields),w3_verifier(fields),
            bytes.fromhex(row['header']),bytes.fromhex(row['snapshot']))


def inventory(archive):
    with closing(archive.open()) as db:
        return {table: set(db.execute('SELECT * FROM '+table))
                for table in ('states','blocks','candidates','holds','chain')}


def rotation(root,*,make_peer=None):
    def seed(i):
        return bytes([i])*32
    owner,agent,a,b,c = [key(seed(i)) for i in range(1,6)]
    allocation = allocate(owner,dict(zip('ABC',map(public,(a,b,c)))),seed(6))
    plan = digest(allocation)
    args = ('A',a,public(owner),allocation)
    writers = [key(seed(7)),key(seed(8))]
    members = [key(seed(i)) for i in (10,11,12)]
    fields = [plan,'A',list(map(public,members)),list(map(public,writers))]
    origin = cursor = genesis(fields)
    scope = regional_scope(SCOPE,plan,'A')
    grant = issue(owner,public(agent),seed(19),30,NOW,NOW+60000,scope)
    def open_member(i,create=False):
        if make_peer is not None:
            return make_peer(root,i,create)
        folder = root/str(i)
        if create:
            folder.mkdir()
        anchor = RecoveryAnchor(root/f'pin-{i}.db',origin,create=create)
        return RetainedReplica(folder,fields,members[i],create=create,anchor=anchor)
    peers = [open_member(i,True) for i in range(3)]
    lost = []
    def call(i,raw,manifest,state):
        reply = deliver(peers[i],raw,manifest,state)
        if drop and manifest:
            lost.append(i)
            raise TimeoutError
        return reply
    def start(term,indices):
        path = root/f'view-{cursor.start}-{term}.db'
        view = ChunkProjection(path,args,cursor,base,expected)
        leader = ChunkWriter(SegmentGroup(fields,cursor),writers[term-1],root/'cache.cbor',call,view)
        n = leader.recover(term,indices)
        assert n==(0 if term==1 else 2 if cursor.start==3 else 1)
        return leader
    base = expected = None
    drop = False
    token = seed(99)
    for j in range(32):
        leader = start(1,[0,1,2])
        entry = cbor(['reserve',grant,command(agent,grant,f'unit-{j}',1)])
        assert leader.propose(entry,[0,1,2])==('COMMITTED' if cursor.start<30 else 'REJECTED')
        state = snapshot(leader.projection.region)
        item = Manifest.from_state(state)
        if j==3:
            drop = True
            rejects('quorum',leader.seal,[0,1])
            assert lost==[0,1] and leader.state=='FENCED'
            drop = False
            for i in [0,1]:
                peers[i].collect()
                peers[i] = open_member(i)
                assert peers[i].archive.read(item.root)==state
            # A missing pin or an incomplete accepted state must block deletion and restart.
            archive = peers[0].archive
            with closing(archive.open()) as db:
                db.execute('DELETE FROM candidates WHERE root=?',(item.root,))
            before = inventory(archive)
            rejects('missing candidate',peers[0].collect)
            assert not peers[0].ready and inventory(archive)==before
            rejects('missing candidate',open_member,0)
            archive.begin(item.encode(),expected=cursor)
            with closing(archive.open()) as db:
                db.execute('DELETE FROM blocks WHERE id=?',(item.blocks[-1],))
            rejects('missing block',open_member,0)
            archive.put(item.root,len(item.blocks)-1,state[(len(item.blocks)-1)*BLOCK_SIZE:])
            peers[0] = open_member(0)
            leader = start(2,[1,2])
            assert leader.state=='SEALED' and leader.staged==state
            header = leader.group.header(leader.commit)
        elif j==4:
            # One acceptor voted. A later quorum with only the open prefix chooses a different seal.
            rejects('quorum',leader.seal,[0])
            abandoned = item.root
            peers[0].collect()
            peers[0] = open_member(0)
            assert peers[0].archive.read(abandoned)==state
            leader = start(2,[1,2])
            extra = cbor(['reserve',grant,command(agent,grant,'extra',1)])
            assert leader.propose(extra,[1,2])=='COMMITTED'
            header,state = leader.seal([1,2])
            item = Manifest.from_state(state)
            assert item.root!=abandoned
            peers[0].archive.stage(state,expected=cursor)
            peers[0].collect()
            assert peers[0].archive.read(abandoned)
        else:
            header,actual = leader.seal([0,1,2])
            assert state==actual
        for i,peer in enumerate(peers):
            assert peer.install(header,item.encode())==cursor.start+(2 if j==4 else 1)
            if j==0 and i==0:
                first,first_root = state,item.root
                peer.archive.hold(token,first_root)
            report = peer.collect()
            if i==0 and j==4:
                rejects('missing manifest',peer.archive.read,abandoned)
            assert report['retained_manifests']==(2 if i==0 and j else 1)
        cursor,expected = peers[0].verify(cursor,header)
        assert expected==item.root
        base = state
    cold = open_member(0)
    assert cold.cursor==cursor and cold.base==base and cursor.start==33
    assert cold.archive.read(first_root)==first
    assert cold.archive.release(token)==1 and cold.archive.release(token)==0
    assert cold.collect()['manifests']==1
    rejects('missing manifest',cold.archive.read,first_root)
    assert len(inventory(cold.archive)['chain'])==33
    view = ChunkProjection(root/'final.db',args,cursor,cold.base,expected)
    assert view.region.store.pool.audit()['decisions']==33
    assert snapshot(view.region)==base


def storage(root):
    origin,verify,header,state = vector()
    path = root/'retained.db'
    archive = RetainedArchive(path,origin,create=True)
    old = root/'plain.db'
    ChunkArchive(old,origin,create=True)
    rejects('retention schema',RetainedArchive,old,origin)
    rejects('retention required',ChunkArchive,path,origin)
    following,latest = verify(origin,header)
    raw = b'x'*BLOCK_SIZE
    left = archive.stage(raw+b'L')
    right = archive.stage(raw+b'R')
    partial = Manifest.from_state(b'p'*BLOCK_SIZE+b'?')
    archive.begin(partial.encode())
    archive.put(partial.root,0,b'p'*BLOCK_SIZE)
    rejects('missing block',archive.hold,bytes(32),partial.root)
    rejects('hold token',archive.release,b'')
    for i in range(MAX_HOLDS):
        archive.hold(bytes([i])*32,left)
    archive.hold(bytes(32),left)
    rejects('hold binding',archive.hold,bytes(32),right)
    rejects('hold inventory',archive.hold,b'Z'*32,right)
    for i in range(1,MAX_HOLDS):
        archive.release(bytes([i])*32)
    assert archive.stage(state)==latest
    before = inventory(archive)
    rejects('rollback',lambda: archive.collect(verify,floor=following))
    assert archive.collect(verify)['manifests']==0
    assert inventory(archive)==before and archive.missing(partial.root)==[1]
    assert archive.advance(origin,header,verify)==following
    assert archive.advance(origin,header,verify)==following
    rejects('stale admission',lambda: archive.begin(partial.encode(),expected=origin))
    with closing(archive.open()) as db:
        db.execute('UPDATE chain SET state=? WHERE pos>0',(left,))
    before = inventory(archive)
    rejects('chain',archive.collect,verify)
    assert inventory(archive)==before
    with closing(archive.open()) as db:
        db.execute('UPDATE chain SET state=? WHERE pos>0',(latest,))
        db.execute('DELETE FROM blocks WHERE id=?',(Manifest.from_state(state).blocks[0],))
    before = inventory(archive)
    rejects('missing block',archive.collect,verify)
    assert inventory(archive)==before
    archive.put(latest,0,state[:BLOCK_SIZE])
    report = archive.collect(verify,floor=following)
    assert report['manifests']==2 and report['blocks']==2
    assert archive.read(left)==raw+b'L' and archive.read(latest)==state
    rejects('missing manifest',archive.read,right)
    assert archive.release(bytes(32))==1
    # An old body is unprotected. A racing hold must either acquire a fully readable
    # snapshot or report that the manifest has already been reclaimed.
    race = Barrier(2)
    def acquire():
        race.wait(timeout=10)
        try:
            return archive.hold(b'R'*32,left)
        except ValueError as exc:
            assert str(exc)=='missing manifest'
            return None
    with ThreadPoolExecutor(max_workers=1) as pool:
        claim = pool.submit(acquire)
        race.wait(timeout=10)
        swept = archive.collect(verify)
        if claim.result(timeout=15):
            assert swept['blocks']==0 and archive.read(left)==raw+b'L'
            assert archive.release(b'R'*32)==1
            swept = archive.collect(verify)
        assert swept['blocks']==2
        rejects('missing manifest',archive.read,left)
    # Three independent connections contend for the same SQLite writer lock.
    barrier = Barrier(3)
    def concurrent(func,*args):
        barrier.wait(timeout=10)
        return func(*args)
    with ThreadPoolExecutor(max_workers=3) as pool:
        futures = [pool.submit(concurrent,fn,*args) for fn,args in
                   [(archive.stage,(raw,)),(archive.hold,(bytes(32),latest)),(archive.collect,(verify,))]]
        candidate,held,_ = [f.result(timeout=15) for f in futures]
    assert held==latest and archive.read(candidate)==raw
    for i in range(MAX_MANIFESTS-2):
        archive.stage(bytes([i]))
    rejects('manifest inventory',archive.stage,b'overflow')
    assert archive.stage(raw)==candidate and archive.collect(verify)['retained_manifests']==MAX_MANIFESTS
    assert archive.read(latest)==state


CUTS = {'begin':['INSERT OR IGNORE INTO candidates','COMMIT','after'],
        'advance':['DELETE FROM candidates','COMMIT','after'],
        'collect':['DELETE FROM blocks','COMMIT','after']}


def operation(archive,action):
    origin,verify,header,state = vector()
    if action=='begin':
        archive.begin(Manifest.from_state(b'new').encode())
    elif action=='advance':
        archive.advance(origin,header,verify)
    else:
        archive.collect(verify)


def worker(path,action,cut):
    archive = RetainedArchive(path,vector()[0])
    connect = archive.open
    def trace(sql):
        if sql.startswith(cut):
            os._exit(CRASH)
    def traced():
        db = connect()
        db.set_trace_callback(trace)
        return db
    archive.open = traced
    operation(archive,action)
    if cut=='after':
        os._exit(CRASH)
    raise AssertionError('missed SQL cut')


def crash_checks(root):
    origin,verify,header,state = vector()
    def prepare(path,action):
        archive = RetainedArchive(path,origin,create=True)
        archive.stage(b'orphan')
        archive.stage(state)
        if action=='collect':
            archive.advance(origin,header,verify)
        return archive
    for action,cuts in CUTS.items():
        reference = prepare(root/(action+'.db'),action)
        before = inventory(reference)
        operation(reference,action)
        after = inventory(reference)
        assert before!=after
        for j,cut in enumerate(cuts):
            path = root/f'{action}-{j}.db'
            prepare(path,action)
            result = subprocess.run([sys.executable,__file__,'--cut',str(path),action,cut],timeout=20)
            assert result.returncode==CRASH
            recovered = RetainedArchive(path,origin)
            assert inventory(recovered)==(after if cut=='after' else before)
            operation(recovered,action)
            assert inventory(recovered)==after
            assert recovered.read(Manifest.from_state(state).root)==state


if __name__=='__main__':
    if sys.flags.optimize:
        raise RuntimeError('requires assertions')
    if sys.argv[1:2]==['--cut']:
        worker(Path(sys.argv[2]),*sys.argv[3:])
    else:
        with TemporaryDirectory() as folder:
            root = Path(folder)
            storage(root)
            crash_checks(root)
            rotation(root)
        print('PASS: W3-R1 32 seals, 33 decisions, 2 lost replies, majority and minority takeover, 9 crash cuts, shared blocks and quotas')
