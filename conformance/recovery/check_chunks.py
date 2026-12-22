"""W3 bounded chunks, durable resume, signed seals and >24 KiB business recovery."""
from contextlib import closing
from dataclasses import replace
from hashlib import sha256
import json
import os
from pathlib import Path
import sqlite3
import subprocess
import sys
from tempfile import TemporaryDirectory
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from agent_wire import SCOPE, issue, command, revoke
from check_identity import public
from check_escrow import key
from check_witness import CRASH, rejects
from core_wire import NOW, cbor, decode
from escrow_wire import Region, allocate, SHARES
from segment_wire import SegmentGroup
from chunk_wire import (ChunkProjection, ChunkReplica, ChunkWriter, genesis,
                        w3_verifier, snapshot, restore, record, unpack, deliver)
from witness_wire import digest
from wrp.chunks import (BLOCK_SIZE, MAX_SNAPSHOT, MAX_MANIFESTS, ChunkArchive,
                        Manifest, block_hash, content_id)
from wrp.escrow import regional_scope, reconcile
from wrp.segments import RecoveryAnchor, Segment
from wrp.witness import MAX_LOG


def archive_checks(root):
    base = Segment(bytes(32))
    archive = ChunkArchive(root/'chunks.db',base,create=True)
    raw = b''.join(sha256(i.to_bytes(4,'big')).digest()*256 for i in range(128))
    assert len(raw)==MAX_SNAPSHOT
    item = Manifest.from_state(raw)
    assert len(item.blocks)==128 and len(item.encode())==4148
    assert Manifest.decode(item.encode())==item
    assert archive.stage(raw)==item.root and archive.read(item.root)==raw
    assert not archive.missing(item.root)
    assert archive.stage(raw)==item.root
    for bad in (b'',raw+b'!',None):
        rejects('snapshot size',Manifest.from_state,bad)
    for bad in (b'',item.encode()+b'!',item.encode()[:-1],bytes(52)):
        rejects('manifest frame',Manifest.decode,bad)
    rejects('manifest frame',archive.begin,b'bad')
    rejects('manifest blocks',lambda: replace(item,size=1))
    for index in (-1,True,128):
        rejects('block index',archive.put,item.root,index,b'x')
    rejects('block size',archive.put,item.root,0,b'x')
    rejects('block digest',archive.put,item.root,0,b'x'*BLOCK_SIZE)
    # Missing, oversized and digest-corrupt blocks are retrievable as repair requests.
    for value in (None,b'',b'x'*BLOCK_SIZE,b'x'*(BLOCK_SIZE+1)):
        with closing(archive.open()) as db:
            if value is None:
                db.execute('DELETE FROM blocks WHERE id=?',(item.blocks[0],))
            else:
                db.execute('UPDATE blocks SET value=? WHERE id=?',(value,item.blocks[0]))
        assert archive.missing(item.root)==[0]
        rejects('missing block',archive.read,item.root)
        archive.put(item.root,0,raw[:BLOCK_SIZE])
        assert archive.read(item.root)==raw
    # All per-block digests can pass while the manifest's whole-state digest is wrong.
    false = replace(item,state=bytes(32))
    archive.begin(false.encode())
    assert archive.missing(false.root)==[]
    rejects('state digest',archive.read,false.root)
    # Repeated full blocks share one durable value, with length checked per occurrence.
    repeated = b'z'*(BLOCK_SIZE*2+1)
    repeat = Manifest.from_state(repeated)
    archive.stage(repeated)
    assert repeat.blocks[0]==repeat.blocks[1]
    assert archive.block(repeat.root,0)==archive.block(repeat.root,1)
    for n in range(MAX_MANIFESTS-3):
        archive.stage(bytes([n+1]))
    rejects('manifest inventory',archive.stage,b'full')
    # Exercise block inventory enforcement with an injected small host quota.
    limited = ChunkArchive(root/'limited.db',base,create=True)
    with patch('wrp.chunks.MAX_STORED_BLOCKS',1):
        limited.stage(b'a')
        rejects('block inventory',limited.stage,b'b')
        assert limited.read(content_id(b'a'))==b'a'
    print('PASS: W3 1 MiB / 128 blocks, strict bounds, deduplication, corruption repair, inventory refusal')


RESUME_RAW = b''.join(bytes([i])*BLOCK_SIZE for i in range(4))+b'last-block'


def resume_worker(root,cut):
    archive = ChunkArchive(root/'resume.db',Segment(bytes(32)),create=True)
    item = Manifest.from_state(RESUME_RAW)
    archive.begin(item.encode())
    for i in range(cut):
        archive.put(item.root,i,RESUME_RAW[i*BLOCK_SIZE:(i+1)*BLOCK_SIZE])
    os._exit(CRASH)


def resume_checks(root):
    item = Manifest.from_state(RESUME_RAW)
    for cut in range(len(item.blocks)+1):
        folder = root/str(cut)
        folder.mkdir()
        result = subprocess.run([sys.executable,__file__,'--cut',str(folder),str(cut)],timeout=30)
        assert result.returncode==CRASH
        archive = ChunkArchive(folder/'resume.db',Segment(bytes(32)))
        assert archive.begin(item.encode())==item.root
        missing = archive.missing(item.root)
        assert missing==list(range(cut,len(item.blocks)))
        for i in reversed(missing):
            chunk = RESUME_RAW[i*BLOCK_SIZE:(i+1)*BLOCK_SIZE]
            archive.put(item.root,i,chunk)
            archive.put(item.root,i,chunk)
        assert archive.read(item.root)==RESUME_RAW
    print('PASS: W3 six real hard-exit transfer cuts, reopen, reverse order, duplicate blocks, missing-only resume')


def scenario(root):
    seed = lambda i: bytes([i])*32
    owner,agent,a,b,c = [key(seed(i)) for i in range(1,6)]
    allocation = allocate(owner,dict(zip('ABC',map(public,(a,b,c)))),seed(6))
    plan = digest(allocation)
    args = ('A',a,public(owner),allocation)
    writers = [key(seed(7)),key(seed(8))]
    members = [key(seed(i)) for i in (10,11,12)]
    fields = [plan,'A',list(map(public,members)),list(map(public,writers))]
    base_cursor = cursor = genesis(fields)
    verify = w3_verifier(fields)
    replicas = {}
    for i,k in enumerate(members):
        folder = root/str(i)
        folder.mkdir()
        anchor = RecoveryAnchor(root/f'pin-{i}.db',cursor,create=True)
        replicas[i] = ChunkReplica(folder,fields,k,create=True,anchor=anchor)
    archive = ChunkArchive(root/'leader.db',cursor,create=True)
    transport_count = 0
    def call(i,raw,manifest,state):
        nonlocal transport_count
        if manifest:
            item = Manifest.decode(manifest)
            replicas[i].receive(raw,manifest)
            transport_count += len(replicas[i].archive.missing(item.root))
        return deliver(replicas[i],raw,manifest,state)

    scope = regional_scope(SCOPE,plan,'A')
    grant = issue(owner,public(agent),seed(19),30,NOW,NOW+60000,scope)
    second = issue(owner,public(agent),seed(20),30,NOW,NOW+60000,scope)
    def spend(op,n,g=grant):
        return cbor(['reserve',g,command(agent,g,op,n)])
    entries = [spend('kept',24)]
    entries += [spend(f'rejected-{i:03}-'+'x'*90,20,second) for i in range(240)]
    entries += [cbor(['revoke',revoke(owner,grant,scope)])]
    trace = []
    base = expected = None
    view = writer = None
    def start():
        nonlocal view,writer
        view = ChunkProjection(root/f'projection-{cursor.start}.db',args,cursor,base,expected)
        writer = ChunkWriter(SegmentGroup(fields,cursor),writers[0],root/'writer.cbor',call,view)
        assert writer.recover(1,[0,1,2])==0

    def seal():
        nonlocal cursor,base,expected
        state = snapshot(view.region)
        item = Manifest.from_state(state)
        # Failed authentication must allocate no manifest. Missing blocks cannot yield a vote.
        term,history,proof = decode(writer.commit)
        request = writer.group.request(writers[0],term,'append',
                                       history+[view.seal_bytes(cursor,history,state)],proof)
        invalid = request[:-1]+bytes([request[-1]^1])
        with closing(replicas[2].archive.open()) as db:
            count = db.execute('SELECT count(*) FROM states').fetchone()[0]
        rejects('signature',replicas[2].receive,invalid,item.encode())
        with closing(replicas[2].archive.open()) as db:
            assert db.execute('SELECT count(*) FROM states').fetchone()[0]==count
        root_id = replicas[2].receive(request,item.encode())
        assert replicas[2].archive.missing(root_id)
        def voted_state():
            with closing(sqlite3.connect(replicas[2].log)) as db:
                return [db.execute('SELECT * FROM '+table).fetchall() for table in ('state','history')]
        before_vote = voted_state()
        rejects('missing block',replicas[2].vote,request,item.encode())
        assert replicas[2].cursor==cursor and voted_state()==before_vote
        header,actual = writer.seal([0,1,2])
        assert state==actual
        following,expected = verify(cursor,header)
        assert expected==item.root
        archive.stage(state)
        assert archive.advance(cursor,header,verify)==following
        for i in replicas:
            assert replicas[i].install(header,item.encode())==following.start
        assert replicas[0].install(header,item.encode())==following.start
        trace.append(dict(header=header.hex(),snapshot=state.hex(),
                          manifest=item.encode().hex(),certificate=writer.commit.hex()))
        cursor,base = archive.recover(base_cursor,verify,floor=following)
        assert base==state
    start()
    for i,entry in enumerate(entries):
        if sum(map(len,view.applied))+len(entry)>MAX_LOG-128 or len(view.applied)>=127:
            seal()
            start()
        result = writer.propose(entry,[0,1,2])
        assert result==('COMMITTED' if i==0 else 'REVOKED' if i==len(entries)-1 else 'REJECTED')
    seal()
    assert len(base)>65536 and cursor.start==242 and len(trace)<=MAX_MANIFESTS
    # Boot from the latest blocks and signed headers, then continue under a different writer.
    cold = ChunkReplica(root/'1',fields,members[1],
                        anchor=RecoveryAnchor(root/'pin-1.db',base_cursor))
    assert cold.base==base and cold.cursor==cursor
    restored = ChunkProjection(root/'cold.db',args,cursor,cold.base,expected)
    resume = ChunkWriter(SegmentGroup(fields,cursor),writers[1],root/'takeover.cbor',call,restored)
    assert resume.recover(2,[1,2])==0
    assert resume.propose(spend('kept',24),[1,2])=='DENIED'
    # Independent grant proves retained rejection decisions remain replayable after recovery.
    reject = entries[1]
    count_before = restored.region.store.pool.audit()['decisions']
    assert resume.propose(reject,[1,2])=='REJECTED'
    assert resume.propose(spend('rejected-000-'+'x'*90,19,second),[1,2])=='ID_CONFLICT'
    assert restored.region.store.pool.audit()['decisions']==count_before==241
    final = restored.region.store.snapshot()
    other = Region(root/'B.db','B',b,public(owner),allocation,create=True)
    third = Region(root/'C.db','C',c,public(owner),allocation,create=True)
    summary = reconcile(plan,SHARES,[final,other.store.snapshot(),third.store.snapshot()])
    assert summary==dict(available=76,reserved=24,in_transit=0)
    # Malformed or inconsistent authenticated state must leave the existing projection intact.
    before = snapshot(restored.region)
    plan_id,name,tables = unpack(before)
    def encode(t):
        return record([3,plan_id,name,list(map(len,t))])+b''.join(record(r) for rows in t for r in rows)
    bad = [[row[:] for row in rows] for rows in tables]
    bad[0][0][-1] += 1
    malformed = encode(bad)
    rejects('local conservation',restore,restored.region,malformed,content_id(malformed))
    assert snapshot(restored.region)==before
    bad = [[row[:] for row in rows] for rows in tables]
    bad[5] = [['dup','B',1,'REJECTED'],['dup','C',1,'REJECTED']]
    malformed = encode(bad)
    try:
        restore(restored.region,malformed,content_id(malformed))
    except sqlite3.IntegrityError:
        pass
    else:
        raise AssertionError('duplicate primary key accepted')
    assert snapshot(restored.region)==before
    bad = [[row[:] for row in rows] for rows in tables]
    bad[4] = list(reversed(bad[4]))
    malformed = encode(bad)
    rejects('row order',restore,restored.region,malformed,content_id(malformed))
    rejects('trailing state',unpack,before+b'!')
    rejects('record size',unpack,before[:-1])
    # Missing latest sealed content prevents a restarted witness from becoming ready.
    latest = Manifest.from_state(base)
    with closing(replicas[2].archive.open()) as db:
        db.execute('DELETE FROM blocks WHERE id=?',(latest.blocks[-1],))
    rejects('missing block',lambda: ChunkReplica(root/'2',fields,members[2],
             anchor=RecoveryAnchor(root/'pin-2.db',base_cursor)))
    assert RecoveryAnchor(root/'pin-2.db',base_cursor).current()==cursor
    replicas[2].archive.put(latest.root,len(latest.blocks)-1,base[(len(latest.blocks)-1)*BLOCK_SIZE:])
    assert ChunkReplica(root/'2',fields,members[2],
             anchor=RecoveryAnchor(root/'pin-2.db',base_cursor)).base==base
    # W2 configuration domains cannot verify W3 certificates.
    from segment_wire import verifier
    rejects('binding',verifier(fields),Segment.genesis(group_config(fields)),bytes.fromhex(trace[0]['header']))
    return dict(generator='check_chunks.py/1',group=cbor(fields).hex(),owner=public(owner).hex(),
                allocation=allocation.hex(),segments=trace,tail=resume.commit.hex(),summary=summary,
                sealed_position=cursor.start,position=245,snapshot_bytes=len(base),
                transport_blocks=transport_count,view=final)


def group_config(fields):
    from witness_wire import Group
    return Group(fields).config


if __name__=='__main__':
    if sys.flags.optimize:
        raise RuntimeError('requires assertions')
    if len(sys.argv)>1 and sys.argv[1]=='--cut':
        resume_worker(Path(sys.argv[2]),int(sys.argv[3]))
    else:
        with TemporaryDirectory() as folder:
            root = Path(folder)
            archive_checks(root)
            resume_checks(root)
            (root/'scenario').mkdir()
            data = scenario(root/'scenario')
        path = Path(__file__).resolve().parents[2]/'specs/v0.6/chunks-1.json'
        if sys.argv[1:]==['--generate']:
            path.write_text(json.dumps(data,indent=2)+'\n',encoding='utf8')
        else:
            assert data==json.loads(path.read_text(encoding='utf8'))
        print(f"PASS: W3 {data['snapshot_bytes']} bytes, {len(data['segments'])} seals, 245 operations, 24 reserved")
