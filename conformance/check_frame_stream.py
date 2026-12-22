"""FS1: real W2 votes, compact state, lost seal acknowledgements and hard-cut readers."""
from pathlib import Path
from tempfile import TemporaryDirectory
import json
import os
import subprocess
import sys

from check_live_votes import key, public, token_bytes, cbor, decode, rejects
from frame_cursor import FrameCursor
from frame_stream_wire import FrameGroup, FrameProjection, FrameReplica, binding
from ingress_wire import admit, close, sign
from segment_wire import SegmentWriter, seal_bytes, verifier
from witness_wire import Group
from wrp.frame_stream import FrameStream
from wrp.segments import Segment, state_hash


def simulate(root, *, publish=None, replica_factory=None):
    keys = [key(token_bytes(32)) for _ in range(9)]
    plan = [token_bytes(32), *map(public, keys[:4])]
    fields = [binding(plan), 'A', list(map(public, keys[4:7])), list(map(public, keys[7:]))]
    origin = Group(fields)
    cursor = Segment.genesis(origin.config)
    path = root/'reader.db'
    reader = FrameCursor(path, plan, fields, create=True)
    lag = FrameCursor(root/'lag.db', plan, fields, create=True)

    def member(i, create=False):
        folder = root/str(i)
        folder.mkdir(exist_ok=True)
        factory = replica_factory or FrameReplica
        return factory(folder, plan, fields, keys[4+i], create=create)

    replicas = [member(i, True) for i in range(3)]
    dropped = False

    def call(i, raw, snapshot):
        answer = replicas[i].vote(raw, snapshot)
        if dropped:
            raise TimeoutError
        return answer

    base = expected = None

    def writer(term, peers, count):
        group = FrameGroup(fields, cursor)
        view = FrameProjection(plan, group, base, expected)
        w = SegmentWriter(group, keys[7+(term-1)%2], root/f'leader{term}', call, view)
        assert w.recover(term, peers) == count
        return w

    def action(a, op, t, verb, obj):
        return sign(origin, keys[a], a, op, t, verb, obj)

    def cross(w, header, body, cut=False):
        nonlocal base, expected, cursor, replicas, reader
        old = reader.read()
        if cut:
            payload = cbor([plan, fields, cursor.config, cursor.start, w.commit])
            child = subprocess.run([sys.executable, '-B', str(Path(__file__).resolve()),
                                    'cut', str(path)], input=payload, timeout=15)
            assert child.returncode == 81
            reader = FrameCursor(path, plan, fields)
            assert reader.read() == old
        t, h, votes = decode(w.commit)
        rejects('quorum', reader.advance, cursor, cbor([t,h,votes[:1]]))
        assert reader.read() == old
        assert reader.advance(cursor, w.commit)
        rejects('stale segment', reader.advance, cursor, w.commit)
        following, digest = verifier(fields)(cursor, header)
        assert state_hash(body) == digest and len(body) < 160
        if publish:
            publish(plan, fields, cursor, w.commit)
        rejects('snapshot digest', replicas[0].install, header, body+b'x')
        for i, replica in enumerate(replicas):
            assert replica.install(header, body) == following.start
            replicas[i] = member(i)
            assert replicas[i].cursor == following and replicas[i].base == body
        seals.append([cursor, w.commit, body])
        base, expected, cursor = body, digest, following
        reader = FrameCursor(path, plan, fields, floor=cursor)
        assert reader.read() == (cursor,0,0,w.projection.state)

    # Byte and count reservations must leave enough space for both close and seal.
    projection = FrameProjection(plan, FrameGroup(fields, cursor))
    for tick in range(1,64):
        packet = action(0,tick,tick,'take',0)
        projection(projection.applied + [admit([packet]), close(tick,[packet])])
    assert len(projection.applied) == 126
    rejects('seal required', projection.check, admit([action(0,64,64,'take',0)]))
    projection.check(seal_bytes(cursor,projection.applied,projection.snapshot(projection)))
    projection = FrameProjection(plan, FrameGroup(fields, cursor))
    for tick in range(1,43):
        batch = [action(a,tick,tick,'take',0) for a in range(2)]
        projection(projection.applied + [admit(batch), close(tick,batch)])
    last = [action(a,43,43,'take',0) for a in range(3)]
    candidate = admit(last)
    size = sum(map(len,projection.applied)) + len(candidate)
    assert size <= 12160 < size + len(close(43,last)), size
    rejects('seal required', projection.check, candidate)
    projection.check(seal_bytes(cursor,projection.applied,projection.snapshot(projection)))
    print('PASS: retained close and seal capacity at 126 records and',size,'candidate bytes')
    seals = []
    all_peers = [0,1,2]
    a = writer(1, all_peers, 0)
    first = [action(i,1,1,'take',0) for i in range(3)]
    a.propose(admit(first), [0,1])
    if publish:
        publish(plan, fields, cursor, a.commit)
    assert reader.advance(cursor, a.commit)
    assert lag.advance(cursor, a.commit)
    rejects('open frame', a.seal, [0,1])
    rejects('incomplete set', a.projection.check, close(1,first[:2]))
    state, results = a.propose(close(1, first), [0,1])
    assert results[0] == [0,1,'ACQUIRED'] and state.inbox.scene.budget == 1
    if publish:
        publish(plan, fields, cursor, a.commit)
    # A signed proposal for a different checkpoint must fail before any vote.
    t, h, proof = decode(a.commit)
    false_body = cbor(['FS1', origin.config, 2, FrameStream().checkpoint()])
    wrong = seal_bytes(cursor,h,false_body)
    request = a.group.request(keys[7], t, 'append', h+[wrong], proof)
    rejects('seal', replicas[0].vote, request, false_body)
    dropped = True
    rejects('quorum', a.seal, [0,1])
    assert a.state == 'FENCED'
    dropped = False
    b = writer(2, [1,2], 3)
    assert b.state == 'SEALED'
    cross(b, b.group.header(b.commit), b.staged, cut=True)

    c = writer(1, all_peers, 0)
    rejects('configuration', replicas[0].vote, request, false_body)
    rejects('window', c.projection.check, admit([first[0]]))
    rejects('history required', c.projection.check, admit([action(0,1,2,'take',2)]))
    second = [action(1,2,2,'take',1), action(2,2,2,'take',1), action(3,1,2,'revoke',1)]
    c.propose(admit(second[:2]), [0,2])
    if publish:
        publish(plan, fields, cursor, c.commit)
    assert reader.advance(cursor, c.commit)
    before = c.commit
    c.propose(admit(second[2:]), [0,2])
    if publish:
        publish(plan, fields, cursor, c.commit)
    assert reader.advance(cursor, c.commit)
    rejects('preview rollback', reader.advance, cursor, before)
    d = writer(2, [1,2], 2)
    if publish:
        publish(plan, fields, cursor, d.commit)
    assert reader.advance(cursor, d.commit)
    assert not reader.advance(cursor, d.commit)
    rejects('stale term', reader.advance, cursor, c.commit)
    rejects('incomplete set', d.projection.check, close(2,second[:2]))
    state, results = d.propose(close(2,second), [1,2])
    assert results == [[3,1,'REVOKED'],[1,2,'DENIED'],[2,2,'ACQUIRED']]
    if publish:
        publish(plan, fields, cursor, d.commit)
    cross(d, *d.seal([1,2]), cut=True)

    e = writer(1, all_peers, 0)
    third = [action(1,3,3,'take',2), action(0,4,3,'shoot',2), action(2,3,3,'shoot',0)]
    e.propose(admit(third), all_peers)
    # An earlier operation number in the same open frame is still eligible.
    extra = action(0,3,3,'take',2)
    e.propose(admit([extra]), all_peers)
    state, results = e.propose(close(3,third+[extra]), all_peers)
    assert sorted(row[2] for row in results) == ['DENIED','EXHAUSTED','HIT','HIT']
    assert state.counters == (4,3,3,1)
    if publish:
        publish(plan, fields, cursor, e.commit)
    cross(e, *e.seal(all_peers))

    f = writer(1, all_peers, 0)
    rejects('history required', f.projection.check, admit([action(0,4,4,'take',2)]))
    fourth = [action(1,4,4,'take',2), action(2,4,4,'take',2)]
    f.propose(admit(fourth), all_peers)
    state, results = f.propose(close(4,fourth), all_peers)
    assert results == [[1,4,'DENIED'],[2,4,'INACTIVE']]
    if publish:
        publish(plan, fields, cursor, f.commit)
    assert reader.advance(cursor, f.commit)
    assert state.checkpoint() == [4,0,[0,2,-1],[False,True,False],True,[4,4,4,1]]
    rejects('stale segment', lag.advance, cursor, f.commit)
    for previous, cert, _ in seals:
        assert lag.advance(previous, cert)
    assert lag.advance(cursor, f.commit)
    assert lag.read() == reader.read() == (cursor,1,2,state)
    with lag.transaction() as db:
        db.execute('UPDATE active SET certificate=NULL')
    rejects('cursor integrity', lag.read)
    with reader.transaction() as db:
        db.execute('UPDATE active SET base=?', (base+b'x',))
    rejects('snapshot digest', reader.read)
    print('PASS: FS1 3 seals, 2 hard cuts, sealed and open takeover, lagging reader converged')
    print('PASS: FS1 snapshot bytes', [len(x[2]) for x in seals], 'final', state.checkpoint())
    return dict(origin=origin.config.hex(), binding=cbor([plan,fields]).hex(), seals=[[cert.hex(),body.hex()]
                for _,cert,body in seals], active=f.commit.hex(), final=state.checkpoint())


def boundaries():
    state = FrameStream()
    maximum = 0
    for tick in range(1,10001):
        state = state.admit([[0,tick,tick,'take',0]])
        state,_ = state.close(tick)
        if tick % 10 == 0:
            raw = cbor(state.checkpoint())
            maximum = max(maximum,len(raw))
            state = FrameStream.restore(decode(raw))
    assert not state.inbox.scene.receipts and state.counters == (10000,0,0,0)
    rejects('history required',state.admit,[[0,9000,10001,'take',1]])
    bad = state.checkpoint()
    bad[5][0] = True
    rejects('counters',FrameStream.restore,bad)
    print('PASS: compact state model 10000 ticks, 1000 restores, max body bytes',maximum)


if __name__ == '__main__':
    if not __debug__:
        raise RuntimeError('requires assertions')
    if sys.argv[1:2] == ['cut']:
        plan, fields, config, start, certificate = decode(sys.stdin.buffer.read(65537))
        reader = FrameCursor(Path(sys.argv[2]),plan,fields)
        reader.advance(Segment(config,start),certificate,before_commit=lambda: os._exit(81))
        raise AssertionError('missing hard cut')
    boundaries()
    with TemporaryDirectory() as tmp:
        data = simulate(Path(tmp))
        out = Path(sys.argv[1]) if len(sys.argv) == 2 else Path(tmp)/'fixture.json'
        with out.open('x', encoding='utf8') as f:
            json.dump(data,f,indent=2)
        subprocess.run(['node', str(Path(__file__).resolve().parent / 'node' / 'audit_frame_stream.mjs'),
                        str(out), data['origin']], timeout=15, check=True)
