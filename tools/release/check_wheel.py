"""Install an explicit workshop wheel in an isolated temporary environment."""
import argparse
from hashlib import sha256
import json
import os
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
from zipfile import ZipFile


def check(wheel, root):
    with ZipFile(wheel) as archive:
        names = archive.namelist()
        assert any(n.endswith('.dist-info/licenses/LICENSE') for n in names)
        assert {n for n in names if '.dist-info/' not in n} == {
            'wrp/' + name + '.py' for name in ('__init__', '__main__', 'cli', 'storage', 'workshop', 'replay', 'decisions', 'negotiation', 'identity', 'budget', 'escrow', 'witness', 'segments', 'chunks', 'retention', 'capacity', 'active_guard', 'ordered', 'receipts', 'continuity', 'liveness', 'membership', 'frames', 'ingress', 'subscription', 'frame_stream', 'retention_gate', 'seal_journal', 'coordinator_fence')}
        for name in names:
            if name.endswith('.py'):
                assert archive.read(name) == (Path(__file__).resolve().parents[2] / name).read_bytes()
    env = {k: v for k, v in os.environ.items() if k not in ('PYTHONHOME', 'PYTHONPATH')}
    env['PYTHONNOUSERSITE'] = '1'

    def execute(*args):
        return subprocess.check_output(args, cwd=root, env=env, timeout=90)

    prefix = root / 'isolated'
    execute(sys.executable, '-I', '-m', 'venv', prefix)
    scripts = prefix / ('Scripts' if os.name == 'nt' else 'bin')
    python = scripts / ('python.exe' if os.name == 'nt' else 'python')
    cli = scripts / ('wrp.exe' if os.name == 'nt' else 'wrp')
    execute(python, '-I', '-m', 'pip', '--isolated', 'install', '--no-index', '--no-deps', wheel)

    def call(*args):
        return json.loads(execute(cli, '--world', 'demo', *args))

    before = call('init')
    assert call('craft', 'hull-01', '--epoch', '1')['decision'] == 'RESERVED'
    program = """import json, sys, wrp
from pathlib import Path
from wrp import Workshop
from wrp.decisions import Journal, Operation
journal = Journal('receipts.db', create=True)
assert journal.submit(Operation('w','d','a','k'), 'x', authorize=lambda *_: True, apply=lambda db: 'COMMITTED').position == 1
from wrp.budget import Budget, Grant, Scope
scope = Scope('p','w','d','pool','alloy','consume')
pool = Budget('pool.db',scope,create_with=100)
grant = Grant(scope,'agent',65,0,100,bytes(32))
assert pool.spend(grant,'a',60,lambda:1).status == 'COMMITTED'
assert pool.spend(grant,'b',6,lambda:1).status == 'REJECTED'
assert pool.audit()['balance'] == 40
from wrp.escrow import Escrow
a = Escrow('regional.db',scope,bytes(32),'A',{'A':40,'B':60},create=True)
assert a.send('B','x',5) == 'PENDING' and a.snapshot()['balance'] == 35
from wrp.witness import Witness
voter = Witness('witness.db',bytes(32),bytes(range(32)),create=True)
assert voter.prepare(1) == (0,[])
voter.accept(1,[],adoption=True)
voter.accept(1,[b'entry'],adoption=False)
assert voter.prepare(2) == (1,[b'entry'])
from wrp.segments import Archive, RecoveryAnchor, Segment
base = Segment.genesis(bytes(32))
archive = Archive('history.db',base,create=True)
assert archive.read(archive.stage(b'demo')) == b'demo'
anchor = RecoveryAnchor('anchor.db',base,create=True)
assert anchor.recover(archive,lambda *_: None)==(base,None)
assert RecoveryAnchor('anchor.db',base).current()==base
from wrp.chunks import ChunkArchive, Manifest, BLOCK_SIZE
chunks = ChunkArchive('chunks.db',base,create=True)
state = b'x'*(BLOCK_SIZE+1)
descriptor = Manifest.from_state(state)
root = chunks.begin(descriptor.encode())
assert chunks.missing(root)==[0,1]
chunks.put(root,1,state[BLOCK_SIZE:])
assert ChunkArchive('chunks.db',base).missing(root)==[0]
chunks.put(root,0,state[:BLOCK_SIZE])
assert chunks.stage(state)==root and chunks.read(root)==state
from wrp.retention import RetainedArchive
retained = RetainedArchive('retained.db',base,create=True)
assert retained.stage(state,expected=base)==root
retained.hold(bytes(32),root)
retained = RetainedArchive('retained.db',base)
assert retained.release(bytes(32))==1
assert retained.collect(lambda *_: None)['retained_blocks']==2
retained.require_candidate(base,root)
from wrp.capacity import CapacityArchive, NORMAL_MANIFESTS, check_capacity
check_capacity(1,10,1024,0)
guarded = CapacityArchive('guarded.db',base,create=True)
for i in range(NORMAL_MANIFESTS):
    guarded.stage(bytes([i]))
try:
    guarded.stage(b'full')
except ValueError as exc:
    assert str(exc)=='reserved inventory'
else:
    raise AssertionError('missing inventory reserve')
assert guarded.begin_seal(descriptor.encode(),expected=base)==root
assert CapacityArchive('guarded.db',base).stage(state)==root
from wrp.active_guard import ActiveGuard
pin = ActiveGuard('active.db',base,bytes(range(32)),create=True)
protected = pin.witness('local.db',base,create=True)
assert protected.prepare(1)==(0,[])
protected.accept(1,[b'entry'],adoption=True)
pin = ActiveGuard('active.db',base,bytes(range(32)))
assert pin.position().count==1
pin.rebuild('rebuilt.db',pin.position(),[b'entry'])
assert pin.witness('rebuilt.db',base).prepare(2)==(1,[b'entry'])
try:
    protected.prepare(3)
except ValueError as exc:
    assert str(exc)=='guard mismatch'
else:
    raise AssertionError('stale copy voted')
from wrp.ordered import Stream
s = Stream.new(bytes(32),5)
s,result = s.submit(1,[[bytes(32),3]])
assert result==('DECIDED',(1,))
s,_ = s.control('delivered',1,s.at(1))
s,_ = s.control('close',1,s.at(1))
s = Stream.restore(s.encode(),bytes(32),5)
assert s.balance==2 and s.spent==3 and s.submit(1,[[bytes(32),3]])==(s,'HISTORY_REQUIRED')
from wrp.receipts import ReceiptStore,tree,inclusion,ROW
rows = [ROW.pack(i,bytes(32),1,1) for i in (1,2,3)]
store = ReceiptStore('ranges.db',bytes(32),create=True)
def pinned(cert):
    assert cert==b'test'
    return 1,3,tree(rows)[0]
assert store.append(b'test',b''.join(rows),pinned)
cert,row,path = ReceiptStore('ranges.db',bytes(32)).proof(3,pinned)
assert row==rows[2] and inclusion(row,2,3,path)==pinned(cert)[2]
from wrp.subscription import Subscription
def checked_cursor(raw):
    assert raw in (b'a', b'b')
    return (1 if raw==b'a' else 2), [b'x']
watch = Subscription('reader.db',bytes(32),checked_cursor,create=True)
assert watch.read()==b'' and watch.advance(b'a') and not watch.advance(b'a')
assert watch.advance(b'b') and Subscription('reader.db',bytes(32),checked_cursor).read()==b'b'
from wrp.retention_gate import RetentionGate
gate = RetentionGate([('a', lambda x: x == b'seal'), ('b', lambda x: x == b'seal')])
assert gate.confirm(b'seal') == ('a', 'b')
try:
    gate.confirm(b'old')
except ValueError as exc:
    assert str(exc) == 'archive durability'
else:
    raise AssertionError('retention gate did not block')
from wrp.frame_stream import FrameStream
stream, _ = FrameStream().admit([[0,1,1,'take',0]]).close(1)
assert stream.counters==(1,0,0,0) and FrameStream.restore(stream.checkpoint())==stream
from wrp.ingress import Inbox
command = [0,1,1,'take',0]
inbox = Inbox().admit([command])
assert inbox.status(command)=='ADMITTED' and inbox.scene.budget==2
inbox,_ = inbox.close(1)
assert inbox.status(command)=='ACQUIRED' and inbox.scene.budget==1
from wrp.frames import Scene
start = Scene()
post,events = start.step(1,[[1,1,1,'take',0],[0,1,1,'take',0]])
assert start.budget==2 and post.budget==1 and post.items[0]==0
assert events==[[0,1,'ACQUIRED'],[1,1,'TAKEN']]
from wrp.membership import RetiringWitness
seat = RetiringWitness('seat.db',bytes(32),bytes(range(32)),create=True)
seat.prepare(1)
seat.accept(1,[],adoption=True)
assert seat.retire(1,[],bytes([9])*32)
try:
    RetiringWitness('seat.db',bytes(32),bytes(range(32))).prepare(2)
except ValueError as exc:
    assert str(exc)=='retired'
else:
    raise AssertionError('retirement lost')
from wrp.liveness import HeartbeatWindow
times = iter([0,1,2,3])
watch = HeartbeatWindow(1,2,clock=lambda:next(times))
assert watch.pulse(1,1) and not watch.pulse(1,1) and watch.remaining()==0
from wrp.continuity import Portfolio,Restore
def check_local(account,origin,seq,request,proof):
    assert account==bytes(32) and seq==1 and request==b'one' and proof==b'two'
    return 'COMMITTED'
wallet = Portfolio('wallet.db',bytes(32),check_local,create=True)
batch = [[bytes(32),1,b'one',b'two']]
assert wallet.merge(batch)==1 and wallet.merge(batch)==0
assert wallet.get(bytes(32),1)==('COMMITTED',batch[0])
from wrp.coordinator_fence import CoordinatorFence
fence = CoordinatorFence('member.db', bytes(32), bytes(range(32)), create=True)
fence.promise(3, bytes(32))
assert CoordinatorFence('member.db', bytes(32), bytes(range(32))).execute(3, bytes(32), lambda: 7) == 7
from wrp.seal_journal import SealJournal
from wrp.segments import Segment
genesis = Segment.genesis(bytes(32))
handoff = SealJournal('handoff.db', genesis, create=True)
assert handoff.prepare(genesis, b'proof', lambda cursor, raw: None)
assert SealJournal('handoff.db', genesis).status() == (genesis, True)
assert handoff.resume(lambda cursor, raw: cursor.successor(1, bytes(32))).start == 1
assert handoff.claim(0) == 1
replacement = SealJournal('handoff.db', genesis)
assert replacement.claim(1) == 2
try:
    handoff.active(lambda _: None)
except ValueError as exc:
    assert str(exc) == 'stale coordinator'
else:
    raise AssertionError('old coordinator not fenced')
from wrp.identity import Account
assert Account.anchor('wrp:principal:alice',bytes(32),bytes(range(32))).epoch == 0
from wrp.negotiation import negotiate
offer = dict(world='demo', config=bytes(32), profiles=['core'], features=[], required=[], max_frame=4096)
assert negotiate(offer, dict(offer, max_frame=2048)).max_frame == 2048
assert Path(wrp.__file__).resolve().is_relative_to(Path(sys.prefix).resolve())
print(json.dumps(Workshop('demo').finish('hull-01')))
"""
    assert json.loads(execute(python, '-I', '-c', program))['state'] == 'COMPLETED'
    assert call('status') == dict(before, available=0, panels=['hull-01'], position=2)
    print('Offline install, package contents, CLI and Python interface passed')
    print(wheel.name, sha256(wheel.read_bytes()).hexdigest())


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('wheel', type=Path)
    args = parser.parse_args()
    with TemporaryDirectory() as folder:
        check(args.wheel.resolve(), Path(folder))
