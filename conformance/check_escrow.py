"""Three isolated E1 stores. Run B in disposable processes, optionally via SSH."""
from concurrent.futures import ThreadPoolExecutor
from hashlib import sha256
import json
import os
from pathlib import Path
from secrets import token_bytes
import subprocess
import sys
from tempfile import TemporaryDirectory
from threading import Barrier

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from agent_wire import SCOPE, issue, command, revoke, sign
from check_identity import public
from core_wire import NOW
from escrow_wire import ACK, MOVE, SHARES, Region, allocate
from wrp.escrow import reconcile, regional_scope

CRASH = 73


def key(seed):
    return Ed25519PrivateKey.from_private_bytes(seed)


def handle(folder, name, request):
    task, *args = request
    seedfile, db, config = (folder/(name+suffix) for suffix in ('.seed','.db','.json'))
    if task == 'key':
        with seedfile.open('xb') as f:
            f.write(token_bytes(32))
    secret = key(seedfile.read_bytes())
    if task == 'key':
        return public(secret).hex()
    if task == 'init':
        with config.open('x',encoding='ascii') as f:
            json.dump(args,f)
    owner, manifest = map(bytes.fromhex,json.loads(config.read_text(encoding='ascii')))
    region = Region(db,name,secret,owner,manifest,create=task=='init')
    try:
        if task == 'spend':
            return region.agent.submit(*map(bytes.fromhex,args), lambda: NOW)['status']
        if task == 'revoke':
            region.agent.revoke(bytes.fromhex(args[0]))
        elif task == 'audit':
            return region.store.snapshot()
        elif task == 'pending':
            return [raw.hex() for raw in region.pending()]
        elif task in ('send','send-exit'):
            raw = region.send(*args)
            if task == 'send-exit':
                os._exit(CRASH)
            return raw.hex()
        elif task in ('accept','accept-exit'):
            ack = region.receive(args[0],bytes.fromhex(args[1]))
            if task == 'accept-exit':
                os._exit(CRASH)
            return ack.hex()
        elif task == 'ack':
            region.acknowledge(args[0],bytes.fromhex(args[1]))
        elif task != 'init':
            raise ValueError('task')
        return 'ok'
    except ValueError as exc:
        return str(exc)


def local_worker(root, request):
    child = subprocess.run([sys.executable,'-B',str(Path(__file__).resolve()),'--worker'],
                           input=json.dumps(request),text=True,capture_output=True,cwd=root,timeout=15)
    if child.returncode == CRASH:
        return 'exited'
    if child.returncode:
        raise RuntimeError(child.stderr)
    return json.loads(child.stdout)


def scenario(root, remote=None, *, fixed=False):
    trace = []
    def call(name, *args):
        if name == 'B' and not fixed:
            answer = remote(list(args)) if remote else local_worker(root,list(args))
        else:
            answer = handle(root,name,list(args))
        trace.append([name,list(args),answer])
        return answer

    owner = key(bytes([1])*32) if fixed else Ed25519PrivateKey.generate()
    agent = key(bytes([2])*32) if fixed else Ed25519PrivateKey.generate()
    if fixed:
        keys = {}
        for i,r in enumerate(SHARES,3):
            seed = bytes([i])*32
            (root/(r+'.seed')).write_bytes(seed)
            keys[r] = public(key(seed))
    else:
        keys = {r:bytes.fromhex(call(r,'key')) for r in SHARES}
    manifest = allocate(owner,keys,bytes([6])*32 if fixed else token_bytes(32))
    plan = sha256(manifest).digest()
    grants = {}
    for r in SHARES:
        assert call(r,'init',public(owner).hex(),manifest.hex()) == 'ok'
        grants[r] = issue(owner,public(agent),bytes([7])*32 if fixed else token_bytes(32),
                          100,NOW,NOW+60000,regional_scope(SCOPE,plan,r))

    def spend(r, op, amount, source=None):
        grant = grants[source or r]
        return call(r,'spend',grant.hex(),command(agent,grant,op,amount).hex())

    floors = {}
    def audit(available, used, transit):
        snapshots = [call(r,'audit') for r in SHARES]
        assert reconcile(plan,SHARES,snapshots,floors=floors or None) == dict(
            available=available,reserved=used,in_transit=transit)
        floors.update({v['region']:v for v in snapshots})
        return snapshots

    # No region exchanges messages while reserving its initial rights.
    assert spend('A','build',30) == spend('B','build',35) == spend('C','build',20) == 'COMMITTED'
    assert spend('B','more',1) == 'REJECTED'
    assert spend('C','foreign',1,'A') == 'scope'
    before_moves = audit(15,85,0)
    a = call('A','send','B','supply',8)
    c = call('C','send','B','supply',3)
    assert call('A','send','B','supply',8) == a
    assert call('A','send','C','supply',8) == 'ID_CONFLICT'
    assert call('A','send','B','negative',True) == 'transfer'
    assert call('C','accept','A',a) == 'route'
    assert call('B','accept','A',a[:-2]+('%02x' % (int(a[-2:],16)^1))) == 'signature'
    assert spend('A','overspend',3) == 'REJECTED'
    frozen = audit(4,85,11)
    # Reverse delivery order and deliver an already-credited packet again after lost ACK.
    ack_c = call('B','accept','C',c)
    assert call('C','ack','B',ack_c) == 'ok'
    if not fixed:
        assert call('B','accept-exit','A',a) == 'exited'
    else:
        call('B','accept','A',a)
    assert call('A','pending') == [a]
    assert call('A','ack','B',ack_c) == 'route'
    credited = audit(15,85,0)
    def rejected(views, reason, *, known=None):
        try:
            reconcile(plan,SHARES,views,floors=known)
        except ValueError as error:
            assert str(error)==reason, error
        else:
            raise AssertionError('stale or inconsistent audit accepted')

    rejected([before_moves[0],*credited[1:]],'orphan')
    rejected([credited[0],frozen[1],credited[2]],'missing credit')
    rejected([credited[0],frozen[1],credited[2]],'credit rollback',known=floors)
    rejected(before_moves,'debit rollback',known=floors)
    rejected(credited[:-1],'incomplete')
    assert spend('B','more',1) == 'REJECTED'
    assert spend('B','second',6) == 'COMMITTED'
    ack_a = call('B','accept','A',a)
    assert call('B','accept','A',a) == ack_a
    assert call('A','ack','B',ack_a) == call('A','ack','B',ack_a) == 'ok'
    assert call('A','pending') == []
    audit(9,91,0)
    # Crash after debit before dispatch. Rebuild only from B's durable outgoing log.
    if not fixed:
        assert call('B','send-exit','C','share',5) == 'exited'
    else:
        call('B','send','C','share',5)
    audit(4,91,5)
    [b] = call('B','pending')
    assert call('B','send','C','share',5) == b
    ack_b = call('C','accept','B',b)
    assert call('B','ack','C',ack_b) == 'ok'
    assert call('B','pending') == []
    assert spend('C','last',7) == 'COMMITTED'
    assert spend('A','last',2) == 'COMMITTED'
    assert call('B','revoke',revoke(owner,grants['B'],regional_scope(SCOPE,plan,'B')).hex()) == 'ok'
    assert spend('B','build',35) == 'DENIED'
    final = audit(0,100,0)
    assert [v['used'] for v in final] == [32,41,27]
    rejected(credited,'reservation rollback',known=floors)
    # A coherent earlier global snapshot passes conservation without external history.
    assert reconcile(plan,SHARES,credited)['reserved'] == 85
    return trace


def race(root):
    owner = Ed25519PrivateKey.generate()
    keys = {r:Ed25519PrivateKey.generate() for r in SHARES}
    plan = allocate(owner,{r:public(k) for r,k in keys.items()},token_bytes(32))
    a,b = [Region(root/r,r,keys[r],public(owner),plan,create=True) for r in 'AB']
    grant = issue(owner,public(keys['C']),token_bytes(32),40,NOW,NOW+1,a.store.pool.scope)
    barrier = Barrier(2)
    def writer(send):
        barrier.wait(timeout=8)
        if send:
            return a.store.send('B','race',30)
        return a.agent.submit(grant,command(keys['C'],grant,'reserve',30),lambda: NOW)['status']
    with ThreadPoolExecutor(max_workers=2) as pool:
        results = list(pool.map(writer,[True,False]))
    assert results in (['PENDING','REJECTED'],['REJECTED','COMMITTED'])
    assert a.store.snapshot()['balance']==10
    raw = a.send('B','same',10)
    with ThreadPoolExecutor(max_workers=8) as pool:
        receipts = list(pool.map(lambda _:b.receive('A',raw),range(8)))
    assert len(set(receipts))==1 and b.store.snapshot()['balance']==45
    for body,reason in [([a.plan,'A','B','same',9],'ID_CONFLICT'),
                        ([bytes(32),'A','B','same',10],'route')]:
        try:
            b.receive('A',sign(keys['A'],MOVE,body))
        except ValueError as exc:
            assert str(exc)==reason
        else:
            raise AssertionError('invalid transfer accepted')
    try:
        a.acknowledge('B',sign(keys['B'],ACK,[a.plan,'A','B','same',9]))
    except ValueError as exc:
        assert str(exc)=='receipt'
    else:
        raise AssertionError('invalid receipt accepted')


if __name__ == '__main__':
    if sys.flags.optimize:
        raise RuntimeError('requires assertions')
    if sys.argv[1:] == ['--worker']:
        print(json.dumps(handle(Path.cwd(),'B',json.loads(sys.stdin.buffer.readline(16384)))))
    else:
        vector = Path(__file__).resolve().parents[1]/'specs/v0.6/escrow-1.json'
        with TemporaryDirectory() as folder:
            trace = scenario(Path(folder),fixed=True)
            raw = json.dumps(dict(generator='check_escrow.py/1',steps=trace),indent=2)+'\n'
            if sys.argv[1:] == ['--generate']:
                vector.write_text(raw,encoding='utf8')
            else:
                assert json.loads(raw)==json.loads(vector.read_text(encoding='utf8'))
        if not sys.argv[1:]:
            with TemporaryDirectory() as folder:
                trace = scenario(Path(folder))
                race(Path(folder))
                print('PASS: E1',len(trace),'steps, 2 hard exits, 8 duplicate arrivals, 32+41+27=100')
