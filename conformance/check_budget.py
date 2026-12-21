"""A1 conformance: direct signed grants, concurrent submissions and lost replies."""
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
import json
from multiprocessing import get_context
import os
from pathlib import Path
from secrets import token_bytes
import sys
from tempfile import TemporaryDirectory
from threading import Barrier

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from agent_wire import Authority, SCOPE, command, issue, revoke
from check_identity import public
from core_wire import NOW
from wrp.budget import Budget, Grant

LOST = 71


def contender(path, owner, pair, barrier):
    authority = Authority(path,owner)
    barrier.wait(timeout=12)
    authority.submit(*map(bytes.fromhex,pair), lambda: NOW)
    # All three decisions are durable but no application-level reply reaches the caller.
    os._exit(LOST)


def compete(path, owner, pairs):
    if len(pairs) != 3:
        raise ValueError('participants')
    ctx = get_context('spawn')
    barrier = ctx.Barrier(3)
    children = []
    try:
        for pair in pairs:
            child = ctx.Process(target=contender,args=(path,owner,pair,barrier))
            child.start()
            children.append(child)
        for child in children:
            child.join(20)
            if child.exitcode != LOST:
                raise RuntimeError(f'contender exit {child.exitcode}')
    finally:
        for child in children:
            if child.is_alive():
                child.terminate()
                child.join(5)


def handle(path, request):
    task, pin, *args = request
    owner = bytes.fromhex(pin)
    try:
        authority = Authority(path,owner,create=task=='init')
        if task == 'race':
            compete(path,owner,args)
            return 'replies-lost'
        if task == 'submit':
            return authority.submit(*map(bytes.fromhex,args),lambda: NOW)
        if task == 'revoke':
            authority.revoke(bytes.fromhex(args[0]))
        elif task == 'audit':
            return authority.pool.audit()
        elif task != 'init':
            raise ValueError('task')
    except ValueError as exc:
        return str(exc)
    return 'ok'


def scenario(exchange, fixed=False):
    def new(i):
        return Ed25519PrivateKey.from_private_bytes(bytes([i])*32) if fixed else Ed25519PrivateKey.generate()

    owner = new(1)
    agents = [new(i) for i in range(2,5)]
    pin = public(owner).hex()
    grants = [issue(owner,public(agent),bytes([10+i])*32 if fixed else token_bytes(32),
                    80,NOW,NOW+60000) for i,agent in enumerate(agents)]
    trace = []

    def rpc(task,*args):
        req = [task,pin,*args]
        result = exchange(req)
        trace.append([req,result])
        return result

    def pair(index, op='order', amount=60):
        grant = grants[index]
        return [grant.hex(),command(agents[index],grant,op,amount).hex()]

    def spend(i, op='order', amount=60):
        return rpc('submit',*pair(i,op,amount))

    def check_audit(balance, n, decisions):
        assert rpc('audit') == dict(balance=balance, used=100-balance, allocations=n, decisions=decisions)

    assert rpc('init') == 'ok'
    assert exchange(['audit',public(agents[0]).hex()]) == 'owner'
    for scope in [replace(SCOPE,world='other'),replace(SCOPE,domain='other'),
                  replace(SCOPE,resource='wood'),replace(SCOPE,action='sell'),replace(SCOPE,pool='other')]:
        wrong = issue(owner,public(agents[0]),bytes(32),80,NOW,NOW+100,scope)
        assert rpc('submit',wrong.hex(),command(agents[0],wrong,'x',1).hex()) == 'scope'
    for signer in (owner,agents[1]):
        forged = command(signer,grants[0],'x',1)
        assert rpc('submit',grants[0].hex(),forged.hex()) == 'signature'
    delegated = issue(agents[0],public(agents[1]),bytes(32),10,NOW,NOW+1)
    assert rpc('submit',delegated.hex(),command(agents[1],delegated,'x',1).hex()) == 'signature'
    assert rpc('revoke',revoke(agents[0],grants[1]).hex()) == 'signature'
    for low,high in [(NOW-100,NOW),(NOW+1,NOW+100)]:
        old = issue(owner,public(agents[0]),bytes(32),20,low,high)
        assert rpc('submit',old.hex(),command(agents[0],old,'x',1).hex())['status'] == 'DENIED'
    for units in (0,-1,True,2**63):
        assert spend(0,'x',units) == 'command'
    orphan = issue(owner,public(agents[1]),bytes(32),50,NOW,NOW+1)
    assert rpc('submit',orphan.hex(),pair(1)[1]) == 'binding'
    assert rpc('revoke',revoke(owner,orphan).hex()) == 'ok'
    assert rpc('submit',orphan.hex(),command(agents[1],orphan,'x',1).hex())['status'] == 'DENIED'
    check_audit(100,0,0)
    if fixed:
        for i in range(3):
            assert spend(i)['replayed'] is False
    else:
        assert rpc('race',*(pair(i) for i in range(3))) == 'replies-lost'
    check_audit(40,1,3)
    replies = [spend(i) for i in range(3)]
    assert sorted(x['status'] for x in replies) == ['COMMITTED','REJECTED','REJECTED']
    assert all(x['replayed'] for x in replies)
    assert sorted(x['position'] for x in replies) == [1,2,3]
    winner = next(i for i,x in enumerate(replies) if x['status']=='COMMITTED')
    assert replies[winner]['position'] == 1
    other = (winner+1)%3
    assert spend(winner,'order',59)['status'] == 'ID_CONFLICT'
    assert spend(winner,'excess',21)['status'] == 'REJECTED'
    check_audit(40,1,4)
    for _ in range(2):
        assert rpc('revoke',revoke(owner,grants[winner]).hex()) == 'ok'
    assert spend(winner)['status'] == 'DENIED'
    assert spend(winner,'revoked',1)['status'] == 'DENIED'
    check_audit(40,1,4)
    assert spend(other,'left',40)['status'] == 'COMMITTED'
    assert spend(other,'empty',1)['status'] == 'REJECTED'
    assert spend(other,'left',40)['replayed']
    check_audit(0,2,6)
    return trace


def edge_cases(root):
    path = root / 'edges.db'
    cap = 2**63-1
    pool = Budget(path,SCOPE,create_with=cap)
    grant = Grant(SCOPE,'agent',cap,0,NOW+1,bytes(32))
    barrier = Barrier(8)

    def race(_):
        barrier.wait(timeout=10)
        return pool.spend(grant,'one',cap-1,lambda: NOW)

    with ThreadPoolExecutor(max_workers=8) as executor:
        replies = list(executor.map(race,range(8)))
    assert all(r.position == 1 and r.status == 'COMMITTED' for r in replies)
    assert sum(r.replayed for r in replies) == 7
    assert pool.spend(grant,'too-much',2,lambda: NOW).status == 'REJECTED'
    assert pool.audit() == dict(balance=1, used=cap-1, allocations=1, decisions=2)
    assert pool.spend(grant,'deadline',1,iter([NOW,NOW+1]).__next__).status == 'DENIED'
    assert pool.spend(grant,'last',1,lambda: NOW).status == 'COMMITTED'
    assert pool.audit() == dict(balance=0, used=cap, allocations=2, decisions=3)
    print('PASS: A1 eight same-key writers, expiry before write, exact int64 ceiling')


def worker():
    for line in sys.stdin.buffer:
        if len(line)>16384:
            raise ValueError('lab message limit')
        print(json.dumps(handle(Path('budget.db'),json.loads(line))),flush=True)


if __name__ == '__main__':
    if sys.flags.optimize:
        raise RuntimeError('requires assertions')
    if sys.argv[1:] == ['--worker']:
        worker()
    else:
        vector = Path(__file__).resolve().parents[1]/'specs/v0.6/agent-budget-1.json'
        with TemporaryDirectory() as folder:
            root = Path(folder)
            data = dict(generator='check_budget.py/1', steps=scenario(lambda q: handle(root/'fixed.db',q),True))
            if sys.argv[1:] == ['--generate']:
                vector.write_text(json.dumps(data,indent=2)+'\n',encoding='utf8')
            else:
                assert data == json.loads(vector.read_text(encoding='utf8'))
                edge_cases(root)
                trace = scenario(lambda q: handle(root/'race.db',q))
                print('PASS: A1', len(trace), 'steps, 3 concurrent writers, 3 lost replies, 60+40 of 100')
