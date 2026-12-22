"""Differential testing of two independent Craft state machines. Lab inputs only."""
from contextlib import closing
import json
from pathlib import Path
from random import Random
import subprocess
from tempfile import TemporaryDirectory

from check_craft import BODY, CTX, CLIENT, FRAME, HERE, OP, audit, now
from core_wire import context, pack, unpack, NOW
from craft_domain import connect, initialize, lookup, resolve, submit


def command(op=OP, msg='retry', **changes):
    return dict(kind='send', hex=pack(context('Command', msg),
                                    BODY | dict(operation=op) | changes, CLIENT).hex())


def python_step(path, req):
    kind = req['kind']
    try:
        if kind == 'send':
            return submit(path, bytes.fromhex(req['hex']), now).hex()
        if kind == 'query':
            return list(lookup(path, req['op']))
        if kind in ('cancel','finish'):
            return resolve(path, req['op'], cancel=kind=='cancel')
        with closing(connect(path)) as db:
            if kind == 'revoke':
                db.execute('UPDATE account SET epoch=epoch+1')
            elif kind == 'access':
                db.execute('UPDATE account SET can_read=?', (req['allow'],))
            else:
                raise AssertionError(kind)
    except ValueError:
        return 'INVALID'


def view(path):
    with closing(connect(path)) as db:
        return [[list(row) for row in db.execute(q)] for q in (
            'SELECT available,epoch,can_read FROM account',
            'SELECT op,digest,CAST(epoch AS TEXT),initial,state FROM decisions ORDER BY op',
            'SELECT op FROM panels ORDER BY op',
            'SELECT seq,op,state FROM events ORDER BY seq',
            'SELECT seq FROM outbox ORDER BY seq')]


def cases():
    yield dict(kind='query', op=OP)
    yield command(actor='other')
    yield command(epoch=True)
    yield command(epoch=2**63)
    yield command(epoch=2**63-1,op='max')
    yield command(msg='x'*129)
    yield command(op='bad\n')
    yield command(required='extra')
    yield command(op='stale-epoch',epoch=0)
    yield command(op='wrong',recipe='unknown')
    yield dict(kind='send',hex=FRAME[:-1].hex())
    yield dict(kind='send',hex=(FRAME[:-1]+bytes([FRAME[-1]^1])).hex())
    for i,v in ((0,False),(1,'old'),(5,'different'),(8,NOW)):
        ctx=CTX.copy()
        ctx[i]=v
        yield dict(kind='send',hex=pack(ctx,BODY,CLIENT).hex())
    yield command() | dict(cut='before')
    yield command() | dict(cut='after')
    yield command(msg='m'*128)
    yield command(recipe='other')
    yield command('no-stock')
    yield dict(kind='revoke')
    yield dict(kind='finish',op=OP,cut='after')
    yield dict(kind='query',op=OP)
    yield command('no-stock')
    yield command()
    yield dict(kind='access',allow=False)
    yield command()
    yield dict(kind='query',op=OP)
    yield dict(kind='access',allow=True)
    yield command('refund',epoch=2)
    yield dict(kind='cancel',op='refund',cut='before')
    yield dict(kind='cancel',op='refund')
    yield command('panel',epoch=2)
    yield dict(kind='finish',op='panel',cut='before')
    yield dict(kind='finish',op='panel',cut='after')
    yield dict(kind='cancel',op='panel')
    yield command('panel',epoch=2,msg='again')


def random_cases():
    rng=Random(2917)
    epoch=1
    for i in range(120):
        op='task-'+str(rng.randrange(12))
        kind=rng.choice(['send','send','query','finish','cancel','revoke'])
        if kind=='send':
            yield command(op,'tx-'+str(i),epoch=rng.choice([epoch,1]))
        elif kind=='revoke':
            epoch+=1
            yield dict(kind=kind)
        else:
            yield dict(kind=kind,op=op)


def compare(root, steps):
    py=root/'python.db'
    initialize(py)
    def start():
        return subprocess.Popen(['node',str(HERE / 'node' / 'craft_node.mjs'),str(root/'node.db')],
                                stdin=subprocess.PIPE,stdout=subprocess.PIPE,text=True)
    def send(proc, step):
        proc.stdin.write(json.dumps(step)+'\n')
        proc.stdin.flush()
    proc=start()
    cuts=0
    try:
        for i,step in enumerate(steps,1):
            cut=step.get('cut')
            send(proc,step)
            if cut:
                assert proc.wait(timeout=10)==79
                proc.stdin.close()
                proc.stdout.close()
                proc=start()
                cuts+=1
                if cut=='after':
                    python_step(py,step)
                step=dict(kind='query',op=step.get('op',OP))
                send(proc,step)
            expected=python_step(py,step)
            actual,snap=json.loads(proc.stdout.readline())
            assert actual==expected,(i,step,actual,expected)
            assert snap==view(py),(i,step,snap,view(py))
            if step['kind']=='send' and actual!='INVALID':
                unpack(bytes.fromhex(actual),'Receipt',NOW)
        audit(py)
        print(f'PASS: {i} differential steps, {cuts} Node process exits')
    finally:
        proc.stdin.close()
        proc.wait(timeout=10)
        proc.stdout.close()
    assert proc.returncode==0


if __name__=='__main__':
    if not __debug__:
        raise RuntimeError('enable assertions')
    for steps in (cases(),random_cases()):
        with TemporaryDirectory() as folder:
            compare(Path(folder),steps)
