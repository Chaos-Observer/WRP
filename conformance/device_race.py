"""Force two real SQLite writers to contend at the I1/Craft transaction boundary."""
from contextlib import closing
from multiprocessing import get_context
from pathlib import Path
from secrets import token_bytes
import sqlite3
import sys
from tempfile import TemporaryDirectory
from unittest.mock import patch

from check_device_session import BODY, OFFER, Peer, endorse
from check_identity import event, public
from core_wire import ACTOR, CLIENT, NOW, context, pack, unpack
from craft_domain import storage
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from device_session import DeviceSession, challenge
from handshake import digest, finish, respond, start
from identity_log import Account, apply, current, synchronize


def writer(path, action, leader, locked, busy, output, session, command, proof, removal, target):
    connect = sqlite3.connect

    def trace(sql):
        if leader and sql == 'COMMIT' and not locked.is_set():
            locked.set()
            if not busy.wait(10):
                raise RuntimeError('no competing writer')

    def observed(*args, **kwargs):
        if not leader and not busy.is_set():
            kwargs['timeout'] = 0
        db = connect(*args, **kwargs)
        db.set_trace_callback(trace)
        return db

    def attempt():
        if action == 'remove':
            synchronize(path, session.anchor, [removal], target)
            return 'removed'
        try:
            reply = session.execute(path, command, proof, lambda: NOW)
            return unpack(reply, 'Receipt', NOW)[1]['state']
        except ValueError as exc:
            return str(exc)

    with patch.object(sqlite3, 'connect', observed):
        if not leader:
            if not locked.wait(10):
                raise RuntimeError('first writer did not reach commit')
            try:
                attempt()
            except sqlite3.OperationalError as exc:
                if 'locked' not in str(exc):
                    raise
                busy.set()
            else:
                raise AssertionError('second writer did not observe the write lock')
        output.send((action,attempt()))


def race(path, first):
    peer = Peer(path)
    ctrl, recovery, device = [Ed25519PrivateKey.generate() for _ in range(3)]
    anchor = Account.anchor(ACTOR, public(ctrl), public(recovery))
    addition = event(anchor,ctrl,'add',device)
    active = apply(anchor,addition)
    synchronize(path,anchor,[addition],(1,active.head))
    removal = event(active,ctrl,'remove',device)
    target = (2,apply(active,removal).head)
    h = start(OFFER,token_bytes(32),NOW)
    s = respond(h,OFFER,token_bytes(32),NOW)
    f = finish(h,s,NOW)
    session = DeviceSession.establish(path,anchor,h,s,f,endorse(active,device,challenge(f)),NOW)
    command = pack(context('Command','h1-'+digest(f).hex()),BODY,CLIENT)
    proof = endorse(active,device,challenge(f,command))
    ctx = get_context('spawn')
    locked, busy = ctx.Event(), ctx.Event()
    jobs = []
    try:
        for action in ('remove','reserve'):
            reader, sender = ctx.Pipe(duplex=False)
            job = ctx.Process(target=writer,args=(path,action,action == first,locked,busy,sender,
                              session,command,proof,removal,target))
            job.start()
            sender.close()
            jobs.append((job,reader))
        results = {}
        for job,reader in jobs:
            job.join(18)
            assert job.exitcode == 0, job.exitcode
            name,result = reader.recv()
            results[name] = result
        assert busy.is_set() and results['remove'] == 'removed'
        if first == 'remove':
            assert results['reserve'] in ('stale','history'), results
            assert peer.handle(['audit']) == [3,0,0,0]
        else:
            assert results['reserve'] == 'RESERVED', results
            assert peer.handle(['audit']) == [0,1,1,1]
        with closing(storage.connect(path)) as db, db:
            db.execute('BEGIN')
            state = current(db,anchor)
            assert (state.epoch,state.head) == target and not state.devices
        try:
            session.execute(path,command,proof,lambda: NOW)
        except ValueError as exc:
            assert str(exc) == 'history'
        else:
            raise AssertionError('revoked session still usable')
    finally:
        for job,reader in jobs:
            if job.is_alive():
                job.terminate()
                job.join(5)
            reader.close()


def run():
    with TemporaryDirectory() as folder:
        for first in ('remove','reserve'):
            race(Path(folder)/(first+'.db'),first)
    print('PASS: two forced cross-process write conflicts, both orders, revoked session denied')


if __name__ == '__main__':
    if sys.flags.optimize:
        raise RuntimeError('requires assertions')
    run()
