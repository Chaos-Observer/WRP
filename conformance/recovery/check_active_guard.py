"""W3-G1 active rollback, offline reconstruction and real process exits."""
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
import json
import os
from pathlib import Path
import shutil
import sqlite3
import subprocess
import sys
from tempfile import TemporaryDirectory
from threading import Barrier
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from active_guard_wire import GuardedReplica
from check_control_capacity import (fields, members, origin, owner, pressure, spend, writers)
from check_identity import public
from check_retention import rotation
from check_witness import CRASH, rejects
from core_wire import decode
from segment_wire import SegmentGroup
from wrp.active_guard import ActiveGuard, Position
from wrp.capacity import CapacityArchive
from wrp.chunks import Manifest
from wrp.witness import Witness, head


def peer(root,i=0,create=False):
    folder = root/str(i)
    if create:
        folder.mkdir()
    pin = ActiveGuard(root/f'pin-{i}.db',origin,public(members[i]),create=create)
    return GuardedReplica(folder,fields,members[i],owner=public(owner),anchor=pin,create=create)


def unavailable(call):
    try:
        call()
    except sqlite3.OperationalError:
        return
    raise AssertionError('missing storage was recreated')


def backup_checks(root):
    voter = peer(root,0,True)
    log = voter.log
    guard_path = root/'pin-0.db'
    pin = voter.anchor
    member = public(members[0])
    rejects('guard binding',ActiveGuard,guard_path,origin,public(members[1]))
    rejects('guard binding',lambda: GuardedReplica(root/'0',fields,members[0],
                                                  owner=public(owner),anchor=None))
    rejects('retention schema',CapacityArchive,root/'0'/'catalog.db',origin)
    rejects('witness mode',Witness(log,origin.config,member).prepare,1)
    old = root/'old.db'
    old_pin = root/'old-pin.db'
    shutil.copyfile(log,old)
    shutil.copyfile(guard_path,old_pin)
    group = SegmentGroup(fields,origin)
    first = group.request(writers[0],1,'prepare')
    later = group.request(writers[1],2,'prepare')
    voter.vote(first,None)
    promised = pin.position()
    assert promised==Position.from_log(origin,(1,0,[]))
    good = root/'good.db'
    shutil.copyfile(log,good)
    shutil.copyfile(old,log)
    rejects('guard mismatch',voter.vote,later,None)
    assert not voter.ready
    rejects('inactive replica',voter.collect)
    rejects('guard mismatch',voter.reload)
    assert not voter.ready and pin.position()==promised
    rejects('guard mismatch',peer,root)
    shutil.copyfile(good,log)
    voter = peer(root)
    history = [spend('first')]
    voter.active.accept(1,history,adoption=True)
    shutil.copyfile(log,old)
    history.append(spend('second'))
    voter.active.accept(1,history,adoption=False)
    assert voter.active.prepare(2)==(1,history)
    current = pin.position()
    assert current==Position.from_log(origin,(2,1,history))
    shutil.copyfile(log,good)
    shutil.copyfile(old,log)
    rejects('guard mismatch',peer,root)
    shutil.copyfile(good,log)
    # A valid same-length log with matching terms but different content must also fail.
    with closing(sqlite3.connect(log)) as db, db:
        other = [history[0],spend('different')]
        db.execute('UPDATE history SET entry=? WHERE pos=2',(other[1],))
        db.execute('UPDATE state SET root=?',(head(origin.config,other),))
    rejects('guard mismatch',peer,root)
    shutil.copyfile(good,log)
    shutil.copyfile(guard_path,root/'latest-pin.db')
    shutil.copyfile(old_pin,guard_path)
    rejects('guard mismatch',peer,root)
    shutil.copyfile(root/'latest-pin.db',guard_path)
    guard_path.rename(root/'offline-pin.db')
    unavailable(lambda: voter.active.prepare(3))
    assert not guard_path.exists()
    (root/'offline-pin.db').rename(guard_path)
    # Rebuild only into a new location. The trusted guard is never reset from a log.
    log.rename(root/'quarantine.db')
    rejects('missing active log',peer,root)
    rejects('stale recovery',pin.rebuild,log,promised,history)
    rejects('recovery history',pin.rebuild,log,current,history[:-1])
    rejects('recovery history',pin.rebuild,log,current,other)
    assert not log.exists()
    pin.rebuild(log,current,history)
    try:
        pin.rebuild(log,current,history)
    except FileExistsError:
        pass
    else:
        raise AssertionError('overwrote live log')
    cold = peer(root)
    rejects('stale',cold.vote,later,None)
    assert cold.active.prepare(3)==(1,history)
    assert cold.anchor.position().promised==3
    with closing(sqlite3.connect(log)) as db:
        assert db.execute('PRAGMA journal_mode=WAL').fetchone()==('wal',)
    rejects('guard journal',peer,root)
    print('PASS: G1 stale promise, prior log, equal-length divergence, guard rollback, missing files, WAL and rebuild')


def race(root):
    voter = peer(root,0,True)
    voter.active.prepare(1)
    voter.active.accept(1,[],adoption=True)
    copy = root/'clone.db'
    shutil.copyfile(voter.log,copy)
    stores = [voter.active,voter.anchor.witness(copy,origin)]
    barrier = Barrier(2)
    def accept(i):
        barrier.wait(timeout=10)
        try:
            stores[i].accept(1,[spend(str(i))],adoption=False)
        except ValueError as exc:
            assert str(exc)=='guard mismatch'
            return False
        return True
    with ThreadPoolExecutor(2) as pool:
        result = list(pool.map(accept,[0,1]))
    assert sum(result)==1
    winner = result.index(True)
    assert stores[winner].prepare(2)==(1,[spend(str(winner))])
    rejects('guard mismatch',stores[1-winner].prepare,3)
    print('PASS: G1 two log copies sharing one guard, one durable winner')


def signed_requests():
    group = SegmentGroup(fields,origin)
    return group.request(writers[0],1,'prepare'),group.request(writers[1],2,'prepare')


def fixture():
    source = Path(__file__).resolve().parents[2]/'specs/v0.6/control-capacity-1.json'
    data = json.loads(source.read_text(encoding='utf8'))
    return tuple(bytes.fromhex(data[name]) for name in ('header','snapshot','certificate'))


def worker(root,operation,cut):
    voter = peer(root)
    connect = sqlite3.connect
    class Fault(sqlite3.Connection):
        dirty = False

        def execute(self,sql,*args,**kwargs):
            result = super().execute(sql,*args,**kwargs)
            if sql.startswith('UPDATE state SET') and cut=='log':
                os._exit(CRASH)
            if sql.startswith('UPDATE protection.active_guard') or sql.startswith('UPDATE main.active_guard'):
                self.dirty = True
                if cut=='guard':
                    os._exit(CRASH)
            if sql.startswith('INSERT INTO chain') and cut=='chain':
                os._exit(CRASH)
            return result

        def __exit__(self,*args):
            result = super().__exit__(*args)
            if self.dirty and cut=='commit':
                os._exit(CRASH)
            return result

    def fault(*args,**kwargs):
        return connect(*args,**kwargs,factory=Fault)
    with patch('sqlite3.connect',fault):
        if operation=='promise':
            voter.vote(signed_requests()[0],None)
        elif operation=='vote':
            voter.vote((root/'request.cbor').read_bytes(),None)
        else:
            header,state,_ = fixture()
            voter.install(header,Manifest.from_state(state).encode())
        if cut=='reply':
            os._exit(CRASH)
    raise AssertionError('unreached cut')


def cuts(root):
    header,state,certificate = fixture()
    item = Manifest.from_state(state)
    term,history,_ = decode(certificate)
    first,second = signed_requests()
    total = 0
    for operation in ('promise','vote','install'):
        for cut in (('chain' if operation=='install' else 'log'),'guard','commit','reply'):
            folder = root/(operation+'-'+cut)
            folder.mkdir()
            voter = peer(folder,0,True)
            if operation=='vote':
                other = peer(folder,1,True)
                proof = [decode(p.vote(first,None))[0] for p in (voter,other)]
                request = voter.group.request(writers[0],1,'adopt',[],proof)
                votes = [decode(p.vote(request,None)) for p in (voter,other)]
                request = voter.group.request(writers[0],1,'append',[spend('cut')],votes)
                (folder/'request.cbor').write_bytes(request)
            if operation=='install':
                voter.archive.stage(state)
                voter.active.prepare(term)
                voter.active.accept(term,history,adoption=True)
            prior = voter.anchor.position()
            rc = subprocess.run([sys.executable,__file__,'--cut',str(folder),operation,cut],timeout=30)
            assert rc.returncode==CRASH,(operation,cut,rc.returncode)
            total += 1
            cold = peer(folder)
            committed = cut in ('commit','reply')
            if operation=='promise':
                assert cold.anchor.position()==Position.from_log(origin,(int(committed),0,[]))
                if committed:
                    rejects('stale',cold.vote,first,None)
                else:
                    cold.vote(first,None)
                cold.vote(second,None)
            elif operation=='vote':
                after = Position.from_log(origin,(1,1,[spend('cut')]))
                assert cold.anchor.position()==(after if committed else prior)
                cold.vote(request,None)
                assert cold.anchor.position()==after
                assert decode(cold.vote(second,None))[1]==[spend('cut')]
            else:
                following,_ = cold.verify(origin,header)
                if cut=='chain':
                    assert cold.anchor.position()==prior
                else:
                    assert cold.anchor.position()==Position.from_log(following,(0,0,[]))
                assert cold.install(header,item.encode())==27
                assert cold.base==state and cold.cursor==following
                rejects('guard cursor',voter.active.prepare,term+1)
                cold.active.prepare(1)
                assert peer(folder).anchor.position()==Position.from_log(following,(1,0,[]))
                assert cold.collect()['retained_manifests']==1
    assert total==12
    print('PASS: G1 12 hard exits across signed promise, signed append and sealed rotation')


if __name__=='__main__':
    if sys.flags.optimize:
        raise RuntimeError('requires assertions')
    if sys.argv[1:2]==['--cut']:
        worker(Path(sys.argv[2]),*sys.argv[3:])
    else:
        with TemporaryDirectory() as temp:
            for check in (backup_checks,race,cuts,pressure,rotation):
                root = Path(temp)/check.__name__
                root.mkdir()
                if check in (pressure,rotation):
                    check(root,make_peer=peer)
                else:
                    check(root)
        print('PASS: G1 protected C1 quorum matches the original signed vector')
        print('PASS: G1 32 rotations and 33 decisions with majority and minority takeover')
