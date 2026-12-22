"""W2 checkpoint anchors, hard-exit installation cuts and snapshot admission."""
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
from agent_wire import SCOPE, issue, command
from check_identity import public
from check_escrow import key
from check_witness import CRASH, rejects
from core_wire import NOW, cbor, decode
from escrow_wire import Region, allocate
from segment_wire import Projection, Replica, SegmentGroup, SegmentWriter, snapshot, verifier
from witness_wire import Group, digest
from wrp.escrow import regional_scope
from wrp.segments import Archive, RecoveryAnchor, Segment, state_hash
from wrp.witness import Witness


def fixture():
    source = Path(__file__).resolve().parents[2]/'specs/v0.6/segments-1.json'
    data = json.loads(source.read_text(encoding='utf8'))
    fields = decode(bytes.fromhex(data['group']))
    genesis = Segment.genesis(Group(fields).config)
    return data,fields,genesis,verifier(fields)


def material(data, index=0):
    item = data['segments'][index]
    return bytes.fromhex(item['header']),bytes.fromhex(item['snapshot'])


def accepted_archive(path, genesis, verify, items):
    archive = Archive(path,genesis,create=True)
    cursor = genesis
    for header,state in items:
        archive.stage(state)
        cursor = archive.advance(cursor,header,verify)
    return archive,cursor


def anchor_checks(root):
    data,fields,genesis,verify = fixture()
    state_hash(b'x'*24576)
    for invalid in (b'',b'x'*24577,None):
        rejects('snapshot size',state_hash,invalid)
    first,second,third = [material(data,i) for i in range(3)]
    archive,cursor = accepted_archive(root/'catalog.db',genesis,verify,[first,second,third])
    stale,_ = accepted_archive(root/'stale.db',genesis,verify,[first])
    anchor = RecoveryAnchor(root/'anchor.db',genesis,create=True)
    assert anchor.current()==genesis
    assert anchor.recover(archive,verify)==(cursor,third[1])
    rejects('rollback',anchor.recover,stale,verify)
    assert anchor.current()==cursor
    rejects('anchor binding',RecoveryAnchor,root/'anchor.db',Segment.genesis(bytes(32)))
    rejects('segment',Segment,True,0)
    rejects('segment',Segment,bytes(32),True)
    rejects('segment',Segment,bytes(31),1)
    for position in (-1,2**63):
        rejects('segment',Segment,bytes(32),position)
    missing = root/'missing.db'
    try:
        RecoveryAnchor(missing,genesis)
    except sqlite3.OperationalError:
        pass
    else:
        raise AssertionError('missing anchor accepted')
    assert not missing.exists()
    # Corrupting the newest body cannot advance a fresh anchor.
    clean = RecoveryAnchor(root/'clean.db',genesis,create=True)
    with closing(archive.open()) as db:
        digest = db.execute('SELECT state FROM chain ORDER BY pos DESC LIMIT 1').fetchone()[0]
        db.execute('UPDATE states SET value=? WHERE id=?',(b'bad',digest))
    rejects('corrupt',clean.recover,archive,verify)
    assert clean.current()==genesis
    # The idempotent advance path must still require a readable matching body.
    preceding = verify(verify(genesis,first[0])[0],second[0])[0]
    rejects('corrupt',archive.advance,preceding,third[0],verify)
    print('PASS: anchor binding, missing storage, rollback and corrupt body refusal')


def anchor_race(root):
    data,_,genesis,verify = fixture()
    early,_ = accepted_archive(root/'early.db',genesis,verify,[material(data,0)])
    recent,last = accepted_archive(root/'recent.db',genesis,verify,[material(data,i) for i in range(3)])
    RecoveryAnchor(root/'pin.db',genesis,create=True)
    barrier = Barrier(8)

    def read(i):
        pin = RecoveryAnchor(root/'pin.db',genesis)
        barrier.wait(timeout=10)
        try:
            return pin.recover(early if i%2 else recent,verify)[0]
        except ValueError as exc:
            assert str(exc)=='rollback'
            return None

    with ThreadPoolExecutor(max_workers=8) as pool:
        results = list(pool.map(read,range(8)))
    assert all(results[i]==last for i in range(0,8,2))
    assert RecoveryAnchor(root/'pin.db',genesis).current()==last
    rejects('rollback',RecoveryAnchor(root/'pin.db',genesis).recover,early,verify)
    print('PASS: eight concurrent observations preserve latest sealed checkpoint')


INSTALL_CUTS = ('snapshot','next_log','archive_before','archive_after',
                'anchor_update','anchor_commit','bind','prune')


def install_worker(root, cut):
    data,fields,genesis,_ = fixture()
    pin = RecoveryAnchor(root/'independent'/'anchor.db',genesis)
    replica = Replica(root/'voter',fields,key(bytes([10])*32),anchor=pin)
    header,state = material(data)
    original_stage,original_advance = Archive.stage,Archive.advance
    original_witness,original_bind = Witness.__init__,Replica.bind
    connect = sqlite3.connect

    def stage(self, raw):
        result = original_stage(self,raw)
        if cut=='snapshot':
            os._exit(CRASH)
        return result

    def witness(self, path, *args, **kwargs):
        original_witness(self,path,*args,**kwargs)
        if cut=='next_log' and Path(path).name=='48.db':
            os._exit(CRASH)

    def advance(self, *args):
        if cut=='archive_before':
            os._exit(CRASH)
        result = original_advance(self,*args)
        if cut=='archive_after':
            os._exit(CRASH)
        return result

    def bind(self, **kwargs):
        original_bind(self,**kwargs)
        if cut=='bind':
            os._exit(CRASH)

    class CrashingConnection(sqlite3.Connection):
        anchored = False

        def execute(self, sql, *args, **kwargs):
            result = super().execute(sql,*args,**kwargs)
            if sql.startswith('UPDATE anchor'):
                self.anchored = True
                if cut=='anchor_update':
                    os._exit(CRASH)
            if cut=='prune' and sql=='DELETE FROM history':
                os._exit(CRASH)
            return result

        def __exit__(self, *args):
            result = super().__exit__(*args)
            if self.anchored and cut=='anchor_commit':
                os._exit(CRASH)
            return result

    def crashing_connect(*args, **kwargs):
        return connect(*args,**kwargs,factory=CrashingConnection)

    with patch.object(Archive,'stage',stage), patch.object(Archive,'advance',advance), \
         patch.object(Witness,'__init__',witness), patch.object(Replica,'bind',bind), \
         patch('sqlite3.connect',crashing_connect):
        replica.install(header,state)
    raise AssertionError('cut not reached: '+cut)


def install_cuts(root):
    data,fields,genesis,verify = fixture()
    header,state = material(data)
    next_cursor,_ = verify(genesis,header)
    for cut in INSTALL_CUTS:
        folder = root/cut
        (folder/'voter').mkdir(parents=True)
        (folder/'independent').mkdir()
        pin_path = folder/'independent'/'anchor.db'
        anchor = RecoveryAnchor(pin_path,genesis,create=True)
        replica = Replica(folder/'voter',fields,key(bytes([10])*32),create=True,anchor=anchor)
        # The old voter really contains its accepted sealed history before the crash.
        term,entries,_ = decode(bytes.fromhex(data['segments'][0]['certificate']))
        voter = Witness(replica.log,genesis.config,public(key(bytes([10])*32)))
        voter.prepare(term)
        voter.accept(term,entries,adoption=True)
        old = folder/'voter'/'0.db'
        with closing(sqlite3.connect(old)) as db:
            assert db.execute('SELECT count(*) FROM history').fetchone()[0]==49
        stale = folder/'old_backup'
        shutil.copytree(folder/'voter',stale)
        result = subprocess.run([sys.executable,__file__,'--worker',str(folder),cut],
                                timeout=30,check=False)
        assert result.returncode==CRASH,(cut,result.returncode)
        # Every cut retains the old history until the fully installed cursor is usable.
        with closing(sqlite3.connect(old)) as db:
            assert db.execute('SELECT count(*) FROM history').fetchone()[0]==49
        resumed_anchor = RecoveryAnchor(pin_path,genesis)
        resumed = Replica(folder/'voter',fields,key(bytes([10])*32),anchor=resumed_anchor)
        assert resumed.cursor in (genesis,next_cursor)
        assert resumed.install(header,state)==48
        assert resumed.install(header,state)==48
        assert resumed_anchor.current()==next_cursor
        with closing(sqlite3.connect(old)) as db:
            assert db.execute('SELECT count(*) FROM history').fetchone()[0]==0
        assert resumed.base==state and resumed.ready
        fresh_group = SegmentGroup(fields,next_cursor)
        request = fresh_group.request(key(bytes([7])*32),1,'prepare')
        response = decode(resumed.vote(request,None))
        assert response[0][1][0]==next_cursor.config
        stale_archive = Archive(stale/'catalog.db',genesis)
        rejects('rollback',resumed_anchor.recover,stale_archive,verify)
        rejects('rollback',lambda: Replica(stale,fields,key(bytes([10])*32),anchor=resumed_anchor))
    print('PASS: eight hard-exit install cuts, reboot, retry, vote and old-backup refusal')


def failed_anchor(root):
    data,fields,genesis,_ = fixture()
    (root/'voter').mkdir()
    anchor = RecoveryAnchor(root/'anchor.db',genesis,create=True)
    replica = Replica(root/'voter',fields,key(bytes([10])*32),create=True,anchor=anchor)
    stale = Replica(root/'voter',fields,key(bytes([10])*32),anchor=anchor)
    header,state = material(data)
    calls = []
    def offline(*args):
        calls.append(True)
        raise OSError('anchor offline')
    with patch.object(anchor,'recover',offline):
        try:
            replica.install(header,state)
        except OSError:
            pass
        else:
            raise AssertionError('offline anchor ignored')
    assert calls and not replica.ready
    rejects('inactive replica',replica.vote,b'',None)
    replica.reload()
    assert replica.cursor.start==48 and replica.ready
    assert anchor.current()==replica.cursor
    rejects('anchor mismatch',stale.vote,b'',None)
    print('PASS: unavailable anchor fences an installed replica until verified reload')


def capacity(root):
    owner,agent,a,b,c = [key(bytes([i])*32) for i in range(1,6)]
    manifest = allocate(owner,dict(zip('ABC',map(public,(a,b,c)))),bytes([6])*32)
    fields = [digest(manifest),'A',[public(key(bytes([i])*32)) for i in (10,11,12)],
              [public(key(bytes([i])*32)) for i in (7,8)]]
    genesis = cursor = Segment.genesis(Group(fields).config)
    replicas = {}
    for i in range(3):
        path = root/str(i)
        path.mkdir()
        pin = RecoveryAnchor(root/('anchor-'+str(i)+'.db'),genesis,create=True)
        replicas[i] = Replica(path,fields,key(bytes([10+i])*32),create=True,anchor=pin)
    sent = []
    def call(i,raw,state):
        sent.append(i)
        return replicas[i].vote(raw,state)
    args = ('A',a,public(owner),manifest)
    scope = regional_scope(SCOPE,digest(manifest),'A')
    grant = issue(owner,public(agent),bytes([19])*32,100,NOW,NOW+60000,scope)
    first = None
    base = expected = None
    count = seals = 0

    def start():
        group = SegmentGroup(fields,cursor)
        view = Projection(root/('projection-'+str(cursor.start)+'.db'),args,cursor,base,expected)
        writer = SegmentWriter(group,key(bytes([7])*32),root/'commit.cbor',call,view)
        writer.recover(1,[0,1])
        return view,writer

    view,writer = start()
    for i in range(160):
        name = str(i).zfill(4)+'x'*124
        entry = cbor(['reserve',grant,command(agent,grant,name,41)])
        if first is None:
            first = entry
        before,commit,n = snapshot(view.region),writer.commit,len(sent)
        try:
            result = writer.propose(entry,[0,1])
        except ValueError as exc:
            assert str(exc) in ('seal required','snapshot size')
            assert writer.state=='ACTIVE' and writer.commit==commit
            assert snapshot(view.region)==before and len(sent)==n
            if str(exc)=='snapshot size':
                refused = entry
                break
            header,base = writer.seal([0,1])
            cursor,expected = verifier(fields)(cursor,header)
            for replica in replicas.values():
                replica.install(header,base)
            seals += 1
            view,writer = start()
            assert writer.propose(entry,[0,1])=='REJECTED'
        else:
            assert result=='REJECTED'
        count += 1
    else:
        raise AssertionError('snapshot limit was not reached')
    assert 0 < count < 160 and seals>=1 and len(before)>24000
    header,base = writer.seal([0,1])
    cursor,expected = verifier(fields)(cursor,header)
    for replica in replicas.values():
        replica.install(header,base)
    view,writer = start()
    before,n = snapshot(view.region),len(sent)
    rejects('snapshot size',writer.propose,refused,[0,1])
    assert snapshot(view.region)==before and len(sent)==n and writer.state=='ACTIVE'
    assert writer.propose(first,[0,1])=='REJECTED'
    assert snapshot(view.region)==before
    assert view.region.store.pool.audit()['balance']==40
    print('PASS: snapshot capacity refused before voting at',count,'decisions,',
          len(before),'bytes,',seals+1,'seals; retry survives restart')


if __name__=='__main__':
    if sys.flags.optimize:
        raise RuntimeError('requires assertions')
    if len(sys.argv)==4 and sys.argv[1]=='--worker':
        install_worker(Path(sys.argv[2]),sys.argv[3])
    else:
        with TemporaryDirectory() as folder:
            root = Path(folder)
            for fn in (anchor_checks,anchor_race,install_cuts,failed_anchor,capacity):
                path = root/fn.__name__
                path.mkdir()
                fn(path)
        print('PASS: W2 anchored recovery, install hard exits and bounded admission')
