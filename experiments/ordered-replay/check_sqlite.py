"""Single-ledger ordered replay prototype. No wire authentication or external effects."""
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing,contextmanager
import os
from pathlib import Path
import sqlite3
import subprocess
import sys
from tempfile import TemporaryDirectory
from threading import Barrier

from check_model import LIMIT,INITIAL,State,Stream,submit,acknowledge,compact


class Ledger:
    def __init__(self,path,create=False):
        self.uri = Path(path).resolve().as_uri()+'?mode=rw'
        if create:
            with Path(path).open('xb'):
                pass
            with self.transaction() as db:
                db.execute('CREATE TABLE account(id INTEGER PRIMARY KEY, balance INTEGER NOT NULL CHECK(balance>=0))')
                db.execute('INSERT INTO account VALUES(1,?)',(INITIAL,))
                db.execute('''CREATE TABLE streams(actor INTEGER PRIMARY KEY, floor INTEGER NOT NULL CHECK(floor>=0),
                             last INTEGER NOT NULL CHECK(last>=floor))''')
                db.executemany('INSERT INTO streams VALUES(?,0,0)',[(0,),(1,)])
                db.execute('''CREATE TABLE decisions(actor INTEGER,seq INTEGER,amount INTEGER,
                            status TEXT,pending INTEGER, PRIMARY KEY(actor,seq))''')

    @contextmanager
    def transaction(self):
        with closing(sqlite3.connect(self.uri,uri=True,isolation_level=None,timeout=10)) as db,db:
            db.execute('PRAGMA synchronous=FULL')
            db.execute('BEGIN IMMEDIATE')
            yield db

    @staticmethod
    def load(db,actor):
        if type(actor) is not int or actor not in (0,1):
            raise ValueError('scope')
        floor,last = db.execute('SELECT floor,last FROM streams WHERE actor=?',(actor,)).fetchone()
        rows = db.execute('SELECT seq,amount,status,pending FROM decisions WHERE actor=? ORDER BY seq',
                          (actor,)).fetchall()
        if floor+len(rows)!=last or len(rows)>LIMIT or any(r[0]!=floor+i for i,r in enumerate(rows,1)):
            raise ValueError('history')
        return floor,rows

    def state(self):
        with self.transaction() as db:
            streams = []
            for actor in (0,1):
                floor,rows = self.load(db,actor)
                streams.append(Stream(floor,tuple((n,s,bool(p)) for _,n,s,p in rows)))
            return State(db.execute('SELECT balance FROM account WHERE id=1').fetchone()[0],tuple(streams))

    def apply(self,action,actor,seq,amount=None,access=None,*,cut=None):
        if type(seq) is not int or not 1<=seq<2**63:
            raise ValueError('sequence')
        with self.transaction() as db:
            if action=='submit' and access not in ('read','write'):
                return 'DENIED'
            floor,rows = self.load(db,actor)
            if action=='ack':
                db.execute('UPDATE decisions SET pending=0 WHERE actor=? AND seq=?',(actor,seq))
                return
            if action=='compact':
                if not floor<seq<=floor+len(rows) or any(row[3] for row in rows if row[0]<=seq):
                    return
                db.execute('UPDATE streams SET floor=? WHERE actor=?',(seq,actor))
                if cut=='floor':
                    os._exit(74)
                db.execute('DELETE FROM decisions WHERE actor=? AND seq<=?',(actor,seq))
                if cut=='delete':
                    os._exit(74)
                return
            if action!='submit' or type(amount) is not int or not 1<=amount<2**63:
                raise ValueError('request')
            if seq<=floor:
                return 'HISTORY_REQUIRED'
            for number,units,status,_ in rows:
                if number==seq:
                    return status if units==amount else 'ID_CONFLICT'
            if access!='write':
                return 'DENIED'
            if seq!=floor+len(rows)+1:
                return 'GAP'
            if len(rows)==LIMIT:
                return 'BUSY'
            debit = db.execute('UPDATE account SET balance=balance-? WHERE id=1 AND balance>=?',
                               (amount,amount)).rowcount
            status = 'COMMITTED' if debit else 'REJECTED'
            db.execute('INSERT INTO decisions VALUES(?,?,?,?,?)',(actor,seq,amount,status,debit))
            db.execute('UPDATE streams SET last=? WHERE actor=?',(seq,actor))
            return status


def missing_tail(path):
    store = Ledger(path,True)
    assert store.apply('submit',0,1,1,'write')=='COMMITTED'
    with store.transaction() as db:
        db.execute('DELETE FROM decisions WHERE actor=0 AND seq=1')
    try:
        store.apply('submit',0,1,1,'write')
    except ValueError as exc:
        assert str(exc)=='history'
    else:
        raise AssertionError('missing tail treated as a fresh operation')
    with store.transaction() as db:
        assert db.execute('SELECT balance FROM account').fetchone()==(2,)
    print('PASS: missing newest record stops replay even when the remaining suffix looks contiguous')


def compare(path):
    store = Ledger(path,True)
    state = State()
    # Full coverage of responses including a pinned prefix, failed decision and a late duplicate.
    actions = [('submit',0,2,1,'write'),('submit',0,1,1,'write'),('submit',0,1,2,'read'),
               ('submit',0,2,3,'write'),('compact',0,2),('submit',0,3,1,'write'),
               ('submit',0,2,3,'read'),('ack',0,1),('compact',0,2),('submit',0,1,1,'none'),
               ('submit',0,1,1,'write'),('submit',0,2,1,'read'),('submit',0,3,1,'write'),
               ('submit',1,1,1,'write'),('ack',0,1),('compact',0,3),('submit',1,2,1,'write')]
    statuses = set()
    for entry in actions:
        action,*args = entry
        expected = None
        if action=='submit':
            expected,state = submit(state,*args)
            statuses.add(expected)
        elif action=='ack':
            state = acknowledge(state,*args)
        else:
            state = compact(state,*args)
        assert store.apply(*entry)==expected
        store = Ledger(path)
        assert store.state()==state
    assert len(statuses)==7 and state.balance==0
    print('PASS: 17 SQLite/model steps, all seven statuses and reopen after each step')


def crash(root):
    for cut in ('floor','delete','commit'):
        path = root/(cut+'.db')
        store = Ledger(path,True)
        assert store.apply('submit',0,1,1,'write')=='COMMITTED'
        store.apply('ack',0,1)
        before = store.state()
        result = subprocess.run([sys.executable,__file__,'--cut',str(path),cut],timeout=20)
        assert result.returncode==74
        cold = Ledger(path)
        assert cold.state()==(compact(before,0,1) if cut=='commit' else before)
        cold.apply('compact',0,1)
        assert cold.apply('submit',0,1,1,'write')=='HISTORY_REQUIRED'
        assert cold.state().balance==2
    print('PASS: three abrupt exits around floor update, deletion and commit, no repeated debit')


def race(path):
    store = Ledger(path,True)
    store.apply('submit',0,1,1,'write')
    store.apply('ack',0,1)
    barrier = Barrier(8)
    def job(i):
        barrier.wait(timeout=10)
        if i==0:
            return store.apply('compact',0,1)
        return store.apply('submit',0,1,1,'write')
    with ThreadPoolExecutor(8) as pool:
        result = list(pool.map(job,range(8)))
    assert result[0] is None and set(result[1:])<={'COMMITTED','HISTORY_REQUIRED'}
    assert store.state()==State(2,(Stream(1),Stream()))
    print('PASS: seven concurrent duplicates racing one prefix cut, balance 2')


if __name__=='__main__':
    if not __debug__:
        raise RuntimeError('requires assertions')
    if sys.argv[1:2]==['--cut']:
        Ledger(sys.argv[2]).apply('compact',0,1,cut=sys.argv[3])
        os._exit(74)
    with TemporaryDirectory() as tmp:
        root = Path(tmp)
        compare(root/'projection.db')
        missing_tail(root/'missing.db')
        crash(root)
        race(root/'race.db')
