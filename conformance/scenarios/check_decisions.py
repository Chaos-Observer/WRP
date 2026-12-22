"""Portable trace plus SQLite fault and concurrency checks for wrp-replay/1."""
from concurrent.futures import ThreadPoolExecutor
import json
import os
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
from wrp.decisions import Journal, Operation


def initialize(path):
    journal = Journal(path, create=True)
    with journal.transaction() as db:
        db.execute('CREATE TABLE effects(id INTEGER PRIMARY KEY)')
        db.execute('CREATE TABLE policy(w,d,a,access,PRIMARY KEY(w,d,a))')
    return journal


def policy(db, key, permission):
    row = db.execute('SELECT access FROM policy WHERE w=? AND d=? AND a=?',
                     key.fields()[:3]).fetchone()
    return row is not None and (row[0] == 'write' or (row[0] == 'read' and permission == 'read'))


def decide(journal, key, fingerprint, verdict):
    def apply(db):
        db.execute('INSERT INTO effects DEFAULT VALUES')
        return verdict
    return journal.submit(key, fingerprint, authorize=policy, apply=apply)


def run(path, trace):
    journal = initialize(path)
    outputs = []
    for verb, scope, *args in trace:
        if verb == 'policy':
            with journal.transaction() as db:
                db.execute('INSERT OR REPLACE INTO policy VALUES(?,?,?,?)', (*scope, args[0]))
        elif verb == 'prune':
            journal.prune(scope)
            journal = Journal(path)
        else:
            assert verb == 'submit'
            reply = decide(journal, Operation(*scope, args[0]), *args[1:])
            with journal.transaction() as db:
                effects = db.execute('SELECT count(*) FROM effects').fetchone()[0]
            outputs.append([reply.status, reply.position, reply.replayed, effects])
    return outputs


def failure(path):
    key = Operation('w', 'd', 'a', 'once')
    journal = initialize(path)
    with journal.transaction() as db:
        db.execute("INSERT INTO policy VALUES('w','d','a','write')")
    proc = subprocess.run([sys.executable, str(Path(__file__).resolve()), str(path)], timeout=15)
    assert proc.returncode == 79
    with journal.transaction() as db:
        assert db.execute('SELECT count(*) FROM effects').fetchone()[0] == 0
        assert db.execute('SELECT count(*) FROM wrp_decision').fetchone()[0] == 0
    with ThreadPoolExecutor(4) as pool:
        results = list(pool.map(lambda _: decide(journal, key, 'abc', 'COMMITTED'), range(8)))
    assert sum(not r.replayed for r in results) == 1
    assert all(r.position == 1 and r.status == 'COMMITTED' for r in results)
    assert journal.prune(1) == 1 and journal.prune(1) == 0
    assert decide(Journal(path), key, 'other', 'COMMITTED').status == 'HISTORY_REQUIRED'
    with journal.transaction() as db:
        assert db.execute('SELECT count(*) FROM effects').fetchone()[0] == 1
        assert db.execute('SELECT digest,status FROM wrp_decision').fetchone() == (None,None)


def cut(db):
    db.execute('INSERT INTO effects DEFAULT VALUES')
    os._exit(79)


if __name__ == '__main__':
    if len(sys.argv) > 1:
        Journal(sys.argv[1]).submit(Operation('w','d','a','once'), 'abc', authorize=policy, apply=cut)
        raise AssertionError('cut not reached')
    data = json.loads((ROOT/'specs/v0.6/replay-trace-1.json').read_bytes())
    with TemporaryDirectory() as tmp:
        python = run(Path(tmp)/'trace.db', data['trace'])
        node = json.loads(subprocess.check_output(
            ['node', str(ROOT/'conformance/node/replay_adapter.mjs')],
            input=json.dumps(data['trace']).encode(), timeout=15))
        assert python == data['expected'], python
        assert node == data['expected'], node
        failure(Path(tmp)/'failure.db')
        print('PASS: replay trace', len(node), 'replies, Python SQLite / Node.js, crash, race, prune')
