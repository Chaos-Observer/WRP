"""Local durable agent runner. Model output stays outside deterministic replay."""
from contextlib import closing
import json
import sqlite3
from .mesh import check,pub,root,wire
from .mesh_sdk import proposal


class Runner:
    def __init__(self,path,key,model):
        self.key,self.model,self.path=key,model,path
        with closing(sqlite3.connect(path)) as db:
            db.execute('CREATE TABLE IF NOT EXISTS work(id TEXT PRIMARY KEY,candidate TEXT,packet BLOB)')

    def cycle(self,client,peers):
        s=client.state
        for task,(owner,epoch,agent,left,cell) in sorted(s['tasks'].items()):
            if agent!=pub(self.key) or not left or s['users'][owner][1]!=epoch:
                continue
            # A failed send must not call a nondeterministic model again.
            operation=root([s['config'],task,left])[:32]
            with closing(sqlite3.connect(self.path)) as db:
                row=db.execute('SELECT candidate,packet FROM work WHERE id=?',(operation,)).fetchone()
                if not row:
                    draft,packet=proposal(client.plan,s,task,self.key,self.model,operation)
                    with db:
                        db.execute('INSERT OR IGNORE INTO work VALUES(?,?,?)',(operation,draft,wire(packet)))
                    row=db.execute('SELECT candidate,packet FROM work WHERE id=?',(operation,)).fetchone()
            packet=json.loads(row[1])
            check(root(row[0])==packet[0][-1][-1],'candidate storage')
            return client.submit(packet,peers)
        return None

    def run(self,client,peers,stop,interval=1):
        check(interval>=0.1,'interval')
        while not stop.wait(interval):
            try:
                self.cycle(client,peers)
            except (OSError,ValueError):
                # A conflicting draft or revoked grant requires a refreshed certified view.
                return
