"""Filesystem-owner API for one personal workshop. No network or credential store."""
from contextlib import closing, contextmanager
from hashlib import sha256
import json
from pathlib import Path
from uuid import uuid4

from . import storage


def _op(value):
    if (not isinstance(value,str) or not 0 < len(value) <= 128 or not value.isascii()
            or not value.isprintable() or ' ' in value):
        raise ValueError('operation must contain 1 to 128 visible ASCII characters')
    return value


def _epoch(value):
    if type(value) is not int or not 0 < value < 2**63:
        raise ValueError('invalid epoch')
    return value


class Workshop:
    """Local-only craft and inventory. Each method opens a fresh transaction."""
    def __init__(self, directory):
        self.path = Path(directory).resolve()/'workshop.db'
        if not self.path.is_file():
            raise FileNotFoundError('no workshop.db here, use init with a new directory')

    @classmethod
    def create(cls, directory):
        folder = Path(directory).resolve()
        folder.mkdir(mode=0o700, parents=True, exist_ok=False)
        storage.initialize(folder/'workshop.db', world='wrp:world:'+uuid4().hex,
                           actor='wrp:local:'+uuid4().hex)
        return cls(folder)

    @contextmanager
    def _session(self, write=False):
        with closing(storage.connect(self.path)) as db, db:
            db.execute('BEGIN IMMEDIATE' if write else 'BEGIN')
            identity = db.execute('SELECT schema_no,world,actor FROM identity').fetchone()
            if not identity or identity[0] != storage.SCHEMA:
                raise ValueError('unsupported workshop schema')
            account = db.execute('SELECT can_read FROM account').fetchone()
            if not account or not account[0]:
                raise ValueError('denied')
            yield db,identity[1],identity[2]

    def status(self):
        with self._session() as (db,world,actor):
            available,epoch = db.execute('SELECT available,epoch FROM account').fetchone()
            held = [r[0] for r in db.execute(
                "SELECT op FROM decisions WHERE state='RESERVED' ORDER BY op")]
            products = [r[0] for r in db.execute('SELECT op FROM panels ORDER BY op')]
            return dict(world=world,actor=actor,epoch=epoch,available=available,
                        reserved=storage.COST*len(held),pending=held,panels=products,
                        position=db.execute('SELECT count(*) FROM events').fetchone()[0])

    def craft(self, operation, epoch):
        """Return the immutable reservation decision, including on retry."""
        op = _op(operation)
        with self._session(write=True) as (db,world,actor):
            # Separate local intent format. Does not sign or emit v0.6 packets.
            data = ['wrp-local-craft-1',world,actor,op,storage.RECIPE,_epoch(epoch)]
            digest = sha256(json.dumps(data,separators=(',',':')).encode()).hexdigest()
            state,pos = storage.reserve(db,op,digest,epoch,storage.RECIPE)
            return dict(operation=op,decision=state,position=pos)

    def task(self, operation):
        with self._session() as (db,_,__):
            state,pos = storage.lookup(db,_op(operation))
            return dict(operation=operation,state=state,position=pos)

    def finish(self, operation):
        return self._resolve(operation,False)

    def cancel(self, operation):
        return self._resolve(operation,True)

    def _resolve(self, operation, cancel):
        with self._session(write=True) as (db,_,__):
            storage.settle(db,_op(operation),cancel=cancel)
            state,pos=storage.lookup(db,operation)
            return dict(operation=operation,state=state,position=pos)

    def revoke(self, epoch):
        """Invalidate the specified generation and release its pending materials."""
        with self._session(write=True) as (db,_,__):
            current, = db.execute('SELECT epoch FROM account').fetchone()
            if _epoch(epoch) > current:
                raise ValueError('epoch has not been issued')
            if epoch < current:
                return dict(epoch=current,released=0,changed=False)
            _epoch(current+1)
            db.execute('UPDATE account SET epoch=epoch+1')
            pending = db.execute("SELECT op FROM decisions WHERE state='RESERVED'").fetchall()
            for op, in pending:
                storage.settle(db,op)
            return dict(epoch=current+1,released=storage.COST*len(pending),changed=True)

    def history(self):
        with self._session() as (db,_,__):
            return [dict(position=seq,operation=op,state=state) for seq,op,state in
                    db.execute('SELECT seq,op,state FROM events ORDER BY seq')]
