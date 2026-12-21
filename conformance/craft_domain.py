"""Single actor, single recipe, local authority. No external effects."""
from contextlib import closing
from hashlib import sha256
import os
from pathlib import Path
import sqlite3
import sys

from core_wire import ACTOR, DOMAIN, WORLD, SERVER, cbor, context, identifier, pack, unpack

# SSH experiments stage the same storage module in a flat temporary directory.
if Path(__file__).with_name('wrp_storage_lab.py').is_file():
    import wrp_storage_lab as storage
else:
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
    from wrp import storage

RECIPE = storage.RECIPE
COST = storage.COST
FIELDS = {'action', 'actor', 'domain', 'world', 'operation', 'recipe', 'epoch'}


def connect(path):
    """Lab nodes also use this helper to create fresh journals and witness databases."""
    db = sqlite3.connect(path, isolation_level=None, timeout=10)
    db.execute('PRAGMA foreign_keys=ON')
    db.execute('PRAGMA synchronous=FULL')
    return db


def initialize(path):
    storage.initialize(path, world=WORLD, actor=ACTOR)


def stop(point, cut):
    if point == cut:
        os._exit(79)


def submit(path, frame, clock, cut=None, *, authorize=None):
    ctx, body = unpack(frame, 'Command', clock())
    if (set(body) != FIELDS or body['action'] != 'Craft' or body['actor'] != ACTOR
            or body['world'] != WORLD or body['domain'] != DOMAIN
            or not identifier(body['operation']) or not identifier(body['recipe'])
            or type(body['epoch']) is not int or not 0 < body['epoch'] < 2**63):
        raise ValueError('command')
    op = body['operation']
    digest = sha256(cbor(body)).hexdigest()
    with closing(storage.connect(path)) as db, db:
        db.execute("BEGIN IMMEDIATE")
        if authorize is not None:
            authorize(db, frame)
        elif db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='watermark'").fetchone():
            raise ValueError('device proof required')
        if not ctx[7] <= clock() < ctx[8]:
            raise ValueError('expired or denied')
        state, seq = storage.reserve(db, op, digest, body['epoch'], body['recipe'],
                                    progress=lambda point: stop(point, cut))
    stop('reserved', cut)
    result = dict(correlation_id=ctx[6], operation=op, request_digest=digest,
                  status='COMMITTED' if state == 'RESERVED' else 'REJECTED',
                  state=state, position=seq)
    reply_id = 'reply-' + ctx[6] if len(ctx[6]) <= 122 else 'reply-' + sha256(frame).hexdigest()
    return pack(context('Receipt', reply_id, clock()), result, SERVER)


def resolve(path, op, *, cancel=False, cut=None):
    """Trusted domain worker. A cancellation is already authorized by the caller."""
    with closing(storage.connect(path)) as db, db:
        db.execute("BEGIN IMMEDIATE")
        state = storage.settle(db, op, cancel=cancel, progress=lambda point: stop(point, cut))
    stop('settled', cut)
    return state


def lookup(path, op):
    """Local projection for the fixture actor. No network query endpoint."""
    with closing(storage.connect(path)) as db:
        db.execute("BEGIN")
        return storage.lookup(db, op)
