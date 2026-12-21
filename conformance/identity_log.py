"""I1 lab verifier. The local caller supplies a trusted anchor and a current head."""
from contextlib import closing
from hashlib import sha256
from pathlib import Path
import sqlite3
import sys

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from core_wire import cbor, decode
if Path(__file__).with_name('identity.py').is_file():
    from identity import Account, check
else:
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
    from wrp.identity import Account, check


def verify(key, purpose, body, signature):
    check(type(signature) is bytes and len(signature) == 64, 'signature')
    try:
        Ed25519PublicKey.from_public_bytes(key).verify(signature, purpose + cbor(body))
    except InvalidSignature as exc:
        raise ValueError('signature') from exc


def apply(state, raw):
    check(type(raw) is bytes and 0 < len(raw) <= 1024, 'size')
    frame = decode(raw)
    check(type(frame) is list and len(frame) == 3, 'frame')
    body, sig, proof = frame
    check(type(body) is list and len(body) == 5, 'body')
    principal, epoch, previous, action, key = body
    updated = state.advance(principal, epoch, previous, action, key, sha256(raw).digest())
    issuer = state.recovery if action == 'recover' else state.controller
    verify(issuer, b'WRP-I1-ISSUE\0', body, sig)
    if action == 'remove':
        check(proof is None, 'extra proof')
    else:
        verify(key, b'WRP-I1-ACCEPT\0', body, proof)
    return updated


def _events(db):
    # Preserve existing standalone I1 logs. Workshop 'events' stores business facts.
    workshop = db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='account'").fetchone()
    return 'i1_events' if workshop else 'events'


def replay(db, anchor):
    state = anchor
    for seq, raw in db.execute(f'SELECT epoch,raw FROM {_events(db)} ORDER BY epoch'):
        state = apply(state, raw)
        check(seq == state.epoch, 'history')
    return state


def current(db, anchor):
    check(db.in_transaction, 'transaction required')
    trusted = db.execute('SELECT root,epoch,head FROM watermark WHERE id=1').fetchone()
    state = replay(db, anchor)
    check(trusted == (anchor.head, state.epoch, state.head), 'stale')
    return state


def synchronize(path, anchor, batch, expected):
    """Replay from the anchor on every open, then atomically append to the requested head."""
    check(type(batch) is list and len(batch) <= 128, 'batch')
    with closing(sqlite3.connect(path, isolation_level=None)) as db, db:
        db.execute('PRAGMA synchronous=FULL')
        epoch, head = expected
        check(type(epoch) is int and 0 <= epoch < 2**63 and type(head) is bytes and len(head) == 32, 'target')
        # The watermark is independently trusted, even if the event batch is missing.
        db.execute('BEGIN IMMEDIATE')
        db.execute('CREATE TABLE IF NOT EXISTS watermark(id INTEGER PRIMARY KEY, root BLOB, epoch INTEGER, head BLOB)')
        previous = db.execute('SELECT root,epoch,head FROM watermark WHERE id=1').fetchone()
        if previous:
            root, floor, known = previous
            check(root == anchor.head, 'anchor')
            check(epoch > floor or (epoch == floor and head == known), 'stale')
        db.execute('INSERT OR REPLACE INTO watermark VALUES(1,?,?,?)', (anchor.head, epoch, head))
        db.commit()
        db.execute('BEGIN IMMEDIATE')
        check(db.execute('SELECT epoch,head FROM watermark WHERE id=1').fetchone() == expected, 'stale')
        table = _events(db)
        db.execute(f'CREATE TABLE IF NOT EXISTS {table}(epoch INTEGER PRIMARY KEY, raw BLOB NOT NULL)')
        state = replay(db, anchor)
        for raw in batch:
            state = apply(state, raw)
            db.execute(f'INSERT INTO {table} VALUES(?,?)', (state.epoch, raw))
        check(expected == (state.epoch, state.head), 'stale')
        return state


def device_proof(state, challenge, key, sig):
    state.require_device(key, state.epoch, state.head)
    check(type(challenge) is bytes and len(challenge) == 32, 'challenge')
    verify(key, b'WRP-I1-DEVICE\0', [state.principal, state.epoch, state.head, challenge], sig)
