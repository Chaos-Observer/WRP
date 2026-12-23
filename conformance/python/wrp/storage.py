"""Single-writer inventory transitions shared by the lab and the local runtime."""
from contextlib import closing
from pathlib import Path
import sqlite3

if __package__:
    from .replay import classify, Outcome
else:
    from wrp_replay_lab import classify, Outcome

RECIPE = 'orbital-panel@1'
COST = 3
SCHEMA = 1


def connect(path):
    uri = Path(path).resolve().as_uri() + '?mode=rw'
    db = sqlite3.connect(uri, uri=True, isolation_level=None, timeout=10)
    db.execute('PRAGMA foreign_keys=ON')
    db.execute('PRAGMA synchronous=FULL')
    return db


def initialize(path, *, world, actor):
    # Exclusive creation protects an existing workshop, including its WAL.
    with Path(path).open('xb'):
        pass
    with closing(connect(path)) as db, db:
        initialize_tables(db, world=world, actor=actor)


def initialize_tables(db, *, world, actor):
    """Create the workshop projection in a fresh connection and begin its transaction."""
    db.executescript("""
        PRAGMA journal_mode=WAL;
        BEGIN IMMEDIATE;
        CREATE TABLE identity(
            id INTEGER PRIMARY KEY CHECK(id=1), schema_no INTEGER NOT NULL,
            world TEXT NOT NULL, actor TEXT NOT NULL);
        CREATE TABLE account(
            id INTEGER PRIMARY KEY CHECK(id=1),
            available INTEGER NOT NULL CHECK(available>=0),
            epoch INTEGER NOT NULL, can_read INTEGER NOT NULL);
        INSERT INTO account VALUES(1,3,1,1);
        CREATE TABLE decisions(
            op TEXT PRIMARY KEY, digest TEXT NOT NULL, epoch INTEGER NOT NULL,
            initial TEXT NOT NULL, state TEXT NOT NULL);
        CREATE TABLE panels(op TEXT PRIMARY KEY REFERENCES decisions(op));
        CREATE TABLE events(
            seq INTEGER PRIMARY KEY, op TEXT NOT NULL REFERENCES decisions(op),
            state TEXT NOT NULL, UNIQUE(op,state));
        CREATE TABLE outbox(seq INTEGER PRIMARY KEY REFERENCES events(seq));
    """)
    db.execute('INSERT INTO identity VALUES(1,?,?,?)',(SCHEMA,world,actor))


def event(db, op, state):
    seq = db.execute("INSERT INTO events(op,state) VALUES(?,?)", (op,state)).lastrowid
    db.execute("INSERT INTO outbox VALUES(?)", (seq,))
    return seq


def reserve(db, op, digest, epoch, recipe, *, progress=lambda point: None):
    """Caller owns an IMMEDIATE transaction and has authenticated this request."""
    if not db.in_transaction:
        raise RuntimeError('transaction required')
    available, current, readable = db.execute(
        'SELECT available,epoch,can_read FROM account').fetchone()
    if not readable:
        raise ValueError('denied')
    row = db.execute("""SELECT d.digest,d.initial,e.seq FROM decisions d
                        JOIN events e ON e.op=d.op AND e.state=d.initial
                        WHERE d.op=?""", (op,)).fetchone()
    # This single-actor domain keeps its entire decision history in the transaction.
    outcome = classify(digest, row[0] if row else None, absence_proven=True)
    if outcome == Outcome.REPLAY:
        return row[1], row[2]
    if outcome != Outcome.NEW:
        return outcome.value, 0
    if epoch != current:
        state = 'DENIED'
    elif recipe != RECIPE:
        state = 'RULE_MISMATCH'
    elif available < COST:
        state = 'INSUFFICIENT_QUANTITY'
    else:
        db.execute("UPDATE account SET available=available-?", (COST,))
        progress('debit')
        state = 'RESERVED'
    db.execute("INSERT INTO decisions VALUES(?,?,?,?,?)",
               (op,digest,epoch,state,state))
    seq = event(db, op, state)
    progress('reserve_event')
    return state,seq


def settle(db, op, *, cancel=False, progress=lambda point: None):
    if not db.in_transaction:
        raise RuntimeError('transaction required')
    row = db.execute("SELECT state,epoch FROM decisions WHERE op=?", (op,)).fetchone()
    if not row:
        return 'UNKNOWN'
    state, epoch = row
    if state != 'RESERVED':
        return state
    current, = db.execute("SELECT epoch FROM account").fetchone()
    if cancel or current != epoch:
        state = 'CANCELLED' if cancel else 'REVOKED'
        db.execute("UPDATE account SET available=available+?", (COST,))
        progress('refund')
    else:
        state = 'COMPLETED'
        db.execute("INSERT INTO panels VALUES(?)", (op,))
        progress('created')
    db.execute("UPDATE decisions SET state=? WHERE op=?", (state,op))
    event(db, op, state)
    progress('terminal_event')
    return state


def lookup(db, op):
    if not db.execute("SELECT can_read FROM account").fetchone()[0]:
        raise ValueError('denied')
    row = db.execute("""SELECT d.state,e.seq FROM decisions d
                        JOIN events e ON e.op=d.op AND e.state=d.state
                        WHERE d.op=?""", (op,)).fetchone()
    return row or ('UNKNOWN',0)
