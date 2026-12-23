"""A1 local spending authority. Callers authenticate grants, revocations and commands."""
from dataclasses import dataclass
from hashlib import sha256

from .decisions import Journal, Operation, Reply


def _positive(n):
    return type(n) is int and 0 < n < 2**63


def _id(s):
    return type(s) is str and 0 < len(s) <= 128 and s.isascii() and s.isprintable() and ' ' not in s


@dataclass(frozen=True)
class Scope:
    owner: str
    world: str
    domain: str
    pool: str
    resource: str
    action: str

    def fields(self):
        fields = (self.owner, self.world, self.domain, self.pool, self.resource, self.action)
        if not all(map(_id, fields)):
            raise ValueError('scope')
        return fields


@dataclass(frozen=True)
class Grant:
    scope: Scope
    agent: str
    limit: int
    start: int
    end: int
    digest: bytes

    def validate(self):
        self.scope.fields()
        if not (_id(self.agent) and self.agent != self.scope.owner and _positive(self.limit)
                and type(self.start) is int and _positive(self.end) and 0 <= self.start < self.end
                and type(self.digest) is bytes and len(self.digest) == 32):
            raise ValueError('grant')


class Budget:
    """One immutable scope and one non-refillable pool per decision journal."""
    def __init__(self, path, scope, *, create_with=None):
        fields = scope.fields()
        if create_with is not None and not _positive(create_with):
            raise ValueError('budget')
        self.journal = Journal(path, create=create_with is not None)
        self.scope = scope
        with self.journal.transaction() as db:
            if create_with is not None:
                db.execute('''CREATE TABLE pool(
                    id INTEGER PRIMARY KEY CHECK(id=1), owner TEXT, world TEXT, domain TEXT,
                    name TEXT, resource TEXT, action TEXT, balance INTEGER NOT NULL CHECK(balance>=0))''')
                db.execute('INSERT INTO pool VALUES(1,?,?,?,?,?,?,?)', (*fields,create_with))
                db.execute('''CREATE TABLE spending(
                    grant_hash BLOB PRIMARY KEY, used INTEGER NOT NULL CHECK(used>=0))''')
                db.execute('CREATE TABLE revoked(grant_hash BLOB PRIMARY KEY)')
                db.execute('''CREATE TABLE allocation(
                    agent TEXT, op TEXT, grant_hash BLOB NOT NULL, units INTEGER NOT NULL CHECK(units>0),
                    PRIMARY KEY(agent,op))''')
            if db.execute('SELECT owner,world,domain,name,resource,action FROM pool').fetchall() != [fields]:
                raise ValueError('scope')

    def revoke(self, grant_hash):
        """Irreversible even when the grant has never been presented to this authority."""
        if type(grant_hash) is not bytes or len(grant_hash) != 32:
            raise ValueError('grant')
        with self.journal.transaction() as db:
            db.execute('INSERT OR IGNORE INTO revoked VALUES(?)', (grant_hash,))

    def spend(self, grant, operation, units, clock):
        grant.validate()
        if not _id(operation) or not _positive(units):
            raise ValueError('command')
        if grant.scope != self.scope:
            return Reply('DENIED')
        key = Operation(self.scope.world, self.scope.domain, grant.agent, operation)
        # The grant digest commits to the entire scope. Operation is in the journal key.
        digest = sha256(b'WRP-A1-SPEND\0' + grant.digest + units.to_bytes(8, 'big')).hexdigest()

        def authorize(db, key, permission):
            now = clock()
            return (type(now) is int and grant.start <= now < grant.end and
                    db.execute('SELECT 1 FROM revoked WHERE grant_hash=?', (grant.digest,)).fetchone() is None)

        def apply(db):
            db.execute('INSERT OR IGNORE INTO spending VALUES(?,0)', (grant.digest,))
            changed = db.execute('UPDATE spending SET used=used+? WHERE grant_hash=? AND used<=?',
                                 (units,grant.digest,grant.limit-units))
            if not changed.rowcount:
                return 'REJECTED'
            if not db.execute('UPDATE pool SET balance=balance-? WHERE id=1 AND balance>=?',
                              (units,units)).rowcount:
                return 'REJECTED'  # Journal rolls back the per-grant update as well.
            db.execute('INSERT INTO allocation VALUES(?,?,?,?)',
                       (grant.agent,operation,grant.digest,units))
            return 'COMMITTED'

        return self.journal.submit(key, digest, authorize=authorize, apply=apply)

    def audit(self):
        with self.journal.transaction() as db:
            balance, = db.execute('SELECT balance FROM pool').fetchone()
            used, = db.execute('SELECT coalesce(sum(used),0) FROM spending').fetchone()
            count, allocated = db.execute('SELECT count(*),coalesce(sum(units),0) FROM allocation').fetchone()
            decisions, = db.execute('SELECT count(*) FROM wrp_decision').fetchone()
            if used != allocated:
                raise ValueError('inconsistent allocation')
            return dict(balance=balance, used=used, allocations=count, decisions=decisions)
