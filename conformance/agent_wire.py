"""A1 direct grants. One signing key per agent, pinned owner for this experiment."""
from dataclasses import asdict
from hashlib import sha256
from pathlib import Path
import sys

from core_wire import ACTOR, DOMAIN, WORLD, cbor, decode
from identity_log import check, verify

if not (Path(__file__).parent/'wrp').is_dir():
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from wrp.budget import Budget, Grant, Scope

SCOPE = Scope(ACTOR, WORLD, DOMAIN, 'workshop-1', 'alloy-unit@1', 'reserve')
ISSUE = b'WRP-A1-ISSUE\0'
USE = b'WRP-A1-USE\0'
REVOKE = b'WRP-A1-REVOKE\0'


def sign(key, purpose, body):
    return cbor([body, key.sign(purpose + cbor(body))])


def read_signed(raw, key, purpose, size):
    check(type(raw) is bytes and 0 < len(raw) <= 1024, 'frame')
    frame = decode(raw)
    check(type(frame) is list and len(frame) == 2, 'envelope')
    body, sig = frame
    check(type(body) is list and len(body) == size, 'fields')
    verify(key, purpose, body, sig)
    return body


def grant_id(raw):
    return sha256(raw).digest()


def issue(owner, agent, nonce, limit, start, end, scope=SCOPE):
    return sign(owner, ISSUE, [list(scope.fields()),agent,nonce,limit,start,end])


def command(agent, raw, operation, units):
    return sign(agent, USE, [grant_id(raw),operation,units])


def revoke(owner, raw, scope=SCOPE):
    return sign(owner, REVOKE, [list(scope.fields()),grant_id(raw)])


class Authority:
    def __init__(self, path, owner, *, create=False, pool=None):
        check(type(owner) is bytes and len(owner) == 32, 'owner')
        self.pool = pool if pool is not None else Budget(path, SCOPE, create_with=100 if create else None)
        self.owner = owner
        with self.pool.journal.transaction() as db:
            if create:
                db.execute('CREATE TABLE trust(owner_key BLOB PRIMARY KEY)')
                db.execute('INSERT INTO trust VALUES(?)',(owner,))
            check(db.execute('SELECT owner_key FROM trust').fetchall() == [(owner,)],'owner')

    def submit(self, raw, request, clock):
        scope, key, nonce, limit, start, end = read_signed(raw,self.owner,ISSUE,6)
        check(scope == list(self.pool.scope.fields()), 'scope')
        check(type(key) is bytes and len(key) == 32 and key != self.owner, 'agent')
        check(type(nonce) is bytes and len(nonce) == 32, 'nonce')
        digest, operation, units = read_signed(request,key,USE,3)
        check(digest == grant_id(raw), 'binding')
        # Key-derived actor is specific to this experimental profile.
        grant = Grant(self.pool.scope,'wrp:agent:'+sha256(key).hexdigest(),limit,start,end,digest)
        return asdict(self.pool.spend(grant,operation,units,clock))

    def revoke(self, raw):
        scope, digest = read_signed(raw,self.owner,REVOKE,2)
        check(scope == list(self.pool.scope.fields()), 'scope')
        self.pool.revoke(digest)
