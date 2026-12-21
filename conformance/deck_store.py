"""Certified orbit-grid edits. Fixed three-member trust configuration, crash faults only."""
from contextlib import closing, contextmanager
import json
from pathlib import Path
import sqlite3

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from orbit_generation import Deck, canonical, digest
from peer_tls import CERTIFIED

DOMAIN = 'wrp-orbit-checkpoint/1'


def member(key):
    return key.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw).hex()


class Group:
    """Trusted configuration is provisioned out of band, never from the remote page."""
    def __init__(self, manifest, members, epoch):
        if type(epoch) is not int or not 1 <= epoch < 2**63:
            raise ValueError('invalid authority epoch')
        self.manifest = dict(manifest)
        self.origin = Deck(self.manifest).cursor()
        self.keys = {}
        for name in members:
            raw = bytes.fromhex(name)
            if name != raw.hex() or name in self.keys:
                raise ValueError('duplicate or noncanonical member')
            self.keys[name] = Ed25519PublicKey.from_public_bytes(raw)
        if len(self.keys) != 3:
            raise ValueError('expected three distinct keys')
        self.config = digest([DOMAIN, self.origin[0], epoch, sorted(self.keys)])

    def statement(self, cursor):
        return canonical([DOMAIN, self.config, cursor])

    def verify(self, cursor, signatures):
        if type(signatures) is not list or len(signatures) not in (2, 3):
            raise ValueError('quorum required')
        seen = set()
        for pair in signatures:
            name = self.verify_vote(cursor, pair)
            if name in seen:
                raise ValueError('duplicate signer')
            seen.add(name)

    def verify_vote(self, cursor, pair):
        if type(pair) is not list or len(pair) != 2:
            raise ValueError('invalid vote')
        name, signature = pair
        if (type(name) is not str or name not in self.keys
                or type(signature) is not str or len(signature) != 128):
            raise ValueError('invalid signer or signature')
        try:
            self.keys[name].verify(bytes.fromhex(signature), self.statement(cursor))
        except InvalidSignature as exc:
            raise ValueError('invalid signature') from exc
        return name


@contextmanager
def transaction(path, create=False):
    uri = Path(path).resolve().as_uri() + ('?mode=rwc' if create else '?mode=rw')
    with closing(sqlite3.connect(uri, uri=True, isolation_level=None, timeout=5)) as db, db:
        db.execute('PRAGMA synchronous=FULL')
        db.execute('BEGIN IMMEDIATE')
        yield db


class Witness:
    """Persist one append-only branch per member before releasing the signature."""
    def __init__(self, path, group, key, *, provision=False):
        self.path, self.group, self.key = path, group, key
        self.name = member(key)
        if self.name not in group.keys:
            raise ValueError('unexpected witness')
        if provision:
            with transaction(path, create=True) as db:
                db.execute('CREATE TABLE vote (id INTEGER PRIMARY KEY CHECK(id=1), member, config, cursor)')
                db.execute('INSERT INTO vote VALUES (1,?,?,?)',
                           (self.name, group.config, canonical(group.origin)))

    def check_identity(self):
        with transaction(self.path) as db:
            row = db.execute('SELECT member,config FROM vote WHERE id=1').fetchone()
            if row != (self.name, self.group.config):
                raise ValueError('witness configuration mismatch')

    def vote(self, full_page):
        deck = Deck(self.group.manifest)
        deck.apply(full_page)
        cursor = deck.cursor()
        with transaction(self.path) as db:
            row = db.execute('SELECT member,config,cursor FROM vote WHERE id=1').fetchone()
            if not row or row[:2] != (self.name, self.group.config):
                raise ValueError('witness configuration mismatch')
            # Every new tip must extend this member's last vote, even across restarts.
            deck.page(json.loads(row[2]))
            db.execute('UPDATE vote SET cursor=? WHERE id=1', (canonical(cursor),))
        return [self.name, self.key.sign(self.group.statement(cursor)).hex()]


class Bookmark:
    """Highest externally acknowledged cursor. Store outside the replica failure domain."""
    def __init__(self, path, group, *, provision=False):
        self.path, self.group = path, group
        if provision:
            with transaction(path, create=True) as db:
                db.execute('CREATE TABLE position (id INTEGER PRIMARY KEY CHECK(id=1), config, cursor)')
                db.execute('INSERT INTO position VALUES (1,?,?)',
                           (group.config, canonical(group.origin)))

    def _read(self, db):
        row = db.execute('SELECT config,cursor FROM position WHERE id=1').fetchone()
        if not row or row[0] != self.group.config:
            raise ValueError('wrong bookmark')
        cursor = json.loads(row[1])
        if cursor is None:
            raise ValueError('missing bookmark')
        return cursor

    def floor(self):
        with transaction(self.path) as db:
            return self._read(db)

    def acknowledge(self, replica):
        if self.group.config != replica.group.config:
            raise ValueError('different authority')
        deck = replica.snapshot()
        with transaction(self.path) as db:
            deck.page(self._read(db))
            db.execute('UPDATE position SET cursor=? WHERE id=1', (canonical(deck.cursor()),))
        return deck.cursor()

    def reopen(self, path):
        replica = Replica(path, self.group, floor=self.floor())
        self.acknowledge(replica)
        return replica


class Replica:
    """Bounded whole-log snapshots. Only accept verified append-only extensions."""
    protocol = CERTIFIED

    def __init__(self, path, group, *, provision=False, floor=None):
        self.path, self.group = path, group
        if provision:
            with transaction(path, create=True) as db:
                db.execute('CREATE TABLE replica (id INTEGER PRIMARY KEY CHECK(id=1), config, page, proof)')
                origin = group.origin
                db.execute('INSERT INTO replica VALUES (1,?,?,?)',
                           (group.config, canonical([origin, [], origin]), canonical([])))
        with transaction(path) as db:
            deck, _ = self._load(db)
            if floor is not None:
                deck.page(floor)
            self._floor = deck.cursor()

    def _load(self, db):
        row = db.execute('SELECT config,page,proof FROM replica WHERE id=1').fetchone()
        if not row or row[0] != self.group.config:
            raise ValueError('wrong configuration')
        deck = Deck(self.group.manifest)
        deck.apply(json.loads(row[1]))
        proof = json.loads(row[2])
        if deck.log or proof != []:
            self.group.verify(deck.cursor(), proof)
        if hasattr(self, '_floor'):
            deck.page(self._floor)
        return deck, proof

    def snapshot(self):
        with transaction(self.path) as db:
            return self._load(db)[0]

    def cursor(self):
        return self.snapshot().cursor()

    def page(self, cursor):
        with transaction(self.path) as db:
            deck, proof = self._load(db)
            return [self.group.config, deck.page(cursor), proof]

    def apply(self, response, *, progress=lambda phase: None):
        if (type(response) is not list or len(response) != 3 or response[0] != self.group.config):
            raise ValueError('wrong certified frame')
        _, page, proof = response
        with transaction(self.path) as db:
            deck, _ = self._load(db)
            before = deck.cursor()
            deck.apply(page)
            tip = deck.cursor()
            if deck.log or proof != []:
                self.group.verify(tip, proof)
            if before != tip:
                db.execute('UPDATE replica SET page=?,proof=? WHERE id=1',
                           (canonical(deck.page(self.group.origin)), canonical(proof)))
                progress('written')
        self._floor = tip
        progress('committed')
        return tip
