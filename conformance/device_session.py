"""I1 device endorsement of an H1 transcript and a single signed Craft command."""
from contextlib import closing
from dataclasses import dataclass

from core_wire import ACTOR, WORLD, PROFILE, cbor, decode, unpack
from craft_domain import storage, submit
from craft_session import FEATURE
from handshake import confirm, digest, require
from identity_log import current, device_proof

DEVICE = 'i1-craft-1'


def challenge(last, command=None):
    parts = [digest(last)]
    if command is not None:
        parts.append(digest(command))
    return digest(b'WRP-I1-H1\0' + cbor(parts))


def proof(state, raw, expected):
    require(type(raw) is bytes and 0 < len(raw) <= 256)
    value = decode(raw)
    require(type(value) is list and len(value) == 4)
    epoch, head, key, sig = value
    state.require_device(key, epoch, head)
    device_proof(state, expected, key, sig)
    return key


@dataclass(frozen=True)
class DeviceSession:
    anchor: object
    last: bytes
    device: bytes
    epoch: int
    head: bytes
    expires: int
    limit: int

    @classmethod
    def establish(cls, path, anchor, hello, selected, last, endorsement, now):
        choice = confirm(hello, selected, last, now)
        require(choice.profile == PROFILE and {DEVICE, FEATURE, 'inventory'} <= set(choice.features),
                'UNSUPPORTED')
        require(anchor.principal == ACTOR and decode(hello)[1]['offer']['world'] == WORLD,
                'UNAUTHENTICATED')
        with closing(storage.connect(path)) as db, db:
            db.execute('BEGIN')
            state = current(db, anchor)
            device = proof(state, endorsement, challenge(last))
        expiry = min(decode(frame)[0][8] for frame in (hello, selected, last))
        return cls(anchor, last, device, state.epoch, state.head, expiry, choice.max_frame)

    def execute(self, path, command, endorsement, clock, *, checkpoint=None):
        require(0 < len(command) <= self.limit)
        ctx, _ = unpack(command, 'Command', clock())
        require(ctx[6] == 'h1-' + digest(self.last).hex(), 'UNAUTHENTICATED')

        def authorize(db, raw):
            # Same IMMEDIATE transaction as deduplication, the debit and the outbox.
            require(db.execute('SELECT world,actor FROM identity WHERE id=1').fetchone()
                    == (WORLD, self.anchor.principal), 'UNAUTHENTICATED')
            state = current(db, self.anchor)
            state.require_device(self.device, self.epoch, self.head)
            signer = proof(state, endorsement, challenge(self.last, raw))
            require(signer == self.device and clock() < self.expires, 'UNAUTHENTICATED')
            db.execute('CREATE TABLE IF NOT EXISTS i1_consumed(id BLOB PRIMARY KEY, expires INTEGER)')
            db.execute('DELETE FROM i1_consumed WHERE expires <= ?', (clock(),))
            inserted = db.execute('INSERT OR IGNORE INTO i1_consumed VALUES(?,?)',
                                  (digest(self.last), self.expires))
            require(inserted.rowcount == 1, 'REPLAY')
            if checkpoint is not None:
                checkpoint.check_write(state, raw)

        result = submit(path, command, clock, authorize=authorize)
        require(len(result) <= self.limit)
        return result
