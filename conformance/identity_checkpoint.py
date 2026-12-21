"""IC1: pinned, challenge-bound I1 heads for one business authority."""
from contextlib import closing
from dataclasses import dataclass
from hashlib import sha256
from secrets import token_bytes
import sqlite3
from time import monotonic_ns

from core_wire import DOMAIN, WORLD, cbor, decode
from identity_log import check, current, synchronize, verify

PREFIX = b'WRP-IC1-HEAD\0'
WINDOW_NS = 5_000_000_000


def hash32(value):
    return type(value) is bytes and len(value) == 32


def target(command):
    return None if command is None else sha256(command).digest()


def issue(path, anchor, signing_key, request):
    """Only the authority reads its own database. The requester cannot choose an epoch."""
    check(type(request) is bytes and 0 < len(request) <= 256, 'query')
    query = decode(request)
    check(type(query) is list and len(query) == 5 and query[:3] == [anchor.head, WORLD, DOMAIN]
          and hash32(query[3]) and (query[4] is None or hash32(query[4])), 'query')
    with closing(sqlite3.connect(path)) as db, db:
        db.execute('BEGIN')
        state = current(db, anchor)
        body = [query, state.epoch, state.head]
        return cbor([body, signing_key.sign(PREFIX + cbor(body))])


@dataclass(frozen=True)
class Evidence:
    epoch: int
    head: bytes
    command_hash: bytes | None
    started: int
    clock: object

    def check_write(self, state, raw):
        check(self.command_hash == target(raw) and self.command_hash is not None, 'scope')
        check((state.epoch, state.head) == (self.epoch, self.head), 'stale')
        check(0 <= self.clock() - self.started < WINDOW_NS, 'expired')


class Checkpoints:
    """Single pending challenge per connection. Replies are consumed once, including failures."""

    def __init__(self, path, anchor, authority, *, clock=monotonic_ns, random=token_bytes):
        check(hash32(authority), 'issuer')
        self.path, self.anchor, self.authority = path, anchor, authority
        self.clock, self.random = clock, random
        self.pending = None

    def begin(self, command=None):
        query = [self.anchor.head, WORLD, DOMAIN, self.random(32), target(command)]
        self.pending = query, self.clock()
        return cbor(query)

    def accept(self, response, batch):
        pending, self.pending = self.pending, None
        check(pending is not None, 'order')
        query, started = pending
        check(type(response) is bytes and 0 < len(response) <= 512, 'unavailable')
        frame = decode(response)
        check(type(frame) is list and len(frame) == 2, 'frame')
        body, signature = frame
        check(type(body) is list and len(body) == 3, 'body')
        verify(self.authority, PREFIX, body, signature)
        check(body[0] == query, 'scope')
        epoch, head = body[1:]
        check(type(epoch) is int and 0 <= epoch < 2**63 and hash32(head), 'head')
        # Even a delayed authentic newer head must fence an older local projection.
        synchronize(self.path, self.anchor, batch, (epoch, head))
        check(0 <= self.clock() - started < WINDOW_NS, 'expired')
        return Evidence(epoch, head, query[4], started, self.clock)
