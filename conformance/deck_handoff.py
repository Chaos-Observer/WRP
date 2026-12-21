"""Isolated fixed-group, crash-only profile. One serialized proposer per ballot."""
import asyncio
import json
from pathlib import Path
import socket
import sqlite3
import sys
import time

from deck_store import Group, member, transaction
from deck_vote import local_key
from orbit_generation import Deck, canonical
from peer_tls import TIMEOUT, authorize, close, context, read, send

PROTOCOL = 'wrp-orbit-handoff/1'
QUIET = 1.6


def signed_position(term, cursor):
    return [PROTOCOL, term, cursor]


def verify_result(group, frame, term):
    if (type(frame) is not list or len(frame) != 4 or frame[0] != group.config
            or type(frame[3]) is not int or frame[3] != term):
        raise ValueError('wrong handoff configuration or term')
    deck = Deck(group.manifest)
    deck.apply(frame[1])
    group.verify(signed_position(term, deck.cursor()), frame[2])
    return deck


class Acceptor:
    """Promise for the entire deck and retain the full last accepted history."""
    def __init__(self, path, group, key, owners, provision):
        self.path, self.group, self.key = path, group, key
        self.name = member(key)
        self.owners = tuple(owners)
        self.activity = time.monotonic()
        if self.name not in group.keys or len(set(owners)) != len(owners):
            raise ValueError('invalid member or writer binding')
        self.binding = canonical([group.config, self.name, owners])
        with transaction(path, create=provision) as db:
            if provision:
                db.execute('CREATE TABLE state (id INTEGER PRIMARY KEY CHECK(id=1), binding, term, accepted, page)')
                initial = Deck(group.manifest).page(group.origin)
                db.execute('INSERT INTO state VALUES(1,?,0,0,?)', (self.binding, canonical(initial)))
            self._load(db)

    def _load(self, db):
        row = db.execute('SELECT binding,term,accepted,page FROM state WHERE id=1').fetchone()
        if not row or row[0] != self.binding or not 0 <= row[2] <= row[1]:
            raise ValueError('invalid binding or ballot')
        deck = Deck(self.group.manifest)
        deck.apply(json.loads(row[3]))
        return row[1], row[2], deck

    def process(self, owner, req):
        if type(req) is not list or len(req) != 5 or req[:2] != [self.group.config, self.name]:
            raise ValueError('wrong destination')
        term, verb, page = req[2:]
        if verb == 'observe' and type(term) is int and term == 0 and page is None:
            with transaction(self.path) as db:
                promised, _, _ = self._load(db)
                return ['observe', promised, time.monotonic()-self.activity >= QUIET]
        if (type(term) is not int or not 1 <= term < 2**63
                or (term-1) % len(self.owners) != owner):
            raise ValueError('writer not assigned this term')
        with transaction(self.path) as db:
            promised, accepted, prior = self._load(db)
            if term < promised:
                return ['stale', promised]
            if verb == 'pulse' and page is None:
                live = promised == accepted == term
                if live:
                    self.activity = time.monotonic()
                return ['pulse', promised, live]
            if verb == 'prepare' and page is None:
                self.activity = time.monotonic()
                db.execute('UPDATE state SET term=? WHERE id=1', (term,))
                return ['promise', term, accepted, prior.page(self.group.origin)]
            if verb != 'accept' or term != promised:
                raise ValueError('prepare required')
            candidate = Deck(self.group.manifest)
            candidate.apply(page)
            if accepted == term:
                # Within one term, only the same history or an extension is valid.
                candidate.page(prior.cursor())
            db.execute('UPDATE state SET accepted=?,page=? WHERE id=1', (term, canonical(page)))
        self.activity = time.monotonic()
        # A vote is never released before the full candidate is durable.
        sig = self.key.sign(self.group.statement(signed_position(term, candidate.cursor()))).hex()
        return ['accepted', term, [self.name, sig]]


async def handle(reader, writer, acceptor):
    async def exchange():
        for owner, pin in enumerate(acceptor.owners):
            try:
                authorize(writer, pin, PROTOCOL)
                break
            except ValueError:
                continue
        else:
            raise ValueError('unknown coordinator')
        req = await read(reader)
        await send(writer, acceptor.process(owner, req))

    try:
        await asyncio.wait_for(exchange(), TIMEOUT)
    except (ValueError, EOFError, OSError, sqlite3.Error, RecursionError, asyncio.TimeoutError):
        pass
    finally:
        await close(writer)


async def rpc(route, config, term, action, payload):
    name, host, port, tls, pin = route
    reader, writer = await asyncio.open_connection(
        host, port, ssl=tls, server_hostname='writer.test', ssl_handshake_timeout=TIMEOUT)
    try:
        authorize(writer, pin, PROTOCOL)
        await send(writer, [config, name, term, action, payload])
        return await read(reader)
    finally:
        await close(writer)


class Coordinator:
    """Each instance has an externally assigned unique term and a single caller."""
    def __init__(self, group, routes, term):
        self.group, self.routes, self.term = group, routes, term
        self.deck = None
        self.lock = asyncio.Lock()

    async def _exchange(self, action, deck=None):
        page = deck.page(self.group.origin) if deck is not None else None

        async def contact(route):
            name = route[0]
            if name not in self.group.keys:
                return None
            try:
                reply = await asyncio.wait_for(
                    rpc(route, self.group.config, self.term, action, page), 2*TIMEOUT)
                if action == 'prepare':
                    if (not isinstance(reply, list) or len(reply) != 4
                            or reply[:2] != ['promise', self.term]
                            or type(reply[2]) is not int or not 0 <= reply[2] <= self.term):
                        return None
                    candidate = Deck(self.group.manifest)
                    candidate.apply(reply[3])
                    return name, (reply[2], candidate)
                if (not isinstance(reply, list) or len(reply) != 3
                        or reply[:2] != ['accepted', self.term]
                        or self.group.verify_vote(signed_position(self.term, deck.cursor()), reply[2]) != name):
                    return None
                return name, reply[2]
            except (ValueError, EOFError, OSError, RecursionError, asyncio.TimeoutError):
                return None

        responses = await asyncio.gather(*(contact(r) for r in self.routes))
        unique = dict(r for r in responses if r is not None)
        if len(unique) < 2:
            raise RuntimeError('majority unavailable or term superseded')
        return list(unique.values())

    async def _store(self, deck):
        self.deck = None
        votes = await self._exchange('accept', deck)
        frame = [self.group.config, deck.page(self.group.origin), votes, self.term]
        self.deck = verify_result(self.group, frame, self.term)
        return frame

    async def takeover(self, floor=None):
        async with self.lock:
            self.deck = None
            records = await self._exchange('prepare')
            term, latest = max(records, key=lambda row: (row[0], len(row[1].log)))
            for accepted, candidate in records:
                if accepted == term:
                    latest.page(candidate.cursor())
            if floor is not None:
                latest.page(floor)
            # Repair a majority before exposing an already accepted edit or taking a new one.
            return await self._store(latest)

    async def production(self, start, action, panel, room):
        async with self.lock:
            if self.deck is None:
                raise RuntimeError('takeover required')
            if self.deck.cursor() != start:
                raise ValueError('stale production position')
            candidate = Deck(self.group.manifest)
            candidate.apply(self.deck.page(self.group.origin))
            candidate.production(action, panel, room)
            return await self._store(candidate)

    async def snapshot(self):
        async with self.lock:
            if self.deck is None:
                raise RuntimeError('takeover required')
            return await self._store(self.deck)

    async def remove(self, start, a, b):
        async with self.lock:
            if self.deck is None:
                raise RuntimeError('takeover required')
            candidate = Deck(self.group.manifest)
            candidate.apply(self.deck.page(self.group.origin))
            suffix = candidate.page(start)[1]
            if not suffix:
                candidate.remove(a, b)
            elif len(suffix) != 1 or canonical(suffix[0][1:3]) != canonical([a, b]):
                raise ValueError('different pending edit')
            return await self._store(candidate)


async def main(folder, provision):
    key = local_key(folder / 'member.key', provision)
    print(member(key), flush=True)
    manifest, members, epoch, owners = json.loads(sys.stdin.readline())
    service = Acceptor(folder / 'accept.db', Group(manifest, members, epoch), key, owners, provision)
    tls = context(folder/'writer.test.pem', folder/'writer.test.key', folder/'ca.pem',
                  server=True, protocol=PROTOCOL)

    async def serve(reader, writer):
        await handle(reader, writer, service)

    async with await asyncio.start_server(serve, '::1', 0, family=socket.AF_INET6,
                                          ssl=tls, ssl_handshake_timeout=TIMEOUT) as listener:
        print(listener.sockets[0].getsockname()[1], flush=True)
        await asyncio.to_thread(sys.stdin.readline)


if __name__ == '__main__':
    asyncio.run(main(Path(sys.argv[1]), sys.argv[2] == 'new'))
