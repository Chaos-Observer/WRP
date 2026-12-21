"""Automatic two-candidate election for the fixed orbit handoff experiment."""
import asyncio
import json
from pathlib import Path
import sys

from deck_handoff import Coordinator, PROTOCOL, rpc
from deck_store import Group, transaction
from peer_tls import context

INTERVAL = 0.25
RPC_LIMIT = 1.5


class Candidate:
    """Each slot uses a private persistent ballot counter and its own TLS identity."""
    def __init__(self, path, group, routes, slot):
        if type(slot) is not int or slot not in (0, 1):
            raise ValueError('expected slot 0 or 1')
        self.path, self.group, self.routes, self.slot = path, group, routes, slot
        self.writer = None
        self.lock = asyncio.Lock()
        self.binding = f'{group.config}/{slot}'
        with transaction(path, create=True) as db:
            db.execute('CREATE TABLE IF NOT EXISTS ballot (id INTEGER PRIMARY KEY CHECK(id=1), binding, last)')
            db.execute('INSERT OR IGNORE INTO ballot VALUES (1,?,0)', (self.binding,))
            self._last(db)

    def _last(self, db):
        binding, last = db.execute('SELECT binding,last FROM ballot WHERE id=1').fetchone()
        if binding != self.binding or type(last) is not int or last < 0:
            raise ValueError('invalid local election state')
        return last

    def reserve(self, observed):
        with transaction(self.path) as db:
            term = max(observed, self._last(db)) + 1
            term += (self.slot - (term-1)) % 2
            if term >= 2**63:
                raise ValueError('ballot range exhausted')
            db.execute('UPDATE ballot SET last=? WHERE id=1', (term,))
        return term

    async def poll(self, verb, term):
        async def one(route):
            if route[0] not in self.group.keys:
                return None
            try:
                reply = await asyncio.wait_for(
                    rpc(route, self.group.config, term, verb, None), RPC_LIMIT)
                if (type(reply) is list and len(reply) == 3 and reply[0] == verb
                        and type(reply[1]) is int and 0 <= reply[1] < 2**63
                        and type(reply[2]) is bool):
                    return route[0], reply[1:]
            except (OSError, EOFError, ValueError, asyncio.TimeoutError):
                pass
            return None
        answers = await asyncio.gather(*(one(route) for route in self.routes))
        return dict(row for row in answers if row is not None)

    async def tick(self):
        async with self.lock:
            if self.writer is not None:
                term = self.writer.term
                replies = await self.poll('pulse', term)
                if sum(value == [term, True] for value in replies.values()) < 2:
                    self.writer = None
                return
            observed = await self.poll('observe', 0)
            if sum(idle for _, idle in observed.values()) < 2:
                return
            term = self.reserve(max(t for t, _ in observed.values()))
            proposed = Coordinator(self.group, self.routes, term)
            try:
                await proposed.takeover()
            except RuntimeError:
                return
            self.writer = proposed

    async def run(self):
        while True:
            await self.tick()
            await asyncio.sleep(INTERVAL + self.slot * 0.075)

    async def command(self, request):
        async with self.lock:
            writer = self.writer
            if writer is None:
                return ['standby']
            if request == ['status']:
                return ['active', writer.term, writer.deck.cursor()]
            if request == ['snapshot']:
                try:
                    return ['result', await writer.snapshot()]
                except RuntimeError:
                    self.writer = None
                    return ['unavailable']
            if ((len(request) == 4 and request[0] == 'remove')
                    or (len(request) == 5 and request[0] == 'production')):
                try:
                    operation = writer.remove if request[0] == 'remove' else writer.production
                    return ['result', await operation(*request[1:])]
                except RuntimeError:
                    self.writer = None
                    return ['unavailable']
                except ValueError:
                    return ['refused']
            return ['unknown']


async def main(folder, slot):
    manifest, members, epoch, addresses = json.loads(sys.stdin.buffer.readline())
    group = Group(manifest, members, epoch)
    routes = []
    for name, host, port, pin in addresses:
        base = folder / name
        tls = context(base/'client.pem', base/'client.key', base/'ca.pem',
                      server=False, protocol=PROTOCOL)
        routes.append((name, host, port, tls, pin))
    service = Candidate(folder/'ballot.db', group, routes, slot)
    loop = asyncio.create_task(service.run())
    try:
        while True:
            line = await asyncio.to_thread(sys.stdin.buffer.readline)
            if not line:
                break
            if loop.done():
                await loop
            result = await service.command(json.loads(line))
            print(json.dumps(result), flush=True)
    finally:
        loop.cancel()
        await asyncio.gather(loop, return_exceptions=True)


if __name__ == '__main__':
    asyncio.run(main(Path(sys.argv[1]), int(sys.argv[2])))
