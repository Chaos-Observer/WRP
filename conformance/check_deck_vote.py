"""Separate witness processes, mTLS, lost acknowledgement, restart and minority."""
import asyncio
from pathlib import Path
import sys
from tempfile import TemporaryDirectory

from check_orbit_peer import MANIFEST, FINAL, credentials, refused
from deck_store import Group, Replica
from deck_vote import PROTOCOL, collect, request
from orbit_generation import Deck, canonical


class Node:
    def __init__(self, folder):
        folder.mkdir(mode=0o700)
        self.folder = folder
        (_, self.pin), (self.tls, self.client_pin), (self.guest, _) = credentials(
            folder, protocol=PROTOCOL, keep_server_key=True, keep_client_key=True)
        self.proc = None
        self.name = None

    async def start(self, *, cut=False):
        assert self.proc is None or self.proc.returncode is not None
        self.proc = await asyncio.create_subprocess_exec(
            sys.executable, str(Path(__file__).with_name('deck_vote.py').resolve()),
            str(self.folder), 'new' if self.name is None else 'reopen', 'cut' if cut else 'run',
            stdin=asyncio.subprocess.PIPE, stdout=asyncio.subprocess.PIPE)
        name = (await asyncio.wait_for(self.proc.stdout.readline(), 10)).decode().strip()
        assert len(name) == 64 and (self.name is None or name == self.name)
        self.name = name

    async def configure(self, group):
        data = [group.manifest, sorted(group.keys), 1, self.client_pin]
        self.proc.stdin.write(canonical(data) + b'\n')
        await self.proc.stdin.drain()
        ports = await asyncio.wait_for(self.proc.stdout.readline(), 10)
        self.port, self.archive_port = map(int, ports.split())

    def route(self):
        return self.name, (self.port, self.tls, self.pin)

    async def stop(self):
        if self.proc is None:
            return
        if self.proc.returncode is None:
            self.proc.stdin.close()
            try:
                await asyncio.wait_for(self.proc.wait(), 5)
            except asyncio.TimeoutError:
                self.proc.kill()
                await self.proc.wait()
                raise
        self.proc.stdin.close()


async def run(folder):
    nodes = [Node(folder / label) for label in 'ABC']
    a, b, c = nodes
    try:
        for node in nodes:
            await node.start(cut=node is a)
        assert len({n.proc.pid for n in nodes}) == 3
        group = Group(MANIFEST, [node.name for node in nodes], 1)
        for node in nodes:
            await node.configure(group)
        replica = Replica(folder / 'world.db', group, provision=True)
        deck = Deck(MANIFEST)
        origin = deck.cursor()
        deck.remove(0, 1)
        first = deck.page(origin)
        name, endpoint = a.route()
        with refused(EOFError, OSError):
            await request((a.port, a.guest, a.pin), group.config, name, first)
        with refused(EOFError, OSError):
            await request(endpoint, group.config, b.name, first)
        with refused(EOFError, OSError):
            await request(endpoint, group.config, name, first)
        assert await asyncio.wait_for(a.proc.wait(), 10) == 79
        assert replica.cursor() == origin
        proof = await collect(group, [b.route(), c.route()], first)
        assert {v[0] for v in proof} == {b.name, c.name}
        replica.apply([group.config, first, proof])
        saved = replica.cursor()
        assert saved == deck.cursor()
        print('PASS: 3 IPv6 mTLS voters, guest and wrong recipient refused, A lost ACK, B+C certified')

        await a.start()
        await a.configure(group)
        fork = Deck(MANIFEST)
        fork.remove(2, 3)
        assert await request(a.route()[1], group.config, a.name, fork.page(origin)) is None
        retry = await request(a.route()[1], group.config, a.name, first)
        group.verify(saved, [retry, proof[0]])
        await b.stop()
        assert b.proc.returncode == 0
        deck.remove(2, 3)
        full = deck.page(origin)
        with refused(ValueError):
            await collect(group, [c.route(), c.route()], full)
        assert replica.cursor() == saved
        proof = await collect(group, [a.route(), c.route()], full)
        assert {v[0] for v in proof} == {a.name, c.name}
        replica.apply([group.config, deck.page(saved), proof])
        restored = Replica(folder / 'world.db', group, floor=saved).snapshot()
        assert restored.head == FINAL and len(restored.edges) == 77
        print('PASS: restarted A refused fork and retried, C alone blocked, A+C certified, 77 corridors')
    finally:
        await asyncio.gather(*(node.stop() for node in nodes))


if __name__ == '__main__':
    with TemporaryDirectory() as directory:
        asyncio.run(run(Path(directory)))
