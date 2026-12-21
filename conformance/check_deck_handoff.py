"""Coordinator loss without its local journal, plus a fenced old writer."""
import asyncio
import json
import os
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory

from check_deck_vote import Node
from check_orbit_peer import MANIFEST, FINAL, credentials, refused
from deck_handoff import Coordinator, PROTOCOL, rpc, verify_result
from deck_store import Group
from orbit_generation import Deck, canonical, connected
from peer_tls import context


class Archive(Node):
    def __init__(self, folder):
        folder.mkdir(mode=0o700)
        self.folder, self.proc, self.name = folder, None, None
        (_, self.pin), (self.old, old_pin), (self.new, new_pin) = credentials(
            folder, protocol=PROTOCOL, keep_server_key=True, keep_client_key=True, keep_guest_key=True)
        self.owners = [old_pin, new_pin]

    async def start(self):
        self.proc = await asyncio.create_subprocess_exec(
            sys.executable, str(Path(__file__).with_name('deck_handoff.py').resolve()),
            str(self.folder), 'new' if self.name is None else 'reopen',
            stdin=asyncio.subprocess.PIPE, stdout=asyncio.subprocess.PIPE)
        name = (await asyncio.wait_for(self.proc.stdout.readline(), 10)).decode().strip()
        assert len(name) == 64 and (self.name is None or self.name == name)
        self.name = name

    async def configure(self, group):
        self.proc.stdin.write(canonical([MANIFEST, sorted(group.keys), 1, self.owners]) + b'\n')
        await self.proc.stdin.drain()
        self.port = int(await asyncio.wait_for(self.proc.stdout.readline(), 10))

    def route(self, owner):
        return self.name, '::1', self.port, (self.old, self.new)[owner], self.pin


async def original():
    members, contacts = json.loads(sys.stdin.buffer.readline())
    group = Group(MANIFEST, members, 1)
    routes = []
    for name, port, pin, folder in contacts:
        base = Path(folder)
        tls = context(base/'reader.test.pem', base/'reader.test.key', base/'ca.pem',
                      server=False, protocol=PROTOCOL)
        routes.append((name, '::1', port, tls, pin))
    writer = Coordinator(group, routes, 1)
    await writer.takeover()
    first = await writer.remove(group.origin, 0, 1)
    print(json.dumps(first[1][2]), flush=True)
    # The operation was accepted on A+B but no receipt ever reached the caller.
    await writer.remove(first[1][2], 2, 3)
    os._exit(79)


async def scenario(root):
    nodes = [Archive(root / label) for label in 'ABC']
    a, b, c = nodes
    try:
        for node in nodes:
            await node.start()
        members = [node.name for node in nodes]
        group = Group(MANIFEST, members, 1)
        for node in nodes:
            await node.configure(group)
        with TemporaryDirectory(dir=root) as lost:
            data = [members, [[n.name, n.port, n.pin, str(n.folder)] for n in (a,b)]]
            result = subprocess.run([sys.executable, str(Path(__file__).resolve()), 'old'],
                                    input=canonical(data) + b'\n', cwd=lost,
                                    capture_output=True, timeout=45)
            assert result.returncode == 79, result.stderr
            receipt = json.loads(result.stdout)
        assert receipt[1] == 1 and not Path(lost).exists()
        await a.stop()
        await b.stop()
        await b.start()
        await b.configure(group)
        replacement = Coordinator(group, [b.route(1), c.route(1)], 2)
        frame = await replacement.takeover()
        deck = verify_result(group, frame, 2)
        assert deck.head == FINAL and len(deck.edges) == 77
        assert deck.page(receipt)[1][0][1:3] == [2, 3]
        retry = await replacement.remove(receipt, 2, 3)
        assert retry[1] == frame[1]
        print('PASS: A offline, B restarted, B+C recovered lost edit without original journal')
        await a.start()
        await a.configure(group)
        edges = [e for e in sorted(deck.edges) if connected(deck.size, deck.edges-{e})]
        stale = Deck(MANIFEST)
        stale.apply(frame[1])
        stale.remove(*edges[1])
        old = Coordinator(group, [n.route(0) for n in nodes], 1)
        with refused(RuntimeError):
            await old._store(stale)
        for n in (b,c):
            assert await rpc(n.route(0), group.config, 1, 'prepare', None) == ['stale', 2]
        with refused(RuntimeError):
            await Coordinator(group, [n.route(0) for n in nodes], 2).takeover()
        with refused(RuntimeError):
            await Coordinator(group, [c.route(1)]*2, 2).takeover()
        third = await replacement.remove(deck.cursor(), *edges[0])
        expected = verify_result(group, third, 2)
        assert len(expected.edges) == 76 and expected.cursor()[1] == 3
        await c.stop()
        await b.stop()
        await b.start()
        await b.configure(group)
        assert await rpc(b.route(0), group.config, 1, 'prepare', None) == ['stale', 2]
        recovered = await Coordinator(group, [a.route(0), b.route(0)], 3).takeover()
        assert verify_result(group, recovered, 3).edges == expected.edges
        # A single durable acceptance is uncertain, and a later quorum that sees
        # it must adopt the highest accepted history before reporting success.
        lone = Deck(MANIFEST)
        lone.apply(recovered[1])
        edge = next(e for e in sorted(lone.edges) if connected(lone.size, lone.edges-{e}))
        lone.remove(*edge)
        prepared = await rpc(a.route(1), group.config, 4, 'prepare', None)
        assert prepared[:2] == ['promise', 4]
        accepted = await rpc(a.route(1), group.config, 4, 'accept', lone.page(group.origin))
        assert accepted[:2] == ['accepted', 4]
        with refused(ValueError):
            verify_result(group, [group.config, lone.page(group.origin), [accepted[2]], 4], 4)
        adopted = await Coordinator(group, [a.route(0), b.route(0)], 5).takeover()
        assert verify_result(group, adopted, 5).edges == lone.edges
        retry = Coordinator(group, [a.route(0), b.route(0)], 5)
        await retry.takeover()
        assert (await retry.remove(expected.cursor(), *edge))[1] == adopted[1]
        # Same history, two valid terms. Mixing signers must fail even with different keys.
        v2 = next(v for v in third[2] if v[0] == c.name)
        v3 = next(v for v in recovered[2] if v[0] == a.name)
        with refused(ValueError):
            verify_result(group, [group.config, recovered[1], [v2, v3], 3], 3)
        print('PASS: mixed-term signatures rejected for identical history')
        print('PASS: one acceptance is uncertain; later quorum adopts its history and retry returns that position')
        print('PASS: stale writer fenced across restart, duplicate route refused, higher term repaired A')
    finally:
        await asyncio.gather(*(n.stop() for n in nodes))


if __name__ == '__main__':
    if len(sys.argv) > 1:
        asyncio.run(original())
    else:
        with TemporaryDirectory() as directory:
            asyncio.run(scenario(Path(directory)))
