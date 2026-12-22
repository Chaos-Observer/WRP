"""Lose a coordinator and an archive, restore from independent live TLS peers."""
import asyncio
import json
import os
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from check_deck_vote import Node
from check_orbit_peer import MANIFEST, FINAL, refused
from deck_archive import PROTOCOL, contact, recover, commit
from deck_store import Group, Replica
from deck_vote import PROTOCOL as VOTE
from orbit_generation import canonical, connected
from deck_supervisor import routes


async def append(group, config, replica, a, b):
    candidate = replica.snapshot()
    candidate.remove(a, b)
    full = candidate.page(group.origin)
    await commit(replica, routes(config, VOTE), routes(config, PROTOCOL), full)


async def first_coordinator(path, config):
    group = Group(MANIFEST, [row[0] for row in config], 1)
    replica = Replica(path, group, provision=True)
    await append(group, config[:2], replica, 0, 1)
    await append(group, config[:2], replica, 2, 3)
    assert replica.snapshot().head == FINAL
    print(json.dumps(replica.cursor()), flush=True)
    os._exit(79)


async def scenario(folder):
    nodes = [Node(folder / label) for label in 'ABC']
    a, b, c = nodes
    try:
        for node in nodes:
            await node.start()
        group = Group(MANIFEST, [n.name for n in nodes], 1)
        for node in nodes:
            await node.configure(group)

        def config():
            return [[n.name, str(n.folder), n.port, n.archive_port, n.pin] for n in nodes]

        with TemporaryDirectory(dir=folder) as tmp:
            lost = Path(tmp) / 'world.db'
            run = subprocess.run([sys.executable, str(Path(__file__).resolve()), str(lost)],
                                 input=canonical(config()), stdout=subprocess.PIPE, timeout=35)
            assert run.returncode == 79 and lost.exists()
            floor = json.loads(run.stdout)
        assert not lost.exists() and floor == [group.origin[0], 2, FINAL]
        await a.stop()
        await b.stop()
        await b.start()
        await b.configure(group)
        live = config()[1:]
        sources = routes(live, PROTOCOL)
        with refused(ValueError):
            await recover(group, [sources[0]]*2, folder/'minority.db', floor=floor)
        assert not (folder/'minority.db').exists()
        lagging = await contact(group, sources[1], 'get', None)
        assert lagging[1][2] == group.origin
        with refused(ValueError):
            await recover(group, sources, folder/'future.db', floor=[floor[0], 3, FINAL])
        assert not (folder/'future.db').exists()
        replica = await recover(group, sources, folder/'restored.db', floor=floor)
        assert replica.cursor() == floor and len(replica.snapshot().edges) == 77
        assert (await contact(group, sources[1], 'get', None))[1][2] == floor
        print('PASS: original process and DB gone, A offline, B restarted, stale C repaired via IPv6 mTLS')

        deck = replica.snapshot()
        edge = next(e for e in sorted(deck.edges) if connected(deck.size, deck.edges-{e}))
        trial = replica.snapshot()
        trial.remove(*edge)
        with refused(ValueError):
            await commit(replica, routes(live, VOTE), [sources[0]]*2, trial.page(group.origin))
        assert replica.cursor() == floor
        assert (await contact(group, sources[0], 'get', None))[1][2] == trial.cursor()
        await append(group, live, replica, *edge)
        assert len(replica.snapshot().edges) == 76
        for route in sources:
            assert (await contact(group, route, 'get', None))[1][2] == replica.cursor()
        with refused(EOFError, OSError):
            await contact(group, sources[0], 'put', lagging)
        invalid = replica.page(group.origin)
        invalid[2] = []
        with refused(EOFError, OSError):
            await contact(group, sources[1], 'put', invalid)
        await a.start()
        await a.configure(group)
        await b.stop()
        alternates = routes(config()[::2], PROTOCOL)
        second = await recover(group, alternates, folder/'second.db', floor=floor)
        assert second.cursor() == replica.cursor()
        assert second.snapshot().edges == replica.snapshot().edges
        assert (await contact(group, alternates[0], 'get', None))[1][2] == second.cursor()
        print('PASS: B+C extended to 76 corridors, stale and unsigned updates refused, A+C restored again')
    finally:
        await asyncio.gather(*(n.stop() for n in nodes))


if __name__ == '__main__':
    if len(sys.argv) > 1:
        asyncio.run(first_coordinator(Path(sys.argv[1]), json.loads(sys.stdin.buffer.read())))
    else:
        with TemporaryDirectory() as tmp:
            asyncio.run(scenario(Path(tmp)))
