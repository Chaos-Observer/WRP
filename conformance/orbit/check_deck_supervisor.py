"""Fail-stop handoff across a lost vote reply and a lost commit reply."""
import asyncio
import os
from pathlib import Path
import sys
from tempfile import TemporaryDirectory

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from check_deck_vote import Node
from check_orbit_peer import MANIFEST, FINAL, refused
from deck_archive import PROTOCOL, contact, verify_frame
from deck_store import Group
from deck_supervisor import Supervisor, routes, worker
from orbit_generation import Deck, connected


def injected(folder):
    # Each process uses a fresh local database, never the preceding writer's files.
    index = len(list(folder.glob('writer-*')))
    root = folder / f'writer-{index}'
    root.mkdir()

    def cut(stage, seq):
        if (index, stage, seq) in ((0, 'voted', 1), (1, 'stored', 2)):
            (root / stage).touch()
            os._exit(79)

    asyncio.run(worker(root, cut))


async def scenario(folder):
    nodes = [Node(folder / label) for label in 'ABC']
    supervisor = None
    try:
        for node in nodes:
            await node.start()
        group = Group(MANIFEST, [node.name for node in nodes], 1)
        for node in nodes:
            await node.configure(group)
        config = [[n.name, str(n.folder), n.port, n.archive_port, n.pin] for n in nodes]
        commands = [sys.executable, str(Path(__file__).resolve()), str(folder)]
        supervisor = Supervisor(MANIFEST, config, 1, group.origin, worker=commands)
        await nodes[0].stop()
        first = await supervisor.submit(group.origin, 0, 1)
        assert supervisor.starts == 2 and first[1] == 1 and (folder/'writer-0/voted').exists()
        assert not supervisor.pending
        print('PASS: A offline, writer lost after voting, automatic retry certified edit 1')
        second = await supervisor.submit(first, 2, 3)
        assert supervisor.starts == 3 and second == [group.origin[0], 2, FINAL]
        assert (folder/'writer-1/stored').exists()
        assert not supervisor.pending
        with refused(ValueError):
            await supervisor.submit(first, 2, 3)
        with refused(ValueError):
            await supervisor.submit(second, 0, 8)
        assert supervisor.floor == second and not supervisor.pending
        print('PASS: both archives durable before lost ACK, successor returned original edit 2')

        deck = Deck(MANIFEST)
        deck.remove(0, 1)
        deck.remove(2, 3)
        available = [e for e in sorted(deck.edges) if connected(deck.size, deck.edges-{e})]
        third = await supervisor.submit(second, *available[0])
        assert third[1] == 3 and supervisor.starts == 3
        for route in routes(config[1:], PROTOCOL):
            frame = await contact(group, route, 'get', None)
            current = verify_frame(group, frame)
            assert current.cursor() == third and len(current.edges) == 76
        await nodes[1].stop()
        deck.remove(*available[0])
        available = [e for e in sorted(deck.edges) if connected(deck.size, deck.edges-{e})]
        with refused(RuntimeError):
            await supervisor.submit(third, *available[1])
        assert supervisor.floor == third and supervisor.pending
        with refused(ValueError):
            await supervisor.submit(third, *available[2])
        assert supervisor.starts == 3
        print('PASS: continued to 76 corridors, stale cursor and illegal edit refused, minority stopped')
    finally:
        if supervisor:
            await supervisor.close()
        await asyncio.gather(*(n.stop() for n in nodes))


if __name__ == '__main__':
    if len(sys.argv) > 1:
        injected(Path(sys.argv[1]))
    else:
        with TemporaryDirectory() as folder:
            asyncio.run(scenario(Path(folder)))
