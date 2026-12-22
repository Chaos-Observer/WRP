"""Kill the supervisor at three boundaries. Reopen with no caller-held request."""
import asyncio
import json
import os
from pathlib import Path
import sqlite3
import sys
from tempfile import TemporaryDirectory

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from check_deck_vote import Node
from check_orbit_peer import MANIFEST, FINAL, refused
from deck_archive import PROTOCOL, contact, verify_frame
from deck_journal import DurableSupervisor
from deck_store import Group
from deck_supervisor import routes
from orbit_generation import Deck, canonical, connected


async def interrupt(path, stage):
    config, start, a, b = json.loads(sys.stdin.buffer.readline())
    owner = DurableSupervisor(path, MANIFEST, config, 1)
    save = owner._save

    def crash(floor, pending, last):
        if stage == 'verified' and pending is None:
            os._exit(79)
        save(floor, pending, last)
        if (stage == 'before_send' and pending is not None) or (stage == 'before_reply' and pending is None):
            os._exit(79)

    owner._save = crash
    await owner.submit(start, a, b)
    raise AssertionError('missing process exit')


async def scenario(folder):
    nodes = [Node(folder / name) for name in 'ABC']
    path = folder / 'supervisor.db'
    owner = None
    try:
        for node in nodes:
            await node.start()
        group = Group(MANIFEST, [node.name for node in nodes], 1)
        for node in nodes:
            await node.configure(group)
        config = [[n.name, str(n.folder), n.port, n.archive_port, n.pin] for n in nodes]
        owner = DurableSupervisor(path, MANIFEST, config, 1, provision=True)
        with refused(sqlite3.OperationalError):
            DurableSupervisor(path, MANIFEST, config, 1)
        await owner.close()
        with refused(ValueError):
            DurableSupervisor(path, MANIFEST, config, 2)
        deck = Deck(MANIFEST)
        for stage in ('before_send', 'verified', 'before_reply'):
            start = deck.cursor()
            a, b = next(e for e in sorted(deck.edges) if connected(deck.size, deck.edges-{e}))
            proc = await asyncio.create_subprocess_exec(
                sys.executable, str(Path(__file__).resolve()), str(path), stage,
                stdin=asyncio.subprocess.PIPE)
            try:
                await asyncio.wait_for(proc.communicate(canonical([config, start, a, b]) + b'\n'), 45)
                assert proc.returncode == 79
            finally:
                if proc.returncode is None:
                    proc.kill()
                    await proc.wait()
            deck.remove(a, b)
            owner = DurableSupervisor(path, MANIFEST, config, 1)
            if stage != 'before_reply':
                assert owner.pending == [start, a, b] and owner.floor == start
                with refused(ValueError):
                    await owner.submit(start, 6, 7)
            else:
                assert owner.pending is None and owner.floor == deck.cursor()
            assert await owner.resume() == deck.cursor()
            assert await owner.submit(start, a, b) == deck.cursor()
            if stage == 'before_reply':
                assert owner.worker.starts == 0
            if stage == 'verified':
                assert owner.floor[2] == FINAL
            await owner.close()
            for route in routes(config, PROTOCOL):
                stored = verify_frame(group, await contact(group, route, 'get', None))
                assert stored.cursor() == deck.cursor() and stored.edges == deck.edges
            print('PASS: supervisor hard exit', stage, 'recovered position', deck.cursor()[1])
        owner = DurableSupervisor(path, MANIFEST, config, 1)
        with refused(ValueError):
            await owner.submit(deck.cursor(), 0, 8)
        assert owner.pending is None
        await owner.close()
        with sqlite3.connect(path) as db:
            db.execute("UPDATE journal SET checksum='invalid'")
        db.close()
        with refused(ValueError):
            DurableSupervisor(path, MANIFEST, config, 1)
        print('PASS: owner exclusion, epoch binding, invalid edit cleanup and corruption refusal')
    finally:
        if owner is not None:
            await owner.close()
        await asyncio.gather(*(n.stop() for n in nodes))


if __name__ == '__main__':
    if len(sys.argv) > 1:
        asyncio.run(interrupt(Path(sys.argv[1]), sys.argv[2]))
    else:
        with TemporaryDirectory() as folder:
            asyncio.run(scenario(Path(folder)))
