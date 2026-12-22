"""Two independent coordinators, three TLS members, no assigned ballots."""
import asyncio
import json
from pathlib import Path
import sys
from tempfile import TemporaryDirectory

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from check_deck_handoff import Archive
from check_orbit_peer import MANIFEST, FINAL
from deck_handoff import rpc, verify_result
from deck_store import Group
from orbit_generation import canonical


class Runner:
    def __init__(self, root, slot, nodes, group):
        self.root, self.slot, self.group = root, slot, group
        self.proc = None
        self.addresses = []
        role = ('reader.test', 'guest.test')[slot]
        for node in nodes:
            base = root / node.name
            base.mkdir(parents=True, mode=0o700)
            for source, target in [('ca.pem', 'ca.pem'), (role+'.pem', 'client.pem'),
                                   (role+'.key', 'client.key')]:
                (base/target).write_bytes((node.folder/source).read_bytes())
            self.addresses.append([node.name, '::1', node.port, node.pin])

    async def start(self):
        self.proc = await asyncio.create_subprocess_exec(
            sys.executable, str(Path(__file__).resolve().parents[1] / 'deck_election.py'),
            str(self.root), str(self.slot), stdin=asyncio.subprocess.PIPE,
            stdout=asyncio.subprocess.PIPE)
        startup = [MANIFEST, sorted(self.group.keys), 1, self.addresses]
        self.proc.stdin.write(canonical(startup) + b'\n')
        await self.proc.stdin.drain()

    async def call(self, *args):
        self.proc.stdin.write(canonical(list(args)) + b'\n')
        await self.proc.stdin.drain()
        line = await asyncio.wait_for(self.proc.stdout.readline(), 15)
        assert line, 'coordinator exited'
        return json.loads(line)

    async def wait_role(self, role):
        async def wait():
            while True:
                state = await self.call('status')
                if state[0] == role:
                    return state
                await asyncio.sleep(0.08)
        return await asyncio.wait_for(wait(), 20)

    async def stop(self, crash=False):
        if self.proc is None or self.proc.returncode is not None:
            return
        if crash:
            self.proc.kill()
        self.proc.stdin.close()
        try:
            await asyncio.wait_for(self.proc.wait(), 6)
        except asyncio.TimeoutError:
            self.proc.kill()
            await self.proc.wait()
            raise


async def run(root):
    nodes = [Archive(root / n) for n in 'ABC']
    runners = []
    try:
        for node in nodes:
            await node.start()
        group = Group(MANIFEST, [n.name for n in nodes], 1)
        for node in nodes:
            await node.configure(group)
        first, second = runners = [Runner(root / str(i), i, nodes, group) for i in (0,1)]
        await first.start()
        _, term, origin = await first.wait_role('active')
        assert origin == group.origin
        answer = await first.call('remove', origin, 0, 1)
        saved = verify_result(group, answer[1], term).cursor()
        await second.start()
        assert await second.call('remove', saved, 2, 3) == ['standby']
        await asyncio.sleep(2.5)
        assert await first.call('status') == ['active', term, saved]
        assert await second.call('status') == ['standby']
        await first.stop(crash=True)
        _, next_term, restored = await second.wait_role('active')
        assert next_term > term and restored == saved
        # A stale request from the original slot must fail at the members themselves.
        for node in nodes:
            assert await rpc(node.route(0), group.config, term, 'prepare', None) == ['stale', next_term]
        answer = await second.call('remove', restored, 2, 3)
        final = verify_result(group, answer[1], next_term)
        assert final.head == FINAL and len(final.edges) == 77
        print('PASS: healthy leader stable, crash detected, automatic term', term, '->', next_term)
        await first.start()
        await asyncio.sleep(2.5)
        assert await first.call('status') == ['standby']
        await second.stop(crash=True)
        _, recovered, cursor = await first.wait_role('active')
        assert recovered > next_term and cursor == final.cursor()
        await nodes[0].stop()
        await nodes[1].stop()
        assert await first.wait_role('standby') == ['standby']
        assert await first.call('remove', cursor, 0, 8) == ['standby']
        print('PASS: original slot rejoined as standby, re-elected at', recovered,
              'with 77 corridors, minority stopped')
    finally:
        await asyncio.gather(*(runner.stop() for runner in runners))
        await asyncio.gather(*(node.stop() for node in nodes))


if __name__ == '__main__':
    with TemporaryDirectory() as directory:
        asyncio.run(run(Path(directory)))
