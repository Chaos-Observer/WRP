"""Single-host fail-stop handoff. Only the supervisor holds the pending intent."""
import asyncio
import json
from pathlib import Path
import sys
from tempfile import TemporaryDirectory

from deck_archive import PROTOCOL, commit, recover, verify_frame
from deck_store import Group
from deck_vote import PROTOCOL as VOTE
from orbit_generation import canonical
from peer_tls import context


def routes(config, protocol):
    result = []
    for name, folder, vote, archive, pin in config:
        root = Path(folder)
        tls = context(root / 'reader.test.pem', root / 'reader.test.key', root / 'ca.pem',
                      server=False, protocol=protocol)
        result.append((name, (vote if protocol == VOTE else archive, tls, pin)))
    return result


class Supervisor:
    """One serialized writer, one bounded restart per call, no lease-based takeover."""
    def __init__(self, manifest, config, epoch, floor, *, worker=None):
        self.group = Group(manifest, [row[0] for row in config], epoch)
        self.startup = canonical([manifest, config, epoch])
        self.floor = floor
        self.worker = worker or [sys.executable, str(Path(__file__).resolve())]
        self.proc = None
        self.lock = asyncio.Lock()
        self.pending = None
        self.starts = 0
        self.closed = False

    async def _start(self):
        if self.proc is not None:
            raise RuntimeError('previous writer not reaped')
        self.proc = await asyncio.create_subprocess_exec(
            *self.worker, stdin=asyncio.subprocess.PIPE, stdout=asyncio.subprocess.PIPE)
        self.starts += 1
        self.proc.stdin.write(self.startup + b'\n')
        await self.proc.stdin.drain()

    async def _stop(self, *, graceful=False):
        proc = self.proc
        if proc is None:
            return
        if graceful:
            proc.stdin.close()
            try:
                await asyncio.wait_for(proc.wait(), 3)
            except asyncio.TimeoutError:
                pass
        if proc.returncode is None:
            try:
                proc.kill()
            except ProcessLookupError:
                pass
        await proc.wait()
        proc.stdin.close()
        self.proc = None

    async def close(self):
        async with self.lock:
            self.closed = True
            await self._stop(graceful=True)

    async def _round(self, request):
        if self.proc is None:
            await self._start()
        self.proc.stdin.write(request + b'\n')
        await self.proc.stdin.drain()
        line = await self.proc.stdout.readline()
        if not line:
            raise EOFError('coordinator exited')
        return json.loads(line)

    async def submit(self, expected, a, b):
        async with self.lock:
            if self.closed:
                raise RuntimeError('closed supervisor')
            request = canonical([expected, a, b])
            if self.pending is not None and request != self.pending:
                raise ValueError('resolve pending edit first')
            if canonical(expected) != canonical(self.floor):
                raise ValueError('stale local cursor')
            if (type(a) is not int or type(b) is not int
                    or not 0 <= a < b < self.group.manifest['size']**2):
                raise ValueError('invalid corridor')
            self.pending = request
            for attempt in range(2):
                try:
                    reply = await asyncio.wait_for(self._round(request), 50)
                except (EOFError, OSError, asyncio.TimeoutError):
                    await self._stop()
                    if attempt:
                        raise RuntimeError('coordinator unavailable, edit still pending')
                    continue
                except BaseException:
                    await self._stop()
                    raise
                if reply == ['unavailable']:
                    raise RuntimeError('quorum unavailable, retry this edit')
                if reply == ['invalid']:
                    self.pending = None
                    raise ValueError('illegal corridor removal')
                if reply == ['conflict']:
                    raise RuntimeError('trusted history differs from pending edit')
                # Independently verify the proof, starting position and sole requested edit.
                deck = verify_frame(self.group, reply)
                edits = deck.page(expected)[1]
                if len(edits) != 1 or edits[0][1:3] != [a, b]:
                    raise ValueError('unexpected committed edit')
                self.floor, self.pending = deck.cursor(), None
                return self.floor


async def execute(replica, group, config, expected, a, b, progress):
    deck = replica.snapshot()
    edits = deck.page(expected)[1]
    if edits:
        if len(edits) != 1 or edits[0][1:3] != [a, b]:
            return ['conflict']
        # A recovered tip has already been verified and repaired to a majority.
        return replica.page(group.origin)
    try:
        deck.remove(a, b)
    except ValueError:
        return ['invalid']
    full = deck.page(group.origin)
    await commit(replica, routes(config, VOTE), routes(config, PROTOCOL), full, progress=progress)
    return replica.page(group.origin)


async def worker(directory, progress=lambda stage, seq: None):
    manifest, config, epoch = json.loads(sys.stdin.buffer.readline())
    group = Group(manifest, [row[0] for row in config], epoch)
    replica = None
    for index, line in enumerate(sys.stdin.buffer):
        expected, a, b = json.loads(line)
        try:
            if replica is None:
                replica = await recover(group, routes(config, PROTOCOL),
                                        directory / f'replica-{index}.db', floor=expected)
            response = await execute(replica, group, config, expected, a, b, progress)
        except (ValueError, OSError, EOFError, asyncio.TimeoutError):
            replica = None
            response = ['unavailable']
        print(canonical(response).decode('ascii'), flush=True)


if __name__ == '__main__':
    with TemporaryDirectory() as folder:
        asyncio.run(worker(Path(folder)))
