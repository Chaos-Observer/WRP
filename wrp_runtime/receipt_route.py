'''Read-only QUIC path selection for signed WRP Live snapshots.'''
import asyncio
from dataclasses import dataclass
from hashlib import sha256
from time import monotonic
from aioquic.asyncio import connect
from aioquic.quic.configuration import QuicConfiguration

ALPN = 'wrp-room/1'


@dataclass(frozen=True)
class Path:
    host: str
    port: int
    kind: str
    server_name: str
    ca: str


async def receive(path, expected, idle=3):
    config = QuicConfiguration(is_client=True, idle_timeout=idle, server_name=path.server_name, alpn_protocols=[ALPN])
    config.load_verify_locations(cafile=path.ca)
    async with connect(path.host, path.port, configuration=config) as session:
        reader, writer = await session.create_stream()
        writer.write(expected)
        writer.write_eof()
        size = int.from_bytes(await reader.readexactly(4), 'big')
        if not 0 < size <= 65536:
            raise ValueError('size')
        raw = await reader.readexactly(size)
        if sha256(raw).digest() != expected:
            raise ValueError('snapshot mismatch')
        return raw


class Routes:
    def __init__(self):
        self.cost = {}

    async def fetch(self, paths, expected, timeout=4):
        if len(expected) != 32 or not 1 <= len(paths) <= 8:
            raise ValueError('request')
        async def timed(p):
            then = monotonic()
            try:
                data = await asyncio.wait_for(receive(p, expected, timeout*.65), timeout)
            except (TimeoutError, OSError, ValueError, EOFError):
                self.cost[p] = self.cost.get(p, timeout) + timeout
                return None
            delay = monotonic()-then
            self.cost[p] = .75*self.cost.get(p,delay) + .25*delay
            return p,data

        # Use only caller-approved endpoints. A relay is contacted only after direct failure.
        for kinds in (('direct','lan'), ('relay',)):
            group = [p for p in paths if p.kind in kinds]
            results = await asyncio.gather(*(timed(p) for p in group))
            valid = [r for r in results if r]
            if valid:
                return min(valid, key=lambda r:self.cost[r[0]])
        raise ConnectionError('no verified path')
