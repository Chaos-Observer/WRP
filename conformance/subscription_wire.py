"""F2-R1 resumable F2 reader. Only verified W1 certificates advance the cache."""
import asyncio

from continuity_wire import send, receive
from core_wire import cbor, decode
from ingress_wire import replay
from peer_tls import authorize, close, TIMEOUT
from witness_wire import array
from wrp.subscription import Subscription
from wrp.witness import head, require, term_number

ALPN = 'wrp-f2-subscription/1'


class Feed:
    def __init__(self, plan, group):
        replay(plan, group, [])
        self.plan, self.group = plan, group

    def verify(self, raw):
        term, history, proof = array(decode(raw), 3)
        self.group.certificate(term, history, proof)
        replay(self.plan, self.group, history)
        return term, history

    def open(self, path, *, create=False):
        return Subscription(path, self.group.config, self.verify, create=create)

    def cursor(self, raw):
        term, history = self.verify(raw) if raw != b'' else (0, [])
        config = self.group.config
        return cbor([ALPN, config, term, len(history), head(config, history)])

    def page(self, request, certified):
        version, config, term, n, root = array(decode(request), 5)
        require(version == ALPN and config == self.group.config, 'profile')
        require(type(term) is int and (term_number(term) or term == 0)
                and type(n) is int and 0 <= n <= 128 and (term or not n), 'position')
        latest, history = self.verify(certified)
        require(term <= latest and n <= len(history), 'source behind')
        require(head(config, history[:n]) == root, 'history changed')
        proof = decode(certified)[2]
        return cbor([request, latest, history[n:], proof])

    def apply(self, store, raw):
        request, term, suffix, proof = array(decode(raw), 4)
        saved = store.read()
        require(request == self.cursor(saved), 'base changed')
        require(type(suffix) is list, 'suffix')
        history = decode(saved)[1] if saved else []
        # Check the proof over the reconstructed full history, never over the suffix alone.
        candidate = cbor([term, history + suffix, proof])
        self.verify(candidate)
        return store.advance(candidate)


async def serve(reader, writer, feed, current, reader_pin):
    async def exchange():
        authorize(writer, reader_pin, ALPN)
        request = await receive(reader, 256)
        await send(writer, feed.page(request, current()))

    try:
        await asyncio.wait_for(exchange(), TIMEOUT)
    except (ValueError, EOFError, OSError, asyncio.TimeoutError):
        pass
    finally:
        await close(writer)


async def pull(host, port, tls, server_name, writer_pin, feed, store):
    async def exchange():
        reader, writer = await asyncio.open_connection(
            host, port, ssl=tls, server_hostname=server_name, ssl_handshake_timeout=TIMEOUT)
        try:
            authorize(writer, writer_pin, ALPN)
            request = feed.cursor(store.read())
            await send(writer, request)
            raw = await receive(reader)
            return feed.apply(store, raw)
        finally:
            await close(writer)

    return await asyncio.wait_for(exchange(), 2*TIMEOUT)
