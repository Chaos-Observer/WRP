"""Experimental TLS 1.3 transport for one explicitly authorized WRP deck reader."""
import asyncio
from hashlib import sha256
import json
import ssl
from struct import pack, unpack

from orbit_generation import canonical

ALPN = 'wrp-orbit/1'
CERTIFIED = 'wrp-orbit-certified/1'
LIMIT = 32768
TIMEOUT = 5


def context(cert, key, ca, *, server, protocol=ALPN):
    role = ssl.PROTOCOL_TLS_SERVER if server else ssl.PROTOCOL_TLS_CLIENT
    ctx = ssl.SSLContext(role)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    ctx.maximum_version = ssl.TLSVersion.TLSv1_3
    ctx.load_verify_locations(cafile=str(ca))
    ctx.verify_mode = ssl.CERT_REQUIRED
    ctx.load_cert_chain(str(cert), str(key))
    ctx.set_alpn_protocols([protocol])
    if server:
        ctx.num_tickets = 0
    return ctx


def authorize(writer, expected, protocol):
    tls = writer.get_extra_info('ssl_object')
    if tls is None or tls.version() != 'TLSv1.3' or tls.selected_alpn_protocol() != protocol:
        raise ValueError('required TLS profile unavailable')
    cert = tls.getpeercert(binary_form=True)
    if not cert or sha256(cert).hexdigest() != expected:
        raise ValueError('unrecognized peer')


async def send(writer, obj):
    data = canonical(obj)
    if not 0 < len(data) <= LIMIT:
        raise ValueError('invalid frame length')
    writer.write(pack('!I', len(data)) + data)
    await writer.drain()


async def read(reader):
    length, = unpack('!I', await reader.readexactly(4))
    if not 0 < length <= LIMIT:
        raise ValueError('invalid frame length')
    data = await reader.readexactly(length)
    obj = json.loads(data.decode('ascii'))
    if canonical(obj) != data:
        raise ValueError('noncanonical frame')
    return obj


async def close(writer):
    writer.close()
    try:
        await asyncio.wait_for(writer.wait_closed(), TIMEOUT)
    except (OSError, asyncio.TimeoutError):
        writer.transport.abort()


async def serve(reader, writer, deck, allowed_reader):
    async def exchange():
        authorize(writer, allowed_reader, getattr(deck, "protocol", ALPN))
        cursor = await read(reader)
        await send(writer, deck.page(cursor))

    try:
        await asyncio.wait_for(exchange(), TIMEOUT)
    except (ValueError, OSError, EOFError, RecursionError, asyncio.TimeoutError):
        # No world metadata or alternate plaintext path on refusal.
        pass
    finally:
        await close(writer)


async def pull(host, port, tls, server_name, allowed_writer, deck):
    async def exchange():
        reader, writer = await asyncio.open_connection(
            host, port, ssl=tls, server_hostname=server_name, ssl_handshake_timeout=TIMEOUT)
        try:
            authorize(writer, allowed_writer, getattr(deck, "protocol", ALPN))
            await send(writer, deck.cursor())
            return await read(reader)
        finally:
            await close(writer)

    page = await asyncio.wait_for(exchange(), 2*TIMEOUT)
    deck.apply(page)
