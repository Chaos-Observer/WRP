"""Certified history replication and recovery for bounded orbit decks."""
import asyncio
import sqlite3

from deck_store import Replica
from orbit_generation import Deck
from peer_tls import TIMEOUT, authorize, close, read, send

PROTOCOL = 'wrp-orbit-archive/1'


def verify_frame(group, frame):
    if type(frame) is not list or len(frame) != 3 or frame[0] != group.config:
        raise ValueError('wrong archive configuration')
    deck = Deck(group.manifest)
    deck.apply(frame[1])
    if deck.log or frame[2] != []:
        group.verify(deck.cursor(), frame[2])
    return deck


def install(replica, frame):
    """Check the complete candidate and only append its verified suffix."""
    deck = verify_frame(replica.group, frame)
    start = replica.cursor()
    return replica.apply([frame[0], deck.page(start), frame[2]])


async def serve_archive(reader, writer, witness, archive, pin):
    async def exchange():
        authorize(writer, pin, PROTOCOL)
        request = await read(reader)
        if (type(request) is not list or len(request) != 4
                or request[:2] != [witness.group.config, witness.name]):
            raise ValueError('archive recipient')
        action, frame = request[2:]
        if action == 'get' and frame is None:
            result = archive.page(witness.group.origin)
        elif action == 'put':
            result = install(archive, frame)
        else:
            raise ValueError('archive action')
        await send(writer, [witness.name, action, result])

    try:
        await asyncio.wait_for(exchange(), TIMEOUT)
    except (ValueError, OSError, EOFError, RecursionError, sqlite3.Error, asyncio.TimeoutError):
        pass
    finally:
        await close(writer)


async def contact(group, route, action, frame):
    name, (port, tls, pin) = route
    if name not in group.keys:
        raise ValueError('unknown archive')

    async def exchange():
        reader, writer = await asyncio.open_connection(
            '::1', port, ssl=tls, server_hostname='writer.test', ssl_handshake_timeout=TIMEOUT)
        try:
            authorize(writer, pin, PROTOCOL)
            await send(writer, [group.config, name, action, frame])
            response = await read(reader)
            if type(response) is not list or len(response) != 3 or response[:2] != [name, action]:
                raise ValueError('wrong archive reply')
            return response[2]
        finally:
            await close(writer)
    return await asyncio.wait_for(exchange(), 2*TIMEOUT)


async def quorum(group, routes, action, frame=None):
    expected = verify_frame(group, frame).cursor() if action == 'put' else None

    async def attempt(route):
        try:
            reply = await contact(group, route, action, frame)
            if action == 'get':
                verify_frame(group, reply)
            elif reply != expected:
                raise ValueError('wrong stored cursor')
            return route[0], reply
        except (ValueError, OSError, EOFError, RecursionError, asyncio.TimeoutError):
            return None

    answers = await asyncio.gather(*(attempt(route) for route in routes))
    unique = dict(answer for answer in answers if answer is not None)
    if len(unique) < 2:
        raise ValueError('archive quorum unavailable')
    return unique


async def commit(replica, voters, archives, page, *, progress=lambda phase, seq: None):
    """Acknowledge only after two distinct archives confirm the certified cursor."""
    from deck_vote import collect
    group = replica.group
    deck = Deck(group.manifest)
    deck.apply(page)
    start = replica.cursor()
    delta = deck.page(start)
    if not delta[1]:
        raise ValueError('new edit required')
    proof = await collect(group, voters, page)
    progress('voted', len(deck.log))
    await quorum(group, archives, 'put', [group.config, page, proof])
    progress('stored', len(deck.log))
    return replica.apply([group.config, delta, proof])


async def recover(group, routes, path, *, floor):
    """Require two sources and repair a majority before exposing the new replica."""
    candidates = await quorum(group, routes, 'get')
    latest = max(candidates.values(), key=lambda frame: len(frame[1][1]))
    deck = verify_frame(group, latest)
    deck.page(floor)
    for candidate in candidates.values():
        deck.page(candidate[1][2])
    await quorum(group, routes, 'put', latest)
    replica = Replica(path, group, provision=True)
    install(replica, latest)
    return replica
