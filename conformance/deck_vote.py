"""Bounded, one-proposal TLS exchange for the fixed orbit checkpoint group."""
import asyncio
import json
import os
from pathlib import Path
import socket
import sys

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from deck_store import Group, Witness, member, Replica
from deck_archive import serve_archive, PROTOCOL as ARCHIVE
from peer_tls import TIMEOUT, authorize, close, context, read, send

PROTOCOL = 'wrp-orbit-vote/1'


async def handle(reader, writer, witness, pin, after_commit):
    async def exchange():
        authorize(writer, pin, PROTOCOL)
        request = await read(reader)
        if (type(request) is not list or len(request) != 3
                or request[:2] != [witness.group.config, witness.name]):
            raise ValueError('unexpected group or recipient')
        try:
            signature = witness.vote(request[2])
        except ValueError:
            await send(writer, ['refused'])
            return
        after_commit()
        await send(writer, ['vote', signature])

    try:
        await asyncio.wait_for(exchange(), TIMEOUT)
    except (OSError, EOFError, ValueError, RecursionError, asyncio.TimeoutError):
        pass
    finally:
        await close(writer)


async def request(endpoint, config, name, page):
    port, tls, pin = endpoint

    async def exchange():
        reader, writer = await asyncio.open_connection(
            '::1', port, ssl=tls, server_hostname='writer.test', ssl_handshake_timeout=TIMEOUT)
        try:
            authorize(writer, pin, PROTOCOL)
            await send(writer, [config, name, page])
            reply = await read(reader)
            if reply == ['refused']:
                return None
            if (type(reply) is not list or len(reply) != 2 or reply[0] != 'vote'
                    or type(reply[1]) is not list or len(reply[1]) != 2 or reply[1][0] != name):
                raise ValueError('unexpected reply')
            return reply[1]
        finally:
            await close(writer)

    return await asyncio.wait_for(exchange(), 2*TIMEOUT)


async def collect(group, routes, page):
    """Only return a quorum after verifying the signatures against this exact tip."""
    async def one(name, endpoint):
        try:
            return await request(endpoint, group.config, name, page)
        except (OSError, EOFError, ValueError, RecursionError, asyncio.TimeoutError):
            return None

    pending = [asyncio.create_task(one(name, endpoint)) for name, endpoint in routes]
    votes = {}
    try:
        for result in asyncio.as_completed(pending):
            vote = await result
            if vote is None:
                continue
            try:
                group.verify_vote(page[2], vote)
            except ValueError:
                continue
            votes[vote[0]] = vote
            if len(votes) == 2:
                proof = list(votes.values())
                group.verify(page[2], proof)
                return proof
        raise ValueError('no quorum')
    finally:
        for task in pending:
            task.cancel()
        await asyncio.gather(*pending, return_exceptions=True)


def local_key(path, provision):
    if provision:
        key = Ed25519PrivateKey.generate()
        with path.open('xb') as stream:
            stream.write(key.private_bytes(serialization.Encoding.Raw,
                                           serialization.PrivateFormat.Raw,
                                           serialization.NoEncryption()))
            stream.flush()
            os.fsync(stream.fileno())
        return key
    return Ed25519PrivateKey.from_private_bytes(path.read_bytes())


async def main(folder, provision, cut):
    key = local_key(folder / 'vote.key', provision)
    print(member(key), flush=True)
    manifest, members, epoch, client_pin = json.loads(sys.stdin.readline())
    group = Group(manifest, members, epoch)
    witness = Witness(folder / 'votes.db', group, key, provision=provision)
    witness.check_identity()
    tls = context(folder / 'writer.test.pem', folder / 'writer.test.key', folder / 'ca.pem',
                  server=True, protocol=PROTOCOL)

    archive = Replica(folder / 'archive.db', group, provision=provision)
    archive_tls = context(folder / 'writer.test.pem', folder / 'writer.test.key', folder / 'ca.pem',
                          server=True, protocol=ARCHIVE)

    async def serve_history(reader, writer):
        await serve_archive(reader, writer, witness, archive, client_pin)

    def committed():
        if cut:
            os._exit(79)

    async def serve(reader, writer):
        await handle(reader, writer, witness, client_pin, committed)

    async with await asyncio.start_server(serve, '::1', 0, family=socket.AF_INET6,
                                          ssl=tls, ssl_handshake_timeout=TIMEOUT) as server:
        async with await asyncio.start_server(serve_history, '::1', 0, family=socket.AF_INET6,
                                              ssl=archive_tls, ssl_handshake_timeout=TIMEOUT) as history:
            print(server.sockets[0].getsockname()[1], history.sockets[0].getsockname()[1], flush=True)
            await asyncio.to_thread(sys.stdin.readline)


if __name__ == '__main__':
    asyncio.run(main(Path(sys.argv[1]), sys.argv[2] == 'new', sys.argv[3] == 'cut'))
