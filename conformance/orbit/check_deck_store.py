"""Durable witness votes, certified TLS transfer, actual process loss and recovery."""
import asyncio
from functools import partial
import json
import os
from pathlib import Path
import socket
import sqlite3
import subprocess
import sys
from tempfile import TemporaryDirectory

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from check_orbit_peer import MANIFEST, FINAL, credentials, refused
from deck_store import Bookmark, Group, Replica, Witness, member
from orbit_generation import Deck, canonical
from peer_tls import serve, pull


def crash_worker(folder, phase):
    members, frame = json.loads(sys.stdin.buffer.read())
    group = Group(MANIFEST, members, 1)
    replica = Replica(folder / 'reader.db', group)

    def stop(point):
        if point == phase:
            os._exit(79)

    replica.apply(frame, progress=stop)
    raise AssertionError('cut point not reached')


def exercise(folder):
    keys = [Ed25519PrivateKey.generate() for _ in range(3)]
    members = [member(key) for key in keys]
    with refused(ValueError):
        Group(MANIFEST, [members[0], members[0], members[2]], 1)
    group = Group(MANIFEST, members, 1)
    def witness(i, provision=False):
        return Witness(folder / f'vote{i}.db', group, keys[i], provision=provision)

    a, b, c = [witness(i, True) for i in range(3)]
    deck = Deck(MANIFEST)
    origin = deck.cursor()
    deck.remove(0, 1)
    first = deck.page(origin)
    va, vb = a.vote(first), b.vote(first)
    other = Deck(MANIFEST)
    other.remove(2, 3)
    with refused(ValueError):
        witness(1).vote(other.page(origin))
    path = folder / 'reader.db'
    reader = Replica(path, group, provision=True)
    for invalid in ([va], [va, va], [va, [vb[0], '00'*64]]):
        with refused(ValueError):
            reader.apply([group.config, first, invalid])
        assert reader.cursor() == origin
    first_frame = [group.config, first, [va, vb]]
    reader.apply(first_frame)
    bookmark = Bookmark(folder / 'bookmark.db', group, provision=True)
    saved = bookmark.acknowledge(reader)
    old_image = path.read_bytes()
    deck.remove(2, 3)
    full = deck.page(origin)
    second = [group.config, deck.page(saved), [witness(1).vote(full), c.vote(full)]]
    with refused(ValueError):
        reader.apply([group.config, second[1], [va, vb]])
    assert reader.cursor() == saved
    with refused(ValueError):
        Replica(path, Group(MANIFEST, members, 2))
    print('PASS: witness restart, fork refusal, duplicate signer, stale certificate and epoch isolation')

    for phase, expected in [('written', saved), ('committed', deck.cursor())]:
        code = subprocess.run([sys.executable, str(Path(__file__).resolve()), str(folder), phase],
                              input=canonical([members, second]), timeout=15).returncode
        assert code == 79, code
        bookmark = Bookmark(folder / 'bookmark.db', group)
        assert bookmark.floor() == saved
        recovered = bookmark.reopen(path)
        assert bookmark.floor() == expected
        assert recovered.cursor() == expected
    replayed = Replica(path, group, floor=deck.cursor())
    assert replayed.snapshot().head == FINAL
    with refused(ValueError):
        replayed.apply(second)
    stale = folder / 'stale.db'
    stale.write_bytes(old_image)
    with refused(ValueError):
        Bookmark(folder / 'bookmark.db', group).reopen(stale)
    with refused(ValueError):
        bookmark.acknowledge(Replica(stale, group))
    assert bookmark.floor() == deck.cursor()
    with sqlite3.connect(stale) as db:
        db.execute("UPDATE replica SET proof='[]'")
    db.close()
    with refused(ValueError):
        Replica(stale, group)
    print('PASS: two hard exits around SQLite commit, independent floor and missing proof')
    return group, first_frame, replayed


async def transfer(folder, group, first, source):
    (server, writer_id), (client, reader_id), _ = credentials(folder, protocol=source.protocol)
    path = folder / 'fresh.db'
    dest = Replica(path, group, provision=True)
    original = Replica(folder / 'original.db', group, provision=True)
    original.apply(first)

    async def fetch(remote, server, writer_id, client, reader_id, *, attempts=1):
        handler = partial(serve, deck=remote, allowed_reader=reader_id)
        async with await asyncio.start_server(handler, '::1', 0, family=socket.AF_INET6,
                                              ssl=server, ssl_handshake_timeout=5) as listener:
            port = listener.sockets[0].getsockname()[1]
            for _ in range(attempts):
                await pull('::1', port, client, 'writer.test', writer_id, dest)

    await fetch(original, server, writer_id, client, reader_id)
    assert dest.cursor() == original.cursor()
    dest = Replica(path, group)
    (other_server, other_id), (other_client, other_reader), _ = credentials(
        folder, protocol=source.protocol)
    assert other_id != writer_id
    await fetch(source, other_server, other_id, other_client, other_reader, attempts=2)
    assert dest.cursor() == source.cursor()
    with refused(EOFError, OSError):
        await fetch(original, server, writer_id, client, reader_id)
    assert dest.snapshot().edges == source.snapshot().edges
    assert Replica(path, group).snapshot().head == FINAL
    print('PASS: recovered source, certified IPv6 mTLS delta, reconnect, durable 77 corridors')


if __name__ == '__main__':
    if len(sys.argv) == 3:
        crash_worker(Path(sys.argv[1]), sys.argv[2])
    else:
        with TemporaryDirectory() as tmp:
            folder = Path(tmp)
            asyncio.run(transfer(folder, *exercise(folder)))
