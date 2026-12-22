"""Two IPv6 TLS peers, a cold restart and an independent Node.js reconstruction."""
import asyncio
from contextlib import contextmanager
from copy import deepcopy
from datetime import datetime, timedelta, timezone
from functools import partial
import json
from pathlib import Path
import socket
import subprocess
from tempfile import TemporaryDirectory

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from orbit_generation import Deck, PROFILE, canonical, connected, digest
from peer_tls import context, pull, serve

MANIFEST = dict(world='port', seed='aurora', size=8, profile=PROFILE)
BASE = 'bcb8f297fbf137327bdfe4da06222d10e5857a827caf83ced90f5c7bc76e88f1'
FINAL = 'e5ee9e99b6dfbed8c0f6e5f482b87e6b7deb3e1b440c0e7066f71919d70d54da'


def credentials(folder, *, protocol='wrp-orbit/1', keep_server_key=False, keep_client_key=False, keep_guest_key=False, self_signed=False):
    # Disposable test CA, never serialized. Each role gets a distinct key and leaf.
    now = datetime.now(timezone.utc)
    authority = ec.generate_private_key(ec.SECP256R1())
    issuer = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, 'Orbit test CA')])
    template = (x509.CertificateBuilder().issuer_name(issuer)
                .not_valid_before(now-timedelta(minutes=1)).not_valid_after(now+timedelta(hours=1))
                .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(authority.public_key()), False))

    def issue(name, subject, key, ca=False, server=False, self_sign=False):
        base = (x509.CertificateBuilder().issuer_name(subject if self_sign else issuer)
                .not_valid_before(now-timedelta(minutes=1)).not_valid_after(now+timedelta(hours=1)))
        builder = (base.subject_name(subject).public_key(key.public_key())
                   .serial_number(x509.random_serial_number())
                   .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), False)
                   .add_extension(x509.BasicConstraints(ca, 0 if ca else None), True)
                   .add_extension(x509.KeyUsage(True, False, False, False, False, ca, ca, False, False), True))
        if self_sign:
            builder = builder.add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(key.public_key()),False)
        if not ca:
            purpose = ExtendedKeyUsageOID.SERVER_AUTH if server else ExtendedKeyUsageOID.CLIENT_AUTH
            builder = (builder.add_extension(x509.ExtendedKeyUsage([purpose]), False)
                       .add_extension(x509.SubjectAlternativeName([x509.DNSName(name)]), False))
        cert = builder.sign(key if self_sign else authority, hashes.SHA256())
        path = folder / (name + '.pem')
        path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
        return path, cert.fingerprint(hashes.SHA256()).hex()

    root, _ = issue('ca', issuer, authority, ca=True)

    def leaf(name, server=False):
        key = ec.generate_private_key(ec.SECP256R1())
        subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)])
        cert, pin = issue(name, subject, key, server=server, self_sign=self_signed)
        private = folder / (name + '.key')
        try:
            private.write_bytes(key.private_bytes(serialization.Encoding.PEM,
                                serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
            return context(cert, private, root, server=server, protocol=protocol), pin
        finally:
            if not ((server and keep_server_key) or (name == 'reader.test' and keep_client_key)
                    or (name == 'guest.test' and keep_guest_key)):
                private.unlink(missing_ok=True)

    return leaf('writer.test', True), leaf('reader.test'), leaf('guest.test')


@contextmanager
def refused(*exceptions):
    try:
        yield
    except exceptions:
        return
    raise AssertionError('expected refusal')


def independent(manifest, deck):
    path = Path(__file__).resolve().parent / 'node' / 'orbit_grid.mjs'
    page = deck.page(Deck(manifest).cursor())
    result = subprocess.check_output(['node', str(path)], input=canonical([manifest,page]), timeout=15)
    assert json.loads(result) == [deck.cursor(), digest(sorted(deck.edges))]


def check_generation():
    for size in (3, 8, 17, 32):
        config = dict(MANIFEST, size=size)
        deck = Deck(config)
        assert connected(size, deck.edges)
        assert len(deck.edges) == size**2 - 1 + size**2//4
        independent(config, deck)
    for invalid in (dict(size=True), dict(size=33), dict(profile='orbit-grid/2')):
        with refused(ValueError):
            Deck(dict(MANIFEST, **invalid))
    print('PASS: Python and Node.js agree on 4 independently generated decks')


async def scenario(folder):
    (server, writer_id), (client, reader_id), (guest, _) = credentials(folder)
    master = Deck(MANIFEST)
    replica = Deck(MANIFEST)
    initial = replica.cursor()
    assert master.base == BASE and len(master.edges) == 79
    master.remove(0, 1)
    handler = partial(serve, deck=master, allowed_reader=reader_id)
    async with await asyncio.start_server(handler, '::1', 0, family=socket.AF_INET6,
                                          ssl=server, ssl_handshake_timeout=5) as listener:
        port = listener.sockets[0].getsockname()[1]

        async def sync(deck, tls=client, pin=writer_id):
            await pull('::1', port, tls, 'writer.test', pin, deck)

        with refused(ValueError):
            await sync(replica, pin=reader_id)
        with refused(EOFError, OSError):
            await sync(replica, tls=guest)
        with refused(EOFError, OSError):
            await sync(Deck(dict(MANIFEST, world='other')))
        assert replica.cursor() == initial
        await sync(replica)
        assert replica.cursor() == master.cursor()
        first = replica.cursor()
        snapshot = folder / 'state.json'
        snapshot.write_bytes(canonical(replica.page(initial)))
        del replica
        master.remove(2, 3)
        assert master.head == FINAL
        with refused(ValueError):
            master.remove(0, 8)
        assert master.head == FINAL and len(master.edges) == 77
        rebuilt = Deck(MANIFEST)
        rebuilt.apply(json.loads(snapshot.read_bytes()))
        assert rebuilt.cursor() == first
        assert len(master.page(first)[1]) == 1
        await sync(rebuilt)
        await sync(rebuilt)
        assert rebuilt.cursor() == master.cursor() and rebuilt.edges == master.edges
        with refused(ValueError):
            rebuilt.apply(json.loads(snapshot.read_bytes()))
        assert rebuilt.head == FINAL
        print('PASS: IPv6 loopback mTLS 1.3, authorized pull, wrong peer and world refused, resume 1 edit')
        fresh = Deck(MANIFEST)
        page = master.page(initial)
        bad = deepcopy(page)
        bad[1][-1][-1] = BASE
        for invalid in (bad, [initial, page[1][:1], master.cursor()]):
            with refused(ValueError):
                fresh.apply(invalid)
            assert fresh.cursor() == initial and len(fresh.edges) == 79
        with refused(ValueError):
            master.page([BASE, 1, BASE])
        vector = Path(__file__).resolve().parents[1] / 'specs/v0.6/orbit-grid-1.json'
        reference = json.loads(vector.read_bytes())
        assert reference['manifest'] == MANIFEST and reference['page'] == page
        fresh.apply(page)
        assert digest(sorted(fresh.edges)) == reference['corridors_sha256']
        independent(MANIFEST, fresh)
        assert fresh.edges == rebuilt.edges
        print('PASS: atomic replay, 64 connected rooms, 79 -> 77 corridors, independent edited digest', FINAL)


if __name__ == '__main__':
    check_generation()
    with TemporaryDirectory() as directory:
        asyncio.run(scenario(Path(directory)))
