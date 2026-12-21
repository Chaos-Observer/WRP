"""Local operator for the fixed three-member IPv6 orbit experiment."""
import asyncio
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
import sqlite3
import sys

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from deck_handoff import Acceptor, verify_result
from deck_store import Group, member
from deck_vote import local_key
from orbit_generation import Deck, canonical, PROFILE, WORKSHOP, LIFECYCLE

HERE = Path(__file__).resolve().parent
FORMAT = 'wrp-local-orbit/1'


def write_new(path, data):
    with path.open('xb') as stream:
        stream.write(data)


def credentials(folder, coordinators, name):
    # The local CA exists only during initialization. Each member has a separate trust root.
    root = ec.generate_private_key(ec.SECP256R1())
    issuer = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, 'WRP local ' + name[:12])])
    now = datetime.now(timezone.utc)
    pem = serialization.Encoding.PEM
    template = (x509.CertificateBuilder().issuer_name(issuer)
                .not_valid_before(now-timedelta(minutes=1)).not_valid_after(now+timedelta(days=365))
                .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(root.public_key()), False))

    def issue(target, label, dns, *, ca=False, server=False):
        key = root if ca else ec.generate_private_key(ec.SECP256R1())
        subject = issuer if ca else x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, dns)])
        builder = (template.subject_name(subject).public_key(key.public_key())
                   .serial_number(x509.random_serial_number())
                   .add_extension(x509.BasicConstraints(ca, 0 if ca else None), True)
                   .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), False)
                   .add_extension(x509.KeyUsage(True, False, False, False, False, ca, ca, False, False), True))
        if not ca:
            purpose = ExtendedKeyUsageOID.SERVER_AUTH if server else ExtendedKeyUsageOID.CLIENT_AUTH
            builder = (builder.add_extension(x509.ExtendedKeyUsage([purpose]), False)
                       .add_extension(x509.SubjectAlternativeName([x509.DNSName(dns)]), False))
            write_new(target/(label+'.key'), key.private_bytes(
                pem, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
        cert = builder.sign(root, hashes.SHA256())
        write_new(target/(label+'.pem'), cert.public_bytes(pem))
        return cert.fingerprint(hashes.SHA256()).hex()

    issue(folder, 'ca', '', ca=True)
    pin = issue(folder, 'writer.test', 'writer.test', server=True)
    owners = []
    for slot, base in enumerate(coordinators):
        target = base/name
        target.mkdir(mode=0o700)
        write_new(target/'ca.pem', (folder/'ca.pem').read_bytes())
        owners.append(issue(target, 'client', 'candidate-' + str(slot) + '.test'))
    return dict(name=name, pin=pin, owners=owners)


def create(root, world, seed, size, *, workshop=False, lifecycle=False):
    manifest = dict(profile=LIFECYCLE if lifecycle else WORKSHOP if workshop else PROFILE, world=world, seed=seed, size=size)
    deck = Deck(manifest)
    root.mkdir(mode=0o700, parents=True, exist_ok=False)
    slots = [root/f'candidate-{i}' for i in range(2)]
    members = [root/f'member-{i}' for i in range(3)]
    for path in slots + members:
        path.mkdir(mode=0o700)
    keys = [local_key(path/'member.key', True) for path in members]
    names = [member(key) for key in keys]
    group = Group(manifest, names, 1)
    peers = []
    for path, key, name in zip(members, keys, names):
        peer = credentials(path, slots, name)
        Acceptor(path/'accept.db', group, key, peer['owners'], True)
        peers.append(peer)
    write_new(root/'orbit.json', canonical(dict(format=FORMAT, manifest=manifest, peers=peers)))
    return dict(world=world, rooms=size*size, corridors=len(deck.edges), cursor=deck.cursor())


@contextmanager
def exclusive(root):
    if not (root/'orbit.json').is_file():
        raise ValueError('missing orbit.json, initialize a new directory first')
    db = sqlite3.connect(root/'operator.db', timeout=0, isolation_level=None)
    try:
        db.execute('BEGIN IMMEDIATE')
        yield
    finally:
        db.close()


class Child:
    def __init__(self, proc):
        self.proc = proc

    @classmethod
    async def launch(cls, module, folder, mode):
        proc = await asyncio.create_subprocess_exec(
            sys.executable, '-B', str(HERE/module), str(folder), str(mode),
            stdin=asyncio.subprocess.PIPE, stdout=asyncio.subprocess.PIPE)
        return cls(proc)

    async def write(self, data):
        self.proc.stdin.write(canonical(data) + b'\n')
        await self.proc.stdin.drain()

    async def read(self):
        line = await asyncio.wait_for(self.proc.stdout.readline(), 20)
        if not line:
            raise RuntimeError('child exited, check configuration and member files')
        return line.strip()

    async def call(self, data):
        await self.write(data)
        return json.loads(await self.read())

    async def close(self):
        self.proc.stdin.close()
        try:
            await asyncio.wait_for(self.proc.wait(), 6)
        except asyncio.TimeoutError:
            self.proc.kill()
            await self.proc.wait()


class Cluster:
    def __init__(self, root):
        config = json.loads((root/'orbit.json').read_bytes())
        if config['format'] != FORMAT or len(config['peers']) != 3:
            raise ValueError('unsupported cluster')
        self.root = root
        self.peers = config['peers']
        self.names = [p['name'] for p in self.peers]
        self.group = Group(config['manifest'], self.names, 1)
        self.members, self.writers, self.addresses = [], {}, []
        self.ready = False

    async def start(self):
        for i, peer in enumerate(self.peers):
            child = await Child.launch('deck_handoff.py', self.root/f'member-{i}', 'reopen')
            self.members.append(child)
            if (await child.read()).decode('ascii') != peer['name']:
                raise ValueError('member key mismatch')
            await child.write([self.group.manifest, self.names, 1, peer['owners']])
            self.addresses.append([peer['name'], '::1', int(await child.read()), peer['pin']])
        await self.start_writer(0)
        await self.active()
        await self.start_writer(1)
        self.ready = True

    async def start_writer(self, slot):
        child = await Child.launch('deck_election.py', self.root/f'candidate-{slot}', slot)
        self.writers[slot] = child
        await child.write([self.group.manifest, self.names, 1, self.addresses])

    async def active(self):
        async def find():
            while True:
                for slot, proc in list(self.writers.items()):
                    try:
                        if proc.proc.returncode is not None:
                            raise RuntimeError('coordinator exited')
                        state = await proc.call(['status'])
                    except (BrokenPipeError, ConnectionResetError, RuntimeError):
                        await proc.close()
                        del self.writers[slot]
                        if not self.writers:
                            raise RuntimeError('no live coordinator, restart the local cluster')
                        continue
                    if state[0] == 'active':
                        for missing in {0, 1}.difference(self.writers):
                            if len(self.addresses) == 3 and self.ready:
                                await self.start_writer(missing)
                        return slot, state[1], state[2]
                await asyncio.sleep(0.1)
        return await asyncio.wait_for(find(), 24)

    async def workshop(self, slot, term, cursor, words):
        if self.group.manifest['profile'] not in (WORKSHOP, LIFECYCLE):
            raise ValueError('requires a new directory initialized with --workshop')
        reply = await self.writers[slot].call(['snapshot'])
        if reply[0] != 'result':
            raise ValueError('snapshot unavailable')
        deck = verify_result(self.group, reply[1], term)
        if deck.cursor() != cursor:
            raise ValueError('snapshot changed, retry')
        if words == ['inventory']:
            return dict(cursor=cursor, **deck.inventory())
        action = words[0]
        versioned = deck.profile == LIFECYCLE and action in ('install', 'uninstall', 'recycle')
        if action in ('uninstall', 'recycle') and not versioned:
            raise ValueError('requires a new directory initialized with --lifecycle')
        spatial = action in ('install', 'uninstall')
        if action == 'inventory' or len(words) != 2 + int(spatial) + int(versioned):
            raise ValueError('expected PANEL plus ROOM for placement and VERSION for lifecycle changes')
        panel, room = words[1], int(words[2]) if spatial else '-'
        if versioned:
            room = [room, int(words[-1])]
        for row in deck.log:
            if len(row) == 5 and row[1:3] == [action, panel]:
                if versioned and row[3][1] != room[1]:
                    continue
                if row[3] != room:
                    raise ValueError('conflicting room for this panel revision')
                return dict(cursor=cursor, position=row[0], duplicate=True, **deck.inventory())
        deck.production(action, panel, room)
        reply = await self.writers[slot].call(['production', cursor, action, panel, room])
        if reply[0] != 'result':
            raise ValueError('production not confirmed, check history before retrying')
        confirmed = verify_result(self.group, reply[1], term)
        if confirmed.cursor() != deck.cursor():
            raise ValueError('unexpected production result')
        return dict(cursor=deck.cursor(), position=deck.cursor()[1], duplicate=False,
                    **confirmed.inventory())

    async def command(self, words):
        slot, term, cursor = await self.active()
        if words[0] in ('craft', 'finish', 'install', 'uninstall', 'recycle', 'inventory'):
            return await self.workshop(slot, term, cursor, words)
        if words == ['switch']:
            await self.writers[slot].close()
            del self.writers[slot]
            next_slot, next_term, next_cursor = await self.active()
            if next_term <= term or next_cursor != cursor:
                raise RuntimeError('unexpected history during coordinator switch')
            slot, term = next_slot, next_term
        elif words == ['status']:
            pass
        elif words == ['history'] or words == ['map'] or words[0] == 'remove':
            if words[0] == 'remove':
                if len(words) != 4:
                    raise ValueError('remove START_POSITION A B')
                pos, a, b = map(int, words[1:])
                if pos != cursor[1]:
                    raise ValueError('stale position, read status and history')
                reply = await self.writers[slot].call(['remove', cursor, a, b])
            else:
                reply = await self.writers[slot].call(['snapshot'])
            if reply[0] != 'result':
                raise ValueError('edit refused or writer unavailable')
            deck = verify_result(self.group, reply[1], term)
            change = deck.page(cursor)[1]
            if words[0] == 'remove':
                if len(change) != 1 or change[0][1:3] != [a, b]:
                    raise ValueError('unexpected edit')
            elif change:
                raise ValueError('snapshot changed, retry')
            cursor = deck.cursor()
            if words == ['history']:
                return dict(cursor=cursor, edits=deck.log)
            if words == ['map']:
                result = dict(cursor=cursor, size=deck.size, corridors=sorted(deck.edges))
                if deck.profile in (WORKSHOP, LIFECYCLE):
                    result['installed'] = deck.inventory()['installed']
                return result
        else:
            raise ValueError('expected status, history, map, remove POSITION A B, switch or quit')
        return dict(world=self.group.manifest['world'], slot=slot, term=term, cursor=cursor)

    async def close(self):
        await asyncio.gather(*(child.close() for child in self.writers.values()))
        await asyncio.gather(*(child.close() for child in self.members))
