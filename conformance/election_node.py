"""Fixed three-member crash-only lab. Signed peer RPC, local stdio controls.

All durable protocol state is accessed by a single event loop. This is a bounded
test program, not a public listener. Only public craft fixtures may be sent.
"""
import asyncio
from contextlib import closing, AsyncExitStack
from hashlib import sha256
import json
import os
from pathlib import Path
import random
import socket
import sys
import time

from cryptography.exceptions import InvalidSignature
from check_craft import audit
from check_replicas import python_step, view
from craft_domain import initialize
from history_sync import History, RestartGuard, checkpoint, restore, MAX_ENTRY
from peer_recovery import Replica, canonical, identity
from ssh_quorum import encode, decode, LIMIT
from ipv6_transport import endpoint, tcp6
from path_policy import Preference, family, nearby, routes

BARRIER = canonical({'kind': 'barrier'})
DELIVERY = 'WRP-lab-panel-delivery-1'
BEAT = 0.18
RPC_TIMEOUT = 0.48
MEMBERS = 'ABC'


class LostMajority(Exception):
    pass


class Node(Replica):
    def __init__(self, path, name, members, addresses, extra=None):
        self.paths = routes(addresses, extra, addresses[name][0]=='::1')
        self.preferences = {n:Preference() for n in members if n!=name}
        super().__init__(path, name, members)
        self.addresses = addresses
        self.db.executescript("""
          CREATE TABLE IF NOT EXISTS domain_term(id INTEGER PRIMARY KEY CHECK(id=1), floor INTEGER);
          INSERT OR IGNORE INTO domain_term VALUES(1,0);
        """)
        self.term = self.db.execute('SELECT floor FROM domain_term').fetchone()[0]
        self.role = 'follower'
        self.blocked = set()
        self.deadline = 0
        self.reset_timer()
        self.execution = asyncio.Lock()
        self.projection_path = path/'projection.db'
        self.acked = {}
        self.chain = History(self.config)
        try:
            self.guard = RestartGuard(path, self.config, self.name)
            self.rebuild()
        except Exception:
            self.close()
            raise

    def close(self):
        if hasattr(self, 'guard'):
            self.guard.close()
        super().close()

    def rebuild(self):
        # The signed history, never the derived inventory, survives restart.
        for suffix in ('', '-wal', '-shm'):
            Path(str(self.projection_path)+suffix).unlink(missing_ok=True)
        initialize(self.projection_path)
        self.log = self.history()
        for packet in self.log:
            self.chain.extend(packet)
        self.guard.check(self.term, self.chain, self.db)
        self.guard.record(self.term, self.chain.cursor())
        self.last = None
        self.restored = restore(self)
        for packet in self.log[self.restored:]:
            self.project(packet)
        audit(self.projection_path)

    def project(self, packet):
        if packet[2] != BARRIER:
            self.last = python_step(self.projection_path, json.loads(packet[2]))

    def install(self, segment):
        packets = self.chain.validate(segment, self.verify)
        if not packets:
            return
        # A page has already been checked in full against the local prefix.
        # Commit all new certificates together, never a partial page.
        with self.db:
            self.db.execute('BEGIN IMMEDIATE')
            self.db.executemany('INSERT INTO decisions(slot,packet) VALUES(?,?)',
                                [(p[0],encode(p)) for p in packets])
        for packet in packets:
            self.chain.extend(packet)
            self.log.append(packet)
        self.guard.record(self.term,self.chain.cursor())
        for packet in packets:
            self.project(packet)
        if (len(self.log)-len(packets))//32 < len(self.log)//32:
            checkpoint(self)

    def reset_timer(self):
        self.deadline = time.monotonic() + random.uniform(1.05, 1.95)

    def advance(self, term):
        if term > self.term:
            self.db.execute('UPDATE domain_term SET floor=? WHERE id=1', (term,))
            self.term = term
            self.guard.record(term,self.chain.cursor())
            self.role = 'follower'

    def report(self):
        # This lab only accepts the immediate successor of its certified prefix.
        accepted = self.db.execute('SELECT slot,ballot,entry FROM votes WHERE slot>? AND ballot>0 ORDER BY slot LIMIT 2',
                                   (len(self.log),)).fetchall()
        if accepted and (len(accepted)!=1 or accepted[0][0]!=len(self.log)+1):
            raise ValueError('unexpected pending vote range')
        return [self.name,self.chain.cursor(),accepted]

    def respond(self, sender, req):
        kind, term, data = req
        if term < self.term or MEMBERS[term % 3] != sender:
            return [self.term, 'stale', None]
        if kind == 'prepare':
            self.advance(term)
            self.reset_timer()
            return [term, 'ok', self.report()]
        # A returning follower may have missed the election. A sync carries
        # certified history and can advance its promise without voting.
        if term != self.term:
            if kind != 'sync':
                return [self.term, 'prepare-first', None]
            self.advance(term)
        self.reset_timer()
        if kind == 'fetch':
            if not self.chain.matches(data):
                return [term,'fork',None]
            return [term,'ok',self.chain.segment(self.log,data[0])]
        if kind == 'sync':
            if not self.chain.matches(data[0]):
                return [term,'gap',self.chain.cursor()]
            self.install(data)
            return [term, 'ok', self.chain.cursor()]
        if kind != 'accept':
            raise ValueError('unknown request')
        base, slot, entry = data
        if slot != len(self.log)+1 or base != self.chain.cursor():
            return [term, 'gap', self.chain.cursor()]
        if len(encode(entry))>MAX_ENTRY:
            return [term,'over-limit',None]
        self.vote('prepare', slot, term)
        signed = self.vote('accept', slot, term, entry)
        if not isinstance(signed, list) or signed[0] != self.name:
            return [term, 'conflict', None]
        self.guard.record(self.term,self.chain.cursor(),[slot,term,entry])
        return [term, 'ok', signed]

    def envelope(self, dest, nonce, body, label):
        msg = [label, self.config, self.name, dest, nonce, body]
        raw=encode([msg, self.key.sign(encode(msg))])
        if len(raw)>LIMIT:
            raise ValueError('peer frame too large')
        return raw

    def authenticate(self, raw, label):
        msg, sig = decode(raw)
        kind, config, sender, dest, nonce, body = msg
        if (kind != label or config != self.config or dest != self.name or
                sender not in self.keys or sender == self.name or sender in self.blocked):
            raise ValueError('wrong route')
        self.keys[sender].verify(sig, encode(msg))
        return sender, nonce, body

    async def serve(self, reader, writer, path='primary'):
        try:
            remote = writer.get_extra_info('peername')[0]
            local = self.addresses[self.name][0] == '::1'
            if path=='near':
                nearby(remote, local)
            elif local != (endpoint(remote, local=local) == '::1'):
                return
            challenge = os.urandom(16)
            writer.write(encode(challenge))
            await writer.drain()
            raw = await asyncio.wait_for(reader.readline(), 2)
            sender, nonce, req = self.authenticate(raw, 'request')
            if nonce[0] != challenge:
                return
            result = 'pong' if req == ['probe'] else self.respond(sender, req)
            writer.write(self.envelope(sender, nonce, result, 'response'))
            await writer.drain()
        except (ValueError, KeyError, TypeError, InvalidSignature, OSError, asyncio.TimeoutError):
            return
        finally:
            writer.close()

    async def contact(self, peer, req, path):
        host, port = self.paths[peer][path]
        reader, writer = await asyncio.open_connection(host, port, limit=LIMIT,
                                                       family=family(host),
                                                       flags=socket.AI_NUMERICHOST,
                                                       local_addr=(self.paths[self.name][path][0],0))
        try:
            nonce = [decode(await reader.readline()), os.urandom(16)]
            writer.write(self.envelope(peer, nonce, req, 'request'))
            await writer.drain()
            sender, challenge, reply = self.authenticate(await reader.readline(), 'response')
            if sender == peer and challenge == nonce:
                return reply
        finally:
            writer.close()

    async def attempt(self, peer, req, path, timeout):
        if peer in self.blocked:
            return None
        try:
            return await asyncio.wait_for(self.contact(peer, req, path), timeout)
        except (OSError, ValueError, asyncio.TimeoutError, InvalidSignature):
            return None

    async def measure(self, peer, path):
        start = time.monotonic()
        if await self.attempt(peer,['probe'],path,RPC_TIMEOUT/2)=='pong':
            return time.monotonic()-start
        return None

    async def probe(self, peer):
        samples=await asyncio.gather(self.measure(peer,'primary'),self.measure(peer,'near'))
        self.preferences[peer].sample(*samples)

    async def monitor(self):
        while True:
            await asyncio.gather(*(self.probe(n) for n in self.preferences))
            await asyncio.sleep(1)

    async def request(self, peer, req):
        if 'near' not in self.paths[peer]:
            return await self.attempt(peer,req,'primary',RPC_TIMEOUT)
        preference=self.preferences[peer]
        first=preference.active
        result=await self.attempt(peer,req,first,RPC_TIMEOUT/2)
        if result is not None:
            return result
        # A timeout may follow acceptance. Retry exactly the same ballot and
        # value, and pass at most one authenticated response to the quorum.
        second='near' if first=='primary' else 'primary'
        result=await self.attempt(peer,req,second,RPC_TIMEOUT/2)
        if result is not None:
            preference.change(second)
        return result

    async def sync_peer(self, peer, term):
        # Bound work per round. A lagging follower is not a read acknowledgement.
        for _ in range(2):
            if term != self.term:
                return None
            start = self.acked.get(peer,len(self.log))
            segment = self.chain.segment(self.log,start)
            reply = await self.request(peer,['sync',term,segment])
            if not reply or reply[0]!=term or reply[1] not in ('ok','gap'):
                return reply
            cursor=reply[2]
            if not self.chain.matches(cursor):
                return [term,'fork',None]
            self.acked[peer]=cursor[0]
            if reply[1]=='ok' and cursor==self.chain.cursor():
                return reply
            if reply[1]=='ok':
                break
        return None

    async def quorum(self, kind, term, data=None):
        if term != self.term:
            raise LostMajority
        peers=[p for p in MEMBERS if p!=self.name]
        if kind=='sync':
            replies=[[term,'ok',self.chain.cursor()]]
            replies.extend(await asyncio.gather(*(self.sync_peer(p,term) for p in peers)))
        else:
            req = [kind, term, data]
            replies = [self.respond(self.name, req)]
            replies.extend(await asyncio.gather(*(self.request(p,req) for p in peers)))
        for reply in replies:
            if reply:
                self.advance(reply[0])
        ok = [r[2] for r in replies if r and r[:2] == [term, 'ok']]
        if len(ok) < 2 or term != self.term:
            raise LostMajority
        return ok

    async def append(self, term, entry, crash=False):
        slot = len(self.log)+1
        votes = await self.quorum('accept', term, [self.chain.cursor(), slot, entry])
        packet = [slot, term, entry, votes]
        self.verify(packet, slot)
        if crash:
            os._exit(79)  # majority durable, no learned certificate, no client ACK
        self.install(self.chain.single(packet))

    async def campaign(self):
        term = (self.term//3+1)*3 + MEMBERS.index(self.name)
        self.advance(term)
        self.role = 'recovering'
        self.acked.clear()
        reports = await self.quorum('prepare', term, None)
        chosen = {}
        source, target, _ = max(reports,key=lambda report:report[1][0])
        while len(self.log)<target[0]:
            if term!=self.term:
                raise LostMajority
            response=await self.request(source,['fetch',term,self.chain.cursor()])
            if response:
                self.advance(response[0])
            if not response or response[:2]!=[term,'ok'] or term!=self.term:
                raise LostMajority
            before=len(self.log)
            self.install(response[2])
            if len(self.log)<=before:
                raise LostMajority
        for name,cursor,accepted in reports:
            if not self.chain.matches(cursor):
                raise ValueError('conflicting certified prefixes')
            self.acked[name]=cursor[0]
            for slot, ballot, entry in accepted:
                prior = chosen.get(slot)
                if prior and prior[0] == ballot and prior[1] != entry:
                    raise ValueError('conflicting acceptances')
                if prior is None or ballot > prior[0]:
                    chosen[slot] = (ballot, entry)
        await self.quorum('sync',term)
        for slot in range(len(self.log)+1, max(chosen, default=0)+1):
            await self.append(term, chosen.get(slot, (0, BARRIER))[1])
            await self.quorum('sync',term)
        await self.append(term, BARRIER)
        await self.quorum('sync', term)
        self.role = 'leader'

    def status(self):
        state = view(self.projection_path)
        return dict(role=self.role, term=self.term, slots=len(self.log),
                    digest=sha256(encode([[p[2] for p in self.log], state])).hexdigest(),
                    stock=state[0][0][0], epoch=state[0][0][1],
                    jobs={r[0]:r[-1] for r in state[1]}, panels=state[2], events=len(state[3]))

    async def submit(self, op, req):
        async with self.execution:
            if self.role != 'leader':
                return 'UNAVAILABLE'
            term = self.term
            try:
                # A minority must not even tentatively accept a fresh isolated request.
                await self.quorum('sync', term)
                if op == 'read':
                    return self.status()
                if op == 'export':
                    # The receiver verifies the certificates and independently
                    # recomputes the permitted effect from this small prefix.
                    body = [DELIVERY, self.config, self.name, term, self.log]
                    return [body, self.key.sign(encode(body))]
                if len(encode(canonical(req)))>MAX_ENTRY:
                    return 'OVER_LIMIT'
                await self.append(term, canonical(req), crash=op == 'crash')
                result = self.last
                await self.quorum('sync', term)
                return result
            except LostMajority:
                self.role = 'follower'
                return 'UNAVAILABLE'

    async def run(self):
        while True:
            async with self.execution:
                try:
                    if self.role == 'leader':
                        await self.quorum('sync', self.term)
                    elif time.monotonic() >= self.deadline:
                        await self.campaign()
                except LostMajority:
                    self.role = 'follower'
                    self.reset_timer()
            await asyncio.sleep(BEAT)


def output(value):
    sys.stdout.buffer.write(encode(value))
    sys.stdout.buffer.flush()


async def controls(node):
    while True:
        line = await asyncio.to_thread(sys.stdin.buffer.readline, LIMIT+1)
        if not line:
            return
        op, data = decode(line)
        if op == 'stop':
            return
        if op == 'status':
            result = node.status()
        elif op == 'paths':
            result = {n:[p.active,p.switches] for n,p in node.preferences.items()}
        elif op == 'block':
            node.blocked = set(data)
            result = True
        elif op in ('write', 'crash', 'read', 'export'):
            result = await node.submit(op, data)
        else:
            raise ValueError(op)
        output(result)


async def main():
    name, host, port, *options = sys.argv[1:]
    folder = Path.cwd()
    host = endpoint(host, local=True)
    listener = tcp6()
    listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    listener.bind((host, int(port)))
    listener.listen(12)
    hello=[identity(folder)[1], listener.getsockname()[1]]
    extra=None
    if options:
        aux_host, aux_port=options
        aux_host=nearby(aux_host,host=='::1')
        aux=tcp6() if family(aux_host)==socket.AF_INET6 else socket.socket(socket.AF_INET,socket.SOCK_STREAM)
        aux.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1)
        aux.bind((aux_host,int(aux_port)))
        aux.listen(12)
        hello.append(aux.getsockname()[1])
    output(hello)
    init=decode(sys.stdin.buffer.readline(LIMIT+1))
    if options:
        members, addresses, extra=init
        if extra[name]!=[aux_host,hello[2]]:
            raise ValueError('secondary listener mismatch')
    else:
        members, addresses=init
    if addresses[name] != [host,listener.getsockname()[1]]:
        raise ValueError('listener mismatch')
    with closing(Node(folder, name, members, addresses, extra)) as node:
        async with AsyncExitStack() as stack:
            await stack.enter_async_context(await asyncio.start_server(node.serve, sock=listener, limit=LIMIT))
            if extra:
                await stack.enter_async_context(await asyncio.start_server(
                    lambda r,w: node.serve(r,w,'near'),sock=aux,limit=LIMIT))
            output('ready')
            tasks = [asyncio.create_task(fn()) for fn in (node.run, lambda: controls(node))]
            if extra:
                tasks.append(asyncio.create_task(node.monitor()))
            done, pending = await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
            for task in pending:
                task.cancel()
            for task in done:
                task.result()


if __name__ == '__main__':
    asyncio.run(main())
