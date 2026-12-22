"""A local receiver which installs certified writer fences and deduplicates panels."""
from contextlib import closing, ExitStack
from hashlib import sha256
import json
from pathlib import Path
from tempfile import TemporaryDirectory

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

import sys
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from check_election import Local, ask, elect
from check_quorum import verified, vote_input
from check_replicas import command, python_step, view
from core_wire import cbor
from craft_domain import connect, initialize
from election_node import BARRIER, DELIVERY, MEMBERS
from ssh_quorum import encode


class Receiver:
    """One workspace and history. Only accept authenticated, continuous log extensions."""
    def __init__(self, path, members):
        self.keys = {n: Ed25519PublicKey.from_public_bytes(k) for n,k in members.items()}
        self.config = sha256(cbor(members)).digest()
        self.path = path
        with closing(connect(path)) as db:
            db.executescript("""
              PRAGMA journal_mode=WAL;
              CREATE TABLE IF NOT EXISTS fence(id INTEGER PRIMARY KEY CHECK(id=1),
                   config BLOB, term INTEGER, height INTEGER, root BLOB);
              CREATE TABLE IF NOT EXISTS delivered(op TEXT PRIMARY KEY, term INTEGER);
            """)
            db.execute("INSERT OR IGNORE INTO fence VALUES(1,?,0,0,?)",(self.config,self.config))

    def receive(self, envelope, interrupt=False):
        body, signature = envelope
        purpose, config, sender, term, history = body
        if (purpose != DELIVERY or config != self.config or sender != MEMBERS[term%3]
                or not history or len(history)>128):
            return 'DENIED'
        try:
            self.keys[sender].verify(signature,encode(body))
        except InvalidSignature:
            return 'DENIED'
        roots = [config]
        barrier = False
        for expected, (slot, ballot, entry, proof) in enumerate(history,1):
            if (slot != expected or ballot > term or
                    not verified(self.keys,vote_input(config,slot,ballot,entry),proof)):
                return 'BAD_PROOF'
            if entry == BARRIER and ballot == term:
                barrier = True
            roots.append(sha256(roots[-1]+entry.encode()).digest())
        if not barrier:
            return 'NO_BARRIER'
        # Payload is derived entirely from committed history. Never trust a
        # sender's claim that a particular panel was created.
        with TemporaryDirectory() as work:
            snapshot = Path(work)/'projected.db'
            initialize(snapshot)
            for _,_,entry,_ in history:
                if entry != BARRIER:
                    python_step(snapshot, json.loads(entry))
            panels = view(snapshot)[2]
        with closing(connect(self.path)) as db, db:
            db.execute('BEGIN IMMEDIATE')
            prior, floor, height, root = db.execute(
                'SELECT config,term,height,root FROM fence').fetchone()
            if config != prior:
                return 'WRONG_CONFIG'
            if term < floor:
                return 'STALE_TERM'
            if height > len(history) or roots[height] != root:
                return 'HISTORY_REQUIRED'
            db.execute('UPDATE fence SET term=?,height=?,root=?',(term,len(history),roots[-1]))
            count = 0
            for (op,) in panels:
                count += db.execute('INSERT OR IGNORE INTO delivered VALUES(?,?)',(op,term)).rowcount
            if interrupt:
                raise InterruptedError('before local transaction commit')
            return count


def main():
    with TemporaryDirectory() as work, ExitStack() as stack:
        root = Path(work)
        nodes = [Local(root/name,name) for name in MEMBERS]
        members, routes = {}, {}
        for node in nodes:
            stack.callback(node.close)
            pub, port = node.start()
            members[node.name] = pub
            routes[node.name] = [node.host,port]
        for node in nodes:
            node.send([members,routes])
            assert node.recv()=='ready'
        first = elect(nodes)
        receiver = Receiver(root/'sink.db', members)
        old = ask(first,'export')
        assert receiver.receive(old)==0
        assert ask(first,'write',command('panel'))!='UNAVAILABLE'
        assert ask(first,'write',dict(kind='finish',op='panel'))=='COMPLETED'
        delivery = ask(first,'export')
        assert receiver.receive([delivery[0],bytes(64)])=='DENIED'
        try:
            receiver.receive(delivery,interrupt=True)
        except InterruptedError:
            pass
        else:
            raise AssertionError('interruption not injected')
        assert receiver.receive(old)==0
        assert receiver.receive(delivery)==1
        assert receiver.receive(old)=='HISTORY_REQUIRED'
        # A second receiver missed the first dispatch completely.
        missed = Receiver(root/'missed.db',members)
        first.close()
        second = elect([n for n in nodes if n!=first],old[0][3])
        newer = ask(second,'export')
        assert receiver.receive(newer)==0
        assert missed.receive(newer)==1
        for sink in (receiver,missed):
            reopened = Receiver(sink.path,members)
            assert reopened.receive(delivery)=='STALE_TERM'
            assert reopened.receive(newer)==0
            with closing(connect(sink.path)) as db:
                assert db.execute('SELECT op FROM delivered').fetchall()==[('panel',)]
        print('PASS: signed delivery, short history, interrupted receiver, '
              'old writer fenced, missed and repeated effects recovered')


if __name__=='__main__':
    if not __debug__:
        raise SystemExit('enable assertions')
    main()
