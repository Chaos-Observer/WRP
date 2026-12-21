"""FS1-R2 opt-in installation with two rechecked full-history archives."""
from contextlib import closing
import os
import sqlite3

from core_wire import cbor, decode
from frame_stream_wire import FrameGroup, FrameProjection, FrameReplica
from wrp.retention_gate import RetentionGate
from wrp.segments import Segment, state_hash
from wrp.witness import require


def verify_prefix(store, db, segment, header):
    """Check every retained entry against the already verified header in this transaction."""
    matched = None

    def replay(cursor, expected, terminal, following, digest):
        nonlocal matched
        if matched is not None:
            return
        row = db.execute('SELECT certificate,base FROM full_segments WHERE start=?',
                         (cursor.start,)).fetchone()
        require(row is not None, 'history required')
        raw, base = row
        from witness_wire import array
        term, entries, proof = array(decode(raw), 3)
        require(type(entries) is list and entries and
                cbor([term, entries[-1], proof]) == terminal, 'archive header')
        # FrameProjection checks the exact seal position, history root and snapshot.
        # _load has already authenticated that seal and its votes for this cursor.
        trial = FrameProjection(store.plan, FrameGroup(store.fields, cursor), base, expected)
        trial(entries)
        require(trial.sealed and following.start == cursor.start+len(entries)-1 and
                state_hash(trial.snapshot(trial)) == digest, 'archive replay')
        if cursor == segment:
            matched = terminal == header

    active, _ = store._load(db, on_seal=replay)
    require(segment.start < active.group.cursor.start, 'sealed history required')
    return matched is True


class FrameRetention:
    def __init__(self, archives, required=2):
        stores = tuple(archives)
        require(len(stores) >= 2, 'retention policy')
        self.plan, self.fields = cbor(stores[0].plan), cbor(stores[0].fields)
        identities = []
        checks = []
        for store in stores:
            require(cbor(store.plan) == self.plan and cbor(store.fields) == self.fields,
                    'archive binding')
            # File identities also reject hard links and differently spelled paths.
            with store.transaction() as db:
                filename = db.execute('PRAGMA database_list').fetchone()[2]
            stat = os.stat(filename)
            identity = (stat.st_dev, stat.st_ino)
            require(identity not in identities, 'duplicate archive')
            identities.append(identity)

            def check(checkpoint, store=store, identity=identity):
                segment, header = checkpoint
                try:
                    with store.transaction() as db:
                        current = os.stat(db.execute('PRAGMA database_list').fetchone()[2])
                        require((current.st_dev, current.st_ino) == identity, 'archive replaced')
                        return verify_prefix(store, db, segment, header)
                except sqlite3.Error:
                    return False

            checks.append((str(identity), check))
        self.gate = RetentionGate(checks, required)

    def confirm(self, segment, header):
        return self.gate.confirm((segment, header))


class RetainedFrameReplica(FrameReplica):
    """Use this entry point for FS1-R2. Legacy W2 installation remains unchanged.

    Calls must be serialized per replica as with the W2 adapter. Archives must
    already have the complete certified seal before install or prune is called.
    """
    def __init__(self, root, plan, fields, secret, *, retention, **options):
        require(cbor(plan) == retention.plan and cbor(fields) == retention.fields,
                'archive binding')
        self.retention = retention
        super().__init__(root, plan, fields, secret, **options)

    def _prior(self):
        with closing(self.archive.open()) as db:
            row = db.execute('SELECT pos,config FROM chain WHERE pos<? ORDER BY pos DESC LIMIT 1',
                             (self.cursor.start,)).fetchone()
        return Segment(row[1], row[0]) if row else None

    def _installed_header(self):
        with closing(self.archive.open()) as db:
            return db.execute('SELECT header FROM chain WHERE pos=?',
                              (self.cursor.start,)).fetchone()[0]

    def install(self, header, state):
        prior = self._prior() if self.cursor.start and self._installed_header() == header else self.cursor
        _, digest = self.verify(prior, header)
        require(state_hash(state) == digest, 'snapshot digest')
        self.retention.confirm(prior, header)
        return super().install(header, state)

    def prune(self):
        prior = self._prior()
        if prior is not None:
            self.retention.confirm(prior, self._installed_header())
        return super().prune()
