"""Atomic FS1 read cursor. Verify the old segment before accepting a successor."""
from contextlib import closing, contextmanager
from pathlib import Path
import sqlite3

from core_wire import cbor, decode
from frame_stream_wire import FrameGroup, FrameProjection
from segment_wire import verifier
from witness_wire import Group, array
from wrp.segments import Segment, state_hash
from wrp.witness import require


class FrameCursor:
    def __init__(self, path, plan, fields, *, create=False, floor=None, retain=False):
        self.retain = retain
        self.plan, self.fields = plan, fields
        self.genesis = Segment.genesis(Group(fields).config)
        self.verify = verifier(fields)
        self.floor = floor or self.genesis
        self.uri = Path(path).resolve().as_uri() + '?mode=rw'
        if create:
            with Path(path).open('xb'):
                pass
            with self.transaction() as db:
                db.execute('CREATE TABLE seals(position INTEGER PRIMARY KEY, header BLOB NOT NULL)')
                db.execute('CREATE TABLE active(id INTEGER PRIMARY KEY CHECK(id=1), '
                           'config BLOB NOT NULL, base BLOB, certificate BLOB, term INTEGER NOT NULL)')
                db.execute('INSERT INTO active VALUES(1,?,NULL,NULL,0)', (self.genesis.config,))
                if retain:
                    db.execute('CREATE TABLE full_segments(start INTEGER PRIMARY KEY, '
                               'certificate BLOB NOT NULL, base BLOB)')
        self.read()

    @contextmanager
    def transaction(self):
        with closing(sqlite3.connect(self.uri, uri=True, isolation_level=None, timeout=6)) as db, db:
            db.execute('PRAGMA synchronous=FULL')
            db.execute('BEGIN IMMEDIATE')
            yield db

    def _load(self, db, *, on_seal=None):
        durable = db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='full_segments'").fetchone()
        require(bool(durable) == self.retain, 'retention mode')
        segment, expected = self.genesis, None
        seen = segment == self.floor
        for position, header in db.execute('SELECT position,header FROM seals ORDER BY position'):
            prior, base_digest = segment, expected
            segment, expected = self.verify(segment, header)
            require(position == segment.start, 'header position')
            if on_seal is not None:
                on_seal(prior, base_digest, header, segment, expected)
            seen |= segment == self.floor
        require(seen, 'rollback')
        row = db.execute('SELECT config,base,certificate,term FROM active WHERE id=1').fetchone()
        require(row and row[0] == segment.config, 'cursor binding')
        _, base, certificate, stored_term = row
        group = FrameGroup(self.fields, segment)
        view = FrameProjection(self.plan, group, base, expected)
        term = 0
        if certificate is not None:
            term, history, votes = array(decode(certificate), 3)
            group.certificate(term, history, votes)
            view(history)
            require(not view.sealed, 'sealed tail')
        require(term == stored_term, 'cursor integrity')
        return view, term

    def read(self):
        with self.transaction() as db:
            view, term = self._load(db)
            return view.group.cursor, term, len(view.applied), view.state

    def advance(self, segment, certificate, *, before_commit=None, expected_cursor=None):
        """Supply a full W1 certificate, including the closing seal when migrating."""
        with self.transaction() as db:
            view, prior_term = self._load(db)
            require(view.group.cursor == segment, 'stale segment')
            if expected_cursor is not None:
                require(expected_cursor == (prior_term, tuple(view.applied)), 'base changed')
            term, history, proof = array(decode(certificate), 3)
            view.group.certificate(term, history, proof)
            require(term >= prior_term, 'stale term')
            length = len(view.applied)
            view(history)
            if term == prior_term and len(history) == length:
                return False
            if view.sealed:
                header = view.group.header(certificate)
                successor, expected = self.verify(segment, header)
                base = view.snapshot(view)
                require(state_hash(base) == expected, 'snapshot digest')
                if self.retain:
                    db.execute('INSERT INTO full_segments SELECT ?,?,base FROM active WHERE id=1',
                               (segment.start, certificate))
                db.execute('INSERT INTO seals VALUES(?,?)', (successor.start, header))
                db.execute('UPDATE active SET config=?,base=?,certificate=NULL,term=0 WHERE id=1',
                           (successor.config, base))
            else:
                db.execute('UPDATE active SET certificate=?,term=? WHERE id=1', (certificate,term))
            if before_commit:
                before_commit()
        return True
