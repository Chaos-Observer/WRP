"""FS1-R1 retained certificates, exact historical results and resumable segment reads."""
import asyncio
import sqlite3

from continuity_wire import send, receive
from core_wire import cbor, decode
from frame_cursor import FrameCursor
from frame_stream_wire import FrameGroup, FrameProjection
from ingress_wire import authenticate
from peer_tls import TIMEOUT, authorize, close
from witness_wire import Group, array
from wrp.segments import Segment
from wrp.witness import head, require, term_number

ALPN = 'wrp-fs1-resume/1'


class FrameArchive(FrameCursor):
    """Only return a segment after checking its anchored base, votes and terminal header."""
    def __init__(self, path, plan, fields, *, create=False, floor=None):
        super().__init__(path, plan, fields, create=create, floor=floor, retain=True)

    def publish(self, segment, certificate):
        """Safe to retry an exact seal after losing the commit acknowledgement."""
        try:
            return self.advance(segment, certificate)
        except ValueError as exc:
            if str(exc) != 'stale segment':
                raise
            require(self.certificate(segment) == certificate, 'archive conflict')
            return False

    def _record(self, db, segment):
        active, _ = self._load(db)
        require(segment.start <= active.group.cursor.start, 'source behind')
        cursor, expected = self.genesis, None
        terminal = None
        for position, header in db.execute('SELECT position,header FROM seals ORDER BY position'):
            if cursor == segment:
                terminal = header
                break
            cursor, expected = self.verify(cursor, header)
        require(cursor == segment, 'unknown segment')
        group = FrameGroup(self.fields, cursor)
        if terminal is None:
            raw, base = db.execute('SELECT certificate,base FROM active WHERE id=1').fetchone()
            require(raw is not None, 'no active proof')
        else:
            row = db.execute('SELECT certificate,base FROM full_segments WHERE start=?',
                             (cursor.start,)).fetchone()
            require(row is not None, 'history required')
            raw, base = row
            require(group.header(raw) == terminal, 'archive header')
        return raw, FrameProjection(self.plan, group, base, expected)

    def certificate(self, segment):
        with self.transaction() as db:
            raw, trial = self._record(db, segment)
        trial(decode(raw)[1])
        return raw

    def outcome(self, segment, packet):
        """Query a signed packet, never infer an action from a counter or a missing row."""
        command = authenticate(self.plan, Group(self.fields), packet)
        with self.transaction() as db:
            raw, trial = self._record(db, segment)
        _, entries, _ = decode(raw)
        outcome = None
        found = False
        for entry in entries:
            record = decode(entry)
            if record[0] == 'admit' and packet in record[1]:
                found = True
            trial(trial.applied + [entry])
            if found and record[0] == 'close':
                for actor, op, result in trial.results:
                    if [actor, op] == command[:2]:
                        outcome = result
                        break
                require(outcome is not None, 'missing outcome')
                found = False
        if outcome is not None:
            return outcome
        require(found and not trial.sealed, 'missing packet')
        return 'ADMITTED'


def _base(store):
    with store.transaction() as db:
        view, term = store._load(db)
        segment = view.group.cursor
        history = view.applied
        raw = cbor([ALPN, segment.config, segment.start, term, len(history),
                    head(segment.config, history)])
        return raw, segment, term, history


def request(store):
    return _base(store)[0]


def page(archive, query):
    version, config, start, term, count, root = array(decode(query), 6)
    require(version == ALPN and type(term) is int and (term_number(term) or term == 0)
            and type(count) is int and 0 <= count <= 127 and (term or not count), 'request')
    segment = Segment(config, start)
    raw = archive.certificate(segment)
    latest, history, proof = array(decode(raw), 3)
    require(latest >= term and len(history) >= count, 'source behind')
    require(root == head(config, history[:count]), 'prefix')
    return cbor([query, latest, history[count:], proof])


def apply(store, raw, *, before_commit=None):
    query, latest, suffix, proof = array(decode(raw), 4)
    current, segment, term, history = _base(store)
    require(query == current, 'base changed')
    require(type(suffix) is list and len(suffix) + len(history) <= 128 and
            all(type(e) is bytes for e in suffix), 'suffix')
    candidate = cbor([latest, history + suffix, proof])
    changed = store.advance(segment, candidate, before_commit=before_commit,
                            expected_cursor=(term, tuple(history)))
    if not changed:
        return 'UNCHANGED'
    if suffix and decode(suffix[-1])[0] == 'seal':
        return 'NEXT_SEGMENT'
    return 'ADVANCED'


async def serve(reader, writer, archive, allowed):
    async def exchange():
        authorize(writer, allowed, ALPN)
        raw = await receive(reader, 256)
        await send(writer, page(archive, raw))
    try:
        await asyncio.wait_for(exchange(), TIMEOUT)
    except (ValueError, EOFError, OSError, asyncio.TimeoutError, sqlite3.Error):
        pass
    finally:
        await close(writer)


async def pull(host, port, tls, server_name, pin, store):
    async def exchange():
        reader, writer = await asyncio.open_connection(host, port, ssl=tls,
            server_hostname=server_name, ssl_handshake_timeout=TIMEOUT)
        try:
            authorize(writer, pin, ALPN)
            await send(writer, request(store))
            return apply(store, await receive(reader))
        finally:
            await close(writer)
    return await asyncio.wait_for(exchange(), 2*TIMEOUT)
