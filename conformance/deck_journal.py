"""Persistent local supervisor for the bounded orbit experiment."""
import asyncio
import json
from pathlib import Path
import re
import sqlite3

from deck_store import Group, transaction
from deck_supervisor import Supervisor
from orbit_generation import MAX_EDITS, canonical, digest


def validate_position(group, position):
    if (type(position) is not list or len(position) != 3 or position[0] != group.origin[0]
            or type(position[1]) is not int or not 0 <= position[1] <= MAX_EDITS
            or type(position[2]) is not str or not re.fullmatch('[a-f0-9]{64}', position[2])
            or (position[1] == 0 and position != group.origin)):
        raise ValueError('invalid saved position')


def result_position(group, request):
    if type(request) is not list or len(request) != 3:
        raise ValueError('invalid request')
    start, a, b = request
    validate_position(group, start)
    if (type(a) is not int or type(b) is not int or not 0 <= a < b < group.manifest['size']**2
            or start[1] >= MAX_EDITS):
        raise ValueError('invalid corridor or edit limit')
    seq = start[1] + 1
    return [start[0], seq, digest(['remove/1', start[2], seq, a, b])]


class DurableSupervisor:
    """Single-host journal. Open explicitly, then resume before accepting new work."""
    def __init__(self, path, manifest, config, epoch, *, provision=False, floor=None):
        self.path = Path(path).resolve()
        self.group = Group(manifest, [row[0] for row in config], epoch)
        self.lock = asyncio.Lock()
        self.closed = False
        # Keep the owner lock independent of the state file so journal commits
        # never release it. A process exit releases the SQLite lock automatically.
        self.owner = sqlite3.connect(self.path.with_name(self.path.name + '.owner.db'),
                                     timeout=0, isolation_level=None)
        try:
            self.owner.execute('BEGIN IMMEDIATE')
            if provision:
                initial = self.group.origin if floor is None else floor
                validate_position(self.group, initial)
                with self.path.open('xb'):
                    pass
                with transaction(self.path) as db:
                    db.execute('CREATE TABLE journal (id INTEGER PRIMARY KEY CHECK(id=1), '
                               'config TEXT NOT NULL, state BLOB NOT NULL, checksum TEXT NOT NULL)')
                    state = [initial, None, None]
                    db.execute('INSERT INTO journal VALUES (1,?,?,?)',
                               (self.group.config, canonical(state), self._checksum(state)))
            with transaction(self.path) as db:
                self.floor, self.pending, self.last = self._read(db)
            if floor is not None and canonical(floor) != canonical(self.floor):
                raise ValueError('local position differs from supplied position')
            self.worker = Supervisor(manifest, config, epoch, self.floor)
        except BaseException:
            self.owner.close()
            raise

    def _checksum(self, state):
        return digest(['wrp-local-supervisor/1', self.group.config, state])

    def _read(self, db):
        row = db.execute('SELECT config,state,checksum FROM journal WHERE id=1').fetchone()
        if not row or row[0] != self.group.config:
            raise ValueError('wrong authority configuration')
        state = json.loads(row[1])
        if canonical(state) != row[1] or self._checksum(state) != row[2]:
            raise ValueError('journal checksum mismatch')
        floor, pending, last = state
        validate_position(self.group, floor)
        if pending is not None:
            result_position(self.group, pending)
            if pending[0] != floor:
                raise ValueError('pending request position mismatch')
        if last is not None and result_position(self.group, last) != floor:
            raise ValueError('last receipt mismatch')
        return state

    def _save(self, floor, pending, last):
        state = [floor, pending, last]
        with transaction(self.path) as db:
            if self._read(db) != [self.floor, self.pending, self.last]:
                raise ValueError('journal changed, reopen required')
            db.execute('UPDATE journal SET state=?,checksum=? WHERE id=1',
                       (canonical(state), self._checksum(state)))
        self.floor, self.pending, self.last = state

    async def _finish(self):
        request = self.pending
        expected = result_position(self.group, request)
        # If the local commit failed after a verified reply, retry only the save.
        if self.worker.floor == expected:
            actual = expected
        else:
            try:
                actual = await self.worker.submit(*request)
            except ValueError:
                if self.worker.pending is None and self.worker.floor == self.floor:
                    self._save(self.floor, None, self.last)
                raise
        if actual != expected:
            raise ValueError('verified result did not match intent')
        self._save(actual, None, request)
        return list(actual)

    async def resume(self):
        async with self.lock:
            if self.closed:
                raise RuntimeError('closed journal')
            if self.pending is None:
                return list(self.floor)
            return await self._finish()

    async def submit(self, start, a, b):
        async with self.lock:
            if self.closed:
                raise RuntimeError('closed journal')
            request = [start, a, b]
            result_position(self.group, request)
            request = json.loads(canonical(request))
            if self.pending is not None and request != self.pending:
                raise ValueError('another edit is pending')
            if request == self.last:
                return list(self.floor)
            if request[0] != self.floor:
                raise ValueError('stale request')
            if self.pending is None:
                self._save(self.floor, request, self.last)
            return await self._finish()

    async def close(self):
        async with self.lock:
            if not self.closed:
                await self.worker.close()
                self.closed = True
                self.owner.close()
