"""Replay the same workshop transactions for a single deck-local account."""
from contextlib import closing
from pathlib import Path
import re
import sqlite3
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from wrp import storage

PROFILE = 'orbit-workshop/1'
ACTIONS = ('craft', 'finish', 'install')


VERSIONED = ('install', 'uninstall', 'recycle')


def validate(action, panel, room, size, *, lifecycle=False):
    actions = ACTIONS + ('uninstall', 'recycle') if lifecycle else ACTIONS
    if action not in actions or type(panel) is not str or not re.fullmatch('[a-z0-9-]{1,48}', panel):
        raise ValueError('invalid action or panel name')
    if lifecycle and action in VERSIONED:
        if (type(room) is not list or len(room) != 2 or type(room[1]) is not int
                or room[1] <= 0):
            raise ValueError('expected target and prior panel version')
        room = room[0]
    if action in ('install', 'uninstall'):
        if type(room) is not int or not 0 <= room < size*size:
            raise ValueError('invalid room')
    elif room != '-':
        raise ValueError('unexpected room')


def project(base, size, entries, *, lifecycle=False):
    """Reconstruct from the certified log. No second writable inventory file."""
    installed, versions, recycled = {}, {}, set()
    with closing(sqlite3.connect(':memory:', isolation_level=None)) as db, db:
        db.execute('PRAGMA foreign_keys=ON')
        storage.initialize_tables(db, world=base, actor='deck-owner')
        for entry in entries:
            if len(entry) == 4:
                continue
            seq, action, panel, room, _ = entry
            validate(action, panel, room, size, lifecycle=lifecycle)
            if panel in recycled:
                raise ValueError('panel already recycled')
            if lifecycle and action in VERSIONED:
                room, prior = room
                if prior != versions.get(panel):
                    raise ValueError('stale panel version, check inventory')
            versions[panel] = seq
            state, _ = storage.lookup(db, panel)
            if action == 'craft':
                if state != 'UNKNOWN':
                    raise ValueError('panel already reserved')
                decision, _ = storage.reserve(db, panel, entry[-1], 1, storage.RECIPE)
                if decision != 'RESERVED':
                    raise ValueError(decision)
            elif action == 'finish':
                if state != 'RESERVED' or storage.settle(db, panel) != 'COMPLETED':
                    raise ValueError('panel not reserved')
            elif action == 'uninstall':
                if installed.get(panel) != room:
                    raise ValueError('panel not installed in that room')
                del installed[panel]
                db.execute('INSERT INTO panels VALUES(?)', (panel,))
            elif action == 'recycle':
                if db.execute('DELETE FROM panels WHERE op=?', (panel,)).rowcount != 1:
                    raise ValueError('only a stocked panel can be recycled')
                db.execute('UPDATE account SET available=available+?', (storage.COST,))
                recycled.add(panel)
            else:
                if state != 'COMPLETED' or panel in installed or room in installed.values():
                    raise ValueError('panel or room unavailable')
                if db.execute('DELETE FROM panels WHERE op=?', (panel,)).rowcount != 1:
                    raise ValueError('panel not in stock')
                installed[panel] = room
        available, = db.execute('SELECT available FROM account').fetchone()
        pending = [row[0] for row in db.execute(
            "SELECT op FROM decisions WHERE state='RESERVED' ORDER BY op")]
        stock = [row[0] for row in db.execute('SELECT op FROM panels ORDER BY op')]
        if available + storage.COST * (len(pending) + len(stock) + len(installed)) != 3:
            raise ValueError('material balance')
        result = dict(available=available, reserved=storage.COST * len(pending),
                      pending=pending, stock=stock, installed=installed)
        if lifecycle:
            result.update(versions=versions, recycled=sorted(recycled))
        return result
