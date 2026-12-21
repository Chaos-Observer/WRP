"""Two local worlds sharing three account keys and a transactional action journal."""
import ctypes
import json
import os
from pathlib import Path
from secrets import token_bytes, token_hex
import sqlite3
from .live_room import Room, Refused, public, valid_index


def protect(data, decrypt=False):
    # Windows profiles use the current user's Data Protection API.
    if os.name != 'nt':
        return data
    from ctypes import wintypes

    class Blob(ctypes.Structure):
        _fields_ = [('size', wintypes.DWORD), ('ptr', ctypes.c_void_p)]

    lib = ctypes.windll.crypt32
    fn = lib.CryptUnprotectData if decrypt else lib.CryptProtectData
    buf = ctypes.create_string_buffer(data)
    source = Blob(len(data), ctypes.addressof(buf))
    result = Blob()
    if not fn(ctypes.byref(source), None, None, None, None, 1, ctypes.byref(result)):
        raise ctypes.WinError()
    try:
        return ctypes.string_at(result.ptr, result.size)
    finally:
        ctypes.windll.kernel32.LocalFree(ctypes.c_void_p(result.ptr))


class CompetitionModel:
    """Online categorical model of rival targets with a uniform Dirichlet prior."""
    def __init__(self):
        self.counts = [[1] * 3 for _ in range(3)]

    def observe(self, intents):
        for actor, item in intents:
            if actor != 1:
                self.counts[actor][item] += 1

    def choose(self, queue, scene):
        # Registered actions are known. Estimate pressure from other explorers.
        free = [i for i,owner in enumerate(scene.items) if owner < 0]
        def risk(i):
            from fractions import Fraction
            expected = sum(Fraction(self.counts[a][i], sum(self.counts[a]))
                           for a in (0,2) if a not in queue)
            return list(queue.values()).count(i), expected, (i-scene.tick)%3
        return min(free, key=risk)


class Universe:
    def __init__(self, folder=None):
        if folder:
            path = Path(folder)
            path.mkdir(mode=0o700, parents=True, exist_ok=True)
            if os.name != 'nt' and path.stat().st_mode & 0o077:
                raise PermissionError('private profile directory required')
        self.durable = bool(folder)
        self.db = sqlite3.connect(path/'universe.db' if folder else ':memory:',
                                  check_same_thread=False, timeout=3)
        self.db.execute('PRAGMA synchronous=FULL')
        self.db.execute('CREATE TABLE IF NOT EXISTS profile(id INTEGER PRIMARY KEY, material BLOB)')
        self.db.execute('CREATE TABLE IF NOT EXISTS journal(id INTEGER PRIMARY KEY, action TEXT, record BLOB)')
        with self.db:
            self.db.execute('INSERT OR IGNORE INTO profile VALUES(1,?)', (protect(token_bytes(672)),))
        seed = protect(self.db.execute('SELECT material FROM profile WHERE id=1').fetchone()[0], True)
        if len(seed) != 672:
            raise ValueError('profile')
        self.rooms = [Room(seed[:96] + seed[96+i*288:384+i*288]) for i in range(2)]
        self.world = 0
        self.pending = [{}, {}]
        self.agent = [False,False]
        self.models = [CompetitionModel(), CompetitionModel()]
        self.revision = token_hex(16)
        self.version = 0
        self.halted = False
        for n, raw, record in self.db.execute('SELECT * FROM journal ORDER BY id'):
            if n != self.version + 1 or self.execute(json.loads(raw)) != record:
                raise ValueError('journal replay mismatch')
            self.version = n

    @property
    def current(self):
        return self.rooms[self.world]

    def export(self):
        return self.current.export()

    def close(self):
        self.db.close()
        for r in self.rooms:
            r.tmp.cleanup()

    def snapshot(self):
        r = self.current
        assets = [[w,i,owner] for w,room in enumerate(self.rooms)
                  for i,owner in enumerate(room.scene.items) if owner >= 0]
        return dict(r.snapshot(), revision=self.revision, frame=r.revision, world=self.world,
                    accounts=[public(k).hex() for k in r.keys[:3]], assets=assets,
                    pending=self.pending[self.world], agent=self.agent[self.world],
                    suggestion=(self.models[self.world].choose(self.pending[self.world], r.scene)
                                if self.agent[self.world] and r.scene.budget else None),
                    durable=self.durable, failed=self.halted or r.failed)

    def apply(self, data):
        if self.halted:
            raise Refused('halted')
        proposal = data.get('op') == 'queue'
        # Different writers may append to the same open frame despite a changed UI revision.
        if proposal:
            if data.get('frame') != self.current.revision or data.get('world') != self.world:
                raise Refused('stale')
        elif data.get('revision') != self.revision:
            raise Refused('stale')
        action = {k:v for k,v in data.items() if k not in ('revision','frame')}
        if action.get('op') == 'reset':
            action.pop('material', None)
        try:
            with self.db:
                self.db.execute('BEGIN IMMEDIATE')
                if self.version != self.db.execute('SELECT coalesce(max(id),0) FROM journal').fetchone()[0]:
                    raise Refused('reopen')
                record = self.execute(action)
                self.db.execute('INSERT INTO journal VALUES(?,?,?)',
                                (self.version+1, json.dumps(action), record))
            self.version += 1
            self.revision = token_hex(16)
        except Refused:
            raise
        except Exception:
            self.halted = True
            self.revision = token_hex(16)
            raise

    def execute(self, d):
        op = d.get('op')
        w, r = self.world, self.current
        queue = self.pending[w]
        if op == 'world':
            self.world = 1-w
        elif op == 'queue':
            actor, item = d.get('actor'), d.get('item')
            if not valid_index(actor) or not valid_index(item) or r.scene.tick >= 20:
                raise Refused('invalid')
            if actor in queue or (actor==1 and self.agent[w]):
                raise Refused('occupied')
            queue[actor] = item
        elif op == 'cancel':
            if not valid_index(d.get('actor')) or d['actor'] not in queue:
                raise Refused('invalid')
            del queue[d['actor']]
        elif op == 'agent':
            if 1 in queue or r.scene.revoked:
                raise Refused('denied')
            self.agent[w] = not self.agent[w]
        elif op == 'reset':
            material = bytes.fromhex(d['material']) if 'material' in d else token_bytes(32)
            d['material'] = material.hex()
            # A fresh world domain prevents reuse of an old frame.
            self.rooms[w] = Room(b''.join(k.private_bytes_raw() for k in r.keys)+material)
            r.tmp.cleanup()
            queue.clear()
            self.models[w] = CompetitionModel()
            self.agent[w] = False
        else:
            if op == 'settle':
                intents = sorted([a,i] for a,i in queue.items())
                if self.agent[w] and not r.scene.revoked and r.scene.budget:
                    pick = self.models[w].choose(queue, r.scene)
                    intents.append([1,pick])
                if not intents:
                    raise Refused('empty')
                d = dict(op='batch',intents=intents)
            elif op not in ('claim','toggle','sync') or (op=='claim' and queue):
                raise Refused('pending')
            r.apply(dict(d, revision=r.revision))
            if op in ('claim','settle'):
                self.models[w].observe(intents if op == 'settle' else
                                       [(a,d['item']) for a in d['actors']])
                queue.clear()
                if r.scene.revoked:
                    self.agent[w] = False
                return r.records[-1]
        return None
