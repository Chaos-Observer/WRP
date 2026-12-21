"""WRP orbit-grid/1. Deterministic connected decks and a linear edit log."""
from hashlib import sha256
import json
import re

PROFILE = 'orbit-grid/1'
WORKSHOP = 'orbit-workshop/1'
LIFECYCLE = 'orbit-workshop/2'
MAX_EDITS = 128


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':'), ensure_ascii=True,
                      allow_nan=False).encode('ascii')


def digest(value):
    return sha256(canonical(value)).hexdigest()


def validate(manifest):
    if (type(manifest) is not dict or set(manifest) != {'profile', 'world', 'seed', 'size'}
            or manifest['profile'] not in (PROFILE, WORKSHOP, LIFECYCLE) or type(manifest['size']) is not int
            or not 3 <= manifest['size'] <= 32):
        raise ValueError('unsupported manifest')
    for key in ('world', 'seed'):
        if not isinstance(manifest[key], str) or not re.fullmatch('[a-z0-9-]{1,48}', manifest[key]):
            raise ValueError('invalid field')


def generate(manifest):
    """Kruskal over the deck grid, plus one loop per four rooms."""
    validate(manifest)
    n = manifest['size']
    count = n*n
    parent = list(range(count))

    def root(i):
        while parent[i] != i:
            parent[i] = parent[parent[i]]
            i = parent[i]
        return i

    edges = []
    for i in range(count):
        if i % n < n-1:
            edges.append((i, i+1))
        if i + n < count:
            edges.append((i, i+n))
    layout = dict(manifest, profile=PROFILE)
    edges.sort(key=lambda pair: (digest([PROFILE, layout, *pair]), pair))
    tree, extra = [], []
    for a, b in edges:
        x, y = root(a), root(b)
        if x == y:
            extra.append((a, b))
        else:
            parent[x] = y
            tree.append((a, b))
    corridors = sorted(tree + extra[:count//4])
    return dict(manifest=dict(manifest), corridors=[list(pair) for pair in corridors])


def connected(n, edges):
    adjacent = [[] for _ in range(n*n)]
    for a, b in edges:
        adjacent[a].append(b)
        adjacent[b].append(a)
    pending, seen = [0], {0}
    while pending:
        for b in adjacent[pending.pop()]:
            if b not in seen:
                seen.add(b)
                pending.append(b)
    return len(seen) == n*n


class Deck:
    """Only the configured writer supplies edits. The caller persists the checkpoint."""
    def __init__(self, manifest):
        base = generate(manifest)
        self.profile = manifest["profile"]
        self.base = digest(base)
        self.size = manifest['size']
        self.edges = {tuple(edge) for edge in base['corridors']}
        self.head = self.base
        self.log = []

    def cursor(self):
        return [self.base, len(self.log), self.head]

    def page(self, cursor):
        if (type(cursor) is not list or len(cursor) != 3 or cursor[0] != self.base
                or type(cursor[1]) is not int or not 0 <= cursor[1] <= len(self.log)):
            raise ValueError('unknown cursor')
        index = cursor[1]
        prior = self.log[index-1][-1] if index else self.base
        if cursor[2] != prior:
            raise ValueError('history diverged')
        return [cursor, self.log[index:], self.cursor()]

    def remove(self, a, b):
        seq = len(self.log)+1
        if seq > MAX_EDITS or type(a) is not int or type(b) is not int or (a,b) not in self.edges:
            raise ValueError('invalid corridor removal')
        updated = self.edges - {(a,b)}
        if not connected(self.size, updated):
            raise ValueError('disconnected deck')
        head = digest(['remove/1', self.head, seq, a, b])
        self.log.append([seq, a, b, head])
        self.edges = updated
        self.head = head

    def inventory(self):
        if self.profile not in (WORKSHOP, LIFECYCLE):
            raise ValueError('workshop disabled, initialize a new directory with --workshop')
        from orbit_workshop import project
        return project(self.base, self.size, self.log, lifecycle=self.profile == LIFECYCLE)

    def production(self, action, panel, room):
        if self.profile not in (WORKSHOP, LIFECYCLE) or len(self.log) >= MAX_EDITS:
            raise ValueError('workshop disabled or history full')
        from orbit_workshop import validate
        validate(action, panel, room, self.size, lifecycle=self.profile == LIFECYCLE)
        self._append_production(action, panel, room)
        try:
            self.inventory()
        except Exception:
            self.log.pop()
            self.head = self.log[-1][-1] if self.log else self.base
            raise

    def _append_production(self, action, panel, room):
        if self.profile not in (WORKSHOP, LIFECYCLE):
            raise ValueError('workshop disabled')
        seq = len(self.log) + 1
        head = digest([self.profile, action, self.head, seq, panel, room])
        row = [seq, action, panel, room, head]
        self.log.append(row)
        self.head = head

    def apply(self, page):
        """Validate the entire response in isolation before advancing the local cursor."""
        if type(page) is not list or len(page) != 3:
            raise ValueError('invalid page')
        start, entries, end = page
        if (canonical(start) != canonical(self.cursor()) or type(entries) is not list
                or len(entries) + len(self.log) > MAX_EDITS):
            raise ValueError('stale or oversized page')
        trial = Deck.__new__(Deck)
        trial.profile = self.profile
        trial.base, trial.size, trial.head = self.base, self.size, self.head
        trial.edges, trial.log = self.edges.copy(), self.log.copy()
        for entry in entries:
            if type(entry) is not list or len(entry) not in (4, 5):
                raise ValueError('invalid edit')
            if len(entry) == 4:
                trial.remove(entry[1], entry[2])
            else:
                trial._append_production(entry[1], entry[2], entry[3])
            if canonical(entry) != canonical(trial.log[-1]):
                raise ValueError('inconsistent edit')
        if trial.profile in (WORKSHOP, LIFECYCLE):
            trial.inventory()
        if canonical(end) != canonical(trial.cursor()):
            raise ValueError('incomplete page')
        self.edges, self.log, self.head = trial.edges, trial.log, trial.head
