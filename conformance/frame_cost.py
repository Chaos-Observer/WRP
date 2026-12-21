"""Paired archive replay measurements. No network, real signed FS1 fixtures."""
from pathlib import Path
from tempfile import TemporaryDirectory
from time import perf_counter_ns
from statistics import median
import json
import platform
import sys

from check_live_votes import key, public, token_bytes
from core_wire import cbor, decode
from frame_archive import FrameArchive
from frame_retention import verify_prefix
from frame_stream_wire import FrameGroup, FrameProjection, binding
from ingress_wire import admit, close, sign
from segment_wire import seal_bytes
from witness_wire import Group, VOTE
from wrp.segments import state_hash
from wrp.witness import head, require


def reference(store, db, segment, header):
    """Replay a contiguous sealed prefix in one archive transaction."""
    active, _ = store._load(db)
    require(segment.start < active.group.cursor.start, 'sealed history required')
    cursor, expected = store.genesis, None
    for position, terminal in db.execute('SELECT position,header FROM seals ORDER BY position'):
        row = db.execute('SELECT certificate,base FROM full_segments WHERE start=?',
                         (cursor.start,)).fetchone()
        require(row is not None, 'history required')
        raw, base = row
        group = FrameGroup(store.fields, cursor)
        require(group.header(raw) == terminal, 'archive header')
        trial = FrameProjection(store.plan, group, base, expected)
        trial(decode(raw)[1])
        following, expected = store.verify(cursor, terminal)
        require(trial.sealed and following.start == position and
                state_hash(trial.snapshot(trial)) == expected, 'archive replay')
        if cursor == segment:
            return terminal == header
        cursor = following
    return False


def fixture(root, sizes, measure):
    keys = [key(token_bytes(32)) for _ in range(9)]
    plan = [token_bytes(32), *map(public, keys[:4])]
    fields = [binding(plan), 'A', list(map(public, keys[4:7])), list(map(public, keys[7:]))]
    origin = Group(fields)
    path = root/'archive.db'
    store = FrameArchive(path, plan, fields, create=True)
    cursor, snapshot = store.genesis, None
    for tick in range(1, max(sizes)+1):
        group = FrameGroup(fields, cursor)
        trial = FrameProjection(plan, group, snapshot, state_hash(snapshot) if snapshot else None)
        actions = [sign(origin, keys[0], 0, tick, tick, 'take', 0)]
        entries = [admit(actions), close(tick, actions)]
        trial(entries)
        snapshot = trial.snapshot(trial)
        entries.append(seal_bytes(cursor, entries, snapshot))
        body = [cursor.config, 1, len(entries), head(cursor.config, entries)]
        proof = [[public(k), body, k.sign(VOTE+cbor(body))] for k in keys[4:6]]
        cert = cbor([1, entries, proof])
        header = group.header(cert)
        start = perf_counter_ns()
        require(store.publish(cursor, cert), 'publish')
        publish = perf_counter_ns()-start
        if tick in sizes:
            measure(tick, store, cursor, header, path, publish)
        cursor, _ = store.verify(cursor, header)


def benchmark(root):
    rows = []

    def sample(n, store, cursor, header, path, publish):
        times = {'reference': [], 'optimized': []}
        for i in range(8):
            pair = [('reference', reference), ('optimized', verify_prefix)]
            for label, check in (pair if i%2 == 0 else reversed(pair)):
                t = perf_counter_ns()
                with store.transaction() as db:
                    require(check(store, db, cursor, header), 'prefix')
                if i:
                    times[label].append(round((perf_counter_ns()-t)/1e6, 3))
        row = dict(seals=n, archive_bytes=path.stat().st_size, publish_ms=round(publish/1e6,3),
                   reference_ms=median(times['reference']), optimized_ms=median(times['optimized']),
                   samples=times)
        rows.append(row)
        print(n, row['reference_ms'], row['optimized_ms'], row['archive_bytes'], flush=True)

    fixture(root, [1, 8, 16, 32, 64, 128], sample)
    return dict(schema='wrp.fs1.cost/1', python=platform.python_version(),
                system=platform.system(), rows=rows)


if __name__ == '__main__':
    with TemporaryDirectory() as tmp:
        result = benchmark(Path(tmp))
    with Path(sys.argv[1]).open('x', encoding='utf8') as out:
        json.dump(result, out, indent=2)
