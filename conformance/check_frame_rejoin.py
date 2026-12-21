"""FS1-R4: fixed identities, delayed witness, rotating majority and restart."""
from pathlib import Path
from tempfile import TemporaryDirectory
import os
import subprocess
import sys

from check_frame_coordination import setup, lengths
from check_live_votes import key, public, rejects, token_bytes
from core_wire import cbor, decode
from frame_coordination import FrameCoordinator
from frame_rejoin import QuorumFrameCoordinator
from frame_stream_wire import FrameGroup, FrameProjection, binding
from ingress_wire import admit, close, sign
from segment_wire import SegmentWriter
from witness_wire import Group
from wrp.segments import state_hash


def connect(root, source, offline=None):
    slots = list(source.replicas)
    if offline is not None:
        slots[offline] = None
    return QuorumFrameCoordinator(root/'handoff.db', source.archives, slots)


def cut(root):
    plan, fields, seeds = decode(sys.stdin.buffer.read())
    actor = connect(root, setup(root, plan, fields, list(map(key, seeds))))
    replica = actor.replicas[2]
    original = replica.install_only

    def interrupt(*args):
        original(*args)
        os._exit(95)

    replica.install_only = interrupt
    actor.rejoin(2)
    raise AssertionError('no exit')


def scenario(root):
    keys = [key(token_bytes(32)) for _ in range(9)]
    members = keys[4:7]
    plan = [token_bytes(32), *map(public, keys[:4])]
    fields = [binding(plan), 'A', list(map(public, members)), list(map(public, keys[7:]))]
    source = setup(root, plan, fields, members, True)
    path = root/'handoff.db'
    a, b, c = source.replicas
    rejects('install quorum', FrameCoordinator, path, source.archives, [a, b, None])
    rejects('install quorum', QuorumFrameCoordinator, path, source.archives, [a, None, None])
    rejects('replica binding', QuorumFrameCoordinator, path, source.archives, [a, a, None])
    rejects('replica binding', QuorumFrameCoordinator, path, source.archives, [b, a, None])
    genesis = a.cursor

    def seal(actor, tick):
        cursor, pending = actor.journal.status()
        assert not pending
        base = actor.participants[0].base
        projection = FrameProjection(plan, FrameGroup(fields, cursor), base,
                                     state_hash(base) if base else None)
        writer = SegmentWriter(projection.group, keys[7], root/f'w{tick}', actor.vote, projection)
        peers = [0, 1, 2]
        assert writer.recover(1, peers) == 0
        packet = sign(Group(fields), keys[0], 0, tick, tick, 'take', 0)
        writer.propose(admit([packet]), peers)
        writer.propose(close(tick, [packet]), peers)
        header, body = writer.seal(peers)
        target = actor.submit(cursor, writer.commit, body)
        assert actor.participants[0].verify(cursor, header)[0] == target
        return target, body

    pair = connect(root, source, 2)
    # Remove the offline catalog from the live path for the whole outage.
    catalog = root/'2'/'catalog.db'
    unavailable = catalog.with_suffix('.offline')
    catalog.rename(unavailable)
    try:
        steps = [seal(pair, i) for i in (1, 2, 3)]
    finally:
        unavailable.rename(catalog)
    target, snapshot = steps[-1]
    assert c.cursor == genesis and a.cursor == b.cursor == target
    actor = connect(root, source)
    rejects('journal cursor', actor.vote, 2, b'', None)
    with actor.archives[1].transaction() as db:
        raw = db.execute('SELECT certificate FROM full_segments WHERE start=0').fetchone()[0]
        db.execute('UPDATE full_segments SET certificate=? WHERE start=0', (b'bad',))
    rejects('archive durability', actor.rejoin, 2)
    assert c.cursor == genesis
    with actor.archives[1].transaction() as db:
        db.execute('UPDATE full_segments SET certificate=? WHERE start=0', (raw,))
    payload = cbor([plan, fields, [k.private_bytes_raw() for k in members]])
    result = subprocess.run([sys.executable, '-B', str(Path(__file__).resolve()), str(root)],
                            input=payload, timeout=25)
    assert result.returncode == 95, result.returncode
    source = setup(root, plan, fields, members)
    actor = connect(root, source)
    assert actor.replicas[2].cursor == steps[0][0]
    assert actor.rejoin(2, limit=1) == steps[1][0]
    rejects('journal cursor', actor.vote, 2, b'', None)
    assert actor.rejoin(2) == actor.rejoin(2) == target
    assert actor.replicas[2].base == snapshot
    # The just-recovered witness is essential for the next quorum.
    rotated = connect(root, source, 0)
    final, body = seal(rotated, 4)
    assert actor.replicas[0].cursor == target
    assert actor.rejoin(0) == final
    assert all(r.cursor == final and r.base == body for r in actor.replicas)
    assert all(lengths(root, pos) == [0, 0, 0] for pos in [genesis, *(x[0] for x in steps)])
    print('PASS: FS1-R4 3 seals without member 2, corrupt archive blocked, process cut 95')
    print('PASS: bounded catch-up, stale voter refused, members 1+2 sealed, all converged', final.start)


if __name__ == '__main__':
    if not __debug__:
        raise RuntimeError('requires assertions')
    if len(sys.argv) == 2:
        cut(Path(sys.argv[1]))
    else:
        with TemporaryDirectory() as tmp:
            scenario(Path(tmp))
