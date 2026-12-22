"""FS1-R5: two claimants, one durable successor and interrupted seal recovery."""
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from tempfile import TemporaryDirectory
import os
import subprocess
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from check_frame_coordination import setup, lengths
from check_frame_rejoin import connect
from check_live_votes import key, public, rejects, token_bytes
from core_wire import cbor, decode
from frame_stream_wire import FrameGroup, FrameProjection, binding
from ingress_wire import admit, close, sign
from segment_wire import SegmentWriter
from witness_wire import Group


def worker(root, mode):
    plan, fields, seeds, cert, snapshot = decode(sys.stdin.buffer.read())
    actor = connect(root, setup(root, plan, fields, list(map(key, seeds))))
    journal = actor.journal
    if mode == 'cut':
        assert journal.claim(1) == 2
        first = actor.replicas[0]
        install = first.install_only

        def stop(*args):
            install(*args)
            os._exit(96)

        first.install_only = stop
        actor.submit(journal.genesis, cert, snapshot)
        raise AssertionError('cut missed')
    try:
        assert journal.claim(2) == 3
    except ValueError as exc:
        assert str(exc) == 'stale coordinator'
        print('STALE')
        return
    assert journal.status() == (journal.genesis, True)
    cursor = actor.recover()
    assert cursor.start == 2 and actor.recover() == cursor
    print('RECOVERED')


def scenario(root):
    keys = [key(token_bytes(32)) for _ in range(9)]
    members = keys[4:7]
    plan = [token_bytes(32), *map(public, keys[:4])]
    fields = [binding(plan), 'A', list(map(public, members)), list(map(public, keys[7:]))]
    source = setup(root, plan, fields, members, True)
    actor = connect(root, source)
    journal = actor.journal
    rejects('coordinator term', journal.claim, True)
    assert journal.claim(0) == 1
    rejects('already claimed', journal.claim, 1)
    rejects('stale coordinator', source.recover)
    cursor = journal.genesis
    view = FrameProjection(plan, FrameGroup(fields, cursor))
    writer = SegmentWriter(view.group, keys[7], root/'writer', actor.vote, view)
    peers = [0, 1, 2]
    assert writer.recover(1, peers) == 0
    packets = [sign(Group(fields), keys[0], 0, 1, 1, 'take', 0)]
    writer.propose(admit(packets), peers)
    writer.propose(close(1, packets), peers)
    header, body = writer.seal(peers)
    target, _ = actor.replicas[0].verify(cursor, header)
    payload = cbor([plan, fields, [k.private_bytes_raw() for k in members], writer.commit, body])

    def spawn(mode):
        return subprocess.run([sys.executable, '-B', str(Path(__file__).resolve()), str(root), mode],
                              input=payload, stdout=subprocess.PIPE, timeout=30)

    assert spawn('cut').returncode == 96
    assert journal.status() == (cursor, True) and journal.current_term() == 2
    rejects('stale coordinator', actor.recover)
    rejects('stale coordinator', actor.vote, 0, b'', None)
    rejects('stale coordinator', actor.submit, cursor, writer.commit, body)
    rejects('stale coordinator', actor.rejoin, 0)
    assert lengths(root, cursor) == [3, 3, 3]
    with ThreadPoolExecutor(2) as pool:
        results = list(pool.map(spawn, ['claim', 'claim']))
    assert all(r.returncode == 0 for r in results)
    assert sorted(r.stdout.strip() for r in results) == [b'RECOVERED', b'STALE']
    assert journal.current_term() == 3 and journal.status() == (target, False)
    assert lengths(root, cursor) == [0, 0, 0]
    rejects('stale coordinator', actor.submit, cursor, writer.commit, body)
    fresh = connect(root, setup(root, plan, fields, members))
    rejects('stale coordinator', fresh.recover)
    assert fresh.journal.claim(3) == 4
    assert fresh.submit(cursor, writer.commit, body) == target
    assert all(r.cursor == target and r.base == body for r in fresh.replicas)
    print('PASS: FS1-R5 process cut 96, two candidates, one recovery, terms 1 through 4')
    print('PASS: stale vote, submit, rejoin and cleanup blocked, all three snapshots match')


if __name__ == '__main__':
    if not __debug__:
        raise RuntimeError('requires assertions')
    if len(sys.argv) == 3:
        worker(Path(sys.argv[1]), sys.argv[2])
    else:
        with TemporaryDirectory() as folder:
            scenario(Path(folder))
