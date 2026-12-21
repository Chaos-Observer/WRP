"""Verify a self-contained local experiment, without requiring the server."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from wrp_runtime.live_room import (Group, FrameGroup, FrameProjection, Segment,
                                    binding, receipts, state_hash, verifier)
from core_wire import decode
from frame_fence import inspect_grant, check_acks
from witness_wire import array
from wrp.witness import require


def verify_room(data):
    meta, records = array(decode(data), 2)
    tag, plan, fields, authority, raw, acks, count = array(decode(meta), 7)
    require(tag == 'WRP-ROOM-1' and type(count) is int and 1 <= count <= 20
            and type(records) is list and count == len(records), 'record count')
    group = Group(fields)
    require(binding(plan) == fields[0], 'plan')
    inspect_grant(authority, group, raw)
    check_acks(group, raw, acks)
    cursor = Segment.genesis(group.config)
    base = expected = None
    for tick, entry in enumerate(records, 1):
        point, archived, installed = array(decode(entry), 3)
        config, start, cert, snapshot = array(decode(point), 4)
        require(type(start) is int and cursor == Segment(config, start), 'chain')
        members = receipts(group, raw, 'archive', point, archived, 2)
        require(receipts(group, raw, 'install', point, installed, 2) == members, 'members')
        segment = FrameGroup(fields, cursor)
        header = segment.header(cert)
        view = FrameProjection(plan, segment, base, expected)
        history = array(decode(cert), 3)[1]
        array(history, 3)
        state, results = view(history[:2])
        require(state.inbox.scene.tick == tick and view.snapshot(view) == snapshot, 'replay')
        view(history)
        cursor, expected = verifier(fields)(cursor, header)
        require(expected == state_hash(snapshot), 'digest')
        base = snapshot
    return state.inbox.scene, expected.hex()


if __name__ == '__main__':
    with Path(sys.argv[1]).open('rb') as f:
        scene, digest = verify_room(f.read(65537))
    print('PASS', scene.tick, 'frames, owners', scene.items, 'budget', scene.budget, digest)
