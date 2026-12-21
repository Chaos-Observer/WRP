"""Verify a bounded F2 certificate trace and export a read-only JSON projection."""
import argparse
import json
from pathlib import Path
import re
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'conformance'), str(ROOT)]

from ingress_wire import array, cbor, decode, replay
from witness_wire import Group
from wrp.witness import require


def unpack(text):
    require(type(text) is str and len(text) <= 131072 and re.fullmatch('[a-f0-9]+', text), 'hex')
    return decode(bytes.fromhex(text))


def operation(row, status):
    actor, op, tick, action, target = row[:5]
    # Operation numbers may exceed JavaScript's safe integer range.
    return dict(actor=actor, id=str(op), tick=tick, action=action, target=target, status=status)


def project(data, expected_root):
    require(type(data) is dict and set(data) == {'root', 'binding', 'commits', 'reports'}, 'envelope')
    require(data['root'] == expected_root, 'root pin')
    plan, fields = array(unpack(data['binding']), 2)
    group = Group(fields)
    commits = data['commits']
    require(type(commits) is list and 1 <= len(commits) <= 256, 'trace size')
    snapshots = []
    previous, last_term = [], 0
    for raw in commits:
        term, history, votes = array(unpack(raw), 3)
        root = group.certificate(term, history, votes).hex()
        require(history[:len(previous)] == previous, 'history changed')
        require(term >= last_term and (term > last_term or len(history) > len(previous)), 'progress')
        state, events = replay(plan, group, history)
        scene = state.scene
        operations = [operation(row, row[5]) for row in scene.receipts]
        operations.extend(operation(row, 'ADMITTED') for row in state.pending)
        snapshots.append(dict(
            term=str(term), entries=len(history), root=root,
            signers=sorted(group.members.index(v[0]) for v in votes),
            closed=scene.tick, budget=scene.budget, owners=list(scene.items),
            alive=list(scene.alive), revoked=scene.revoked, operations=operations))
        previous, last_term = history, term
    require(root == expected_root, 'final root')
    # Reports are unsigned comparisons, never used as the source of state.
    expected = cbor([term, term, state.snapshot(), events]).hex()
    require(data['reports'] == [expected] * 3, 'reports')
    return dict(schema='wrp.f2.projection/1', region=fields[1],
                config=group.config.hex(), finalRoot=root, snapshots=snapshots)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('evidence', type=Path)
    parser.add_argument('expected_root')
    args = parser.parse_args()
    with args.evidence.open('rb') as f:
        raw = f.read(8_388_609)
    require(len(raw) <= 8_388_608, 'evidence size')
    result = project(json.loads(raw), args.expected_root)
    print(json.dumps(result, sort_keys=True, separators=(',', ':')))


if __name__ == '__main__':
    main()
