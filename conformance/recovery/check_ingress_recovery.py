"""Enumerate W1 intersections and ambiguous replies for open and closed F2 frames."""
from itertools import combinations, product
from pathlib import Path
from tempfile import TemporaryDirectory
import sys
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from check_ingress import setup
from check_live_votes import Coordinator, cbor, decode, rejects
from ingress_wire import admit, close, process, receipt, replay, sign


def exercise(root, original, recovery, phase, copies):
    def invoke(i, mode, raw=None):
        return process(root/str(i), cbor([mode, raw]))

    for i in range(3):
        (root/str(i)).mkdir()
    keys, plan, group = setup([invoke(i, 'new') for i in range(3)])
    for i in range(3):
        assert invoke(i, 'bind', cbor([plan, decode(group.fields)])) == group.config

    def request(i, raw):
        ok, reply = decode(invoke(i, 'vote', raw))
        if not ok:
            raise ValueError(reply)
        return reply

    def writer(index):
        return Coordinator(group, keys[4+index], root/f'writer{index}', request,
                           lambda h: replay(plan, group, h))

    p = sign(group, keys[0], 0, 1, 1, 'take', 0)
    entries = [admit([p]), close(1, [p])]
    a = writer(0)
    a.recover(1, original)
    if phase:
        a.propose(entries[0], original)
    term, prior, proof = decode(a.commit)
    raw = group.request(a.key, term, 'append', prior+[entries[phase]], proof)
    # No replies reach the old writer. Exactly 'copies' durable writes took place.
    for i in original[:copies]:
        request(i, raw)
    b = writer(1)
    adopted = b.recover(2, recovery)
    seen = bool(set(original[:copies]).intersection(recovery))
    assert adopted == phase + int(seen)
    if copies == 2:
        assert adopted == phase+1
    rejects('stale', request, next(iter(set(original).intersection(recovery))), raw)
    if adopted == 0:
        rejects('missing', receipt, plan, group, b.commit, p)
    else:
        expected = 'ADMITTED' if adopted == 1 else 'ACQUIRED'
        assert receipt(plan, group, b.commit, p) == expected
    # Resubmit only missing entries. A retry must never consume the second unit.
    for entry in entries[adopted:]:
        b.propose(entry, recovery)
    assert receipt(plan, group, b.commit, p) == 'ACQUIRED'
    state, _ = replay(plan, group, decode(b.commit)[1])
    assert state.scene.budget == 1 and len(state.scene.receipts) == 1
    return int(seen)


if __name__ == '__main__':
    if not __debug__:
        raise RuntimeError('requires assertions')
    pairs = list(combinations(range(3), 2))
    counts = [0, 0, 0]
    for old, new, phase, copies in product(pairs, pairs, range(2), range(3)):
        with TemporaryDirectory() as tmp:
            counts[copies] += exercise(Path(tmp), old, new, phase, copies)
    assert counts == [0, 12, 18]
    print('PASS: F2 54 takeover cases, adopted with 0/1/2 writes:', counts, 'out of 18 each')
