"""Run the same decision sequence through two domain adapters."""
import json
from pathlib import Path
import sys
from tempfile import TemporaryDirectory

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from check_items import Inventory, Item
from wrp import Workshop
from wrp.replay import classify


class Craft:
    def __init__(self, root):
        self.path = root / 'world'
        self.port = Workshop.create(self.path)
        self.accepted = set()

    def release(self):
        self.port.cancel('first')
        self.port = Workshop(self.path)

    def submit(self, key, variant):
        before = self.port.history()
        receipt = self.port.craft(key, 2 if variant == 'changed' else 1)
        after = self.port.history()
        state = receipt['decision']
        if state == 'RESERVED' and len(after) > len(before):
            self.accepted.add(receipt['position'])
        return {'RESERVED':'ACCEPT', 'INSUFFICIENT_QUANTITY':'REJECT'}.get(state, state), len(self.accepted)

    def fingerprint(self):
        return self.port.status(), self.port.history()


class Move:
    def __init__(self):
        self.inv = Inventory()
        self.inv.items['item'] = Item('alice', 'origin')
        self.inv.capacity = {'origin':1, 'dest':1, 'blocked':0}
        self.inv.used = {'origin':1, 'dest':0, 'blocked':0}

    def release(self):
        self.inv.capacity['blocked'] = 1

    def submit(self, key, variant):
        dest, version = {'original':('dest', 0), 'changed':('blocked', 0),
                         'blocked':('blocked', 1)}[variant]
        result = self.inv.move('alice', key, 'item', dest, version)
        return {'COMMITTED':'ACCEPT', 'NO_CAPACITY':'REJECT'}.get(result, result), self.inv.items['item'].version

    def fingerprint(self):
        return self.inv.items['item'].container, dict(self.inv.used), dict(self.inv.decisions)


def run(adapter, sequence):
    seen = set()
    for rule, key, variant, decision, effects in sequence:
        before = adapter.fingerprint()
        actual = adapter.submit(key, variant)
        assert actual == (decision, effects), (type(adapter).__name__, rule, actual)
        if key in seen:
            assert before == adapter.fingerprint(), (rule, 'retry changed state')
        elif decision == 'REJECT':
            adapter.release()
        seen.add(key)


if __name__ == '__main__':
    path = Path(__file__).resolve().parents[2]/'specs/v0.6/replay-1.json'
    vectors = json.loads(path.read_bytes())
    for rule, incoming, stored, proven, expected in vectors['lookup']:
        assert classify(incoming, stored, absence_proven=proven).value == expected, rule
    with TemporaryDirectory() as folder:
        run(Craft(Path(folder)), vectors['sequence'])
        run(Move(), vectors['sequence'])
    print('PASS: wrp-replay/1 lookup R1-R4, craft and move R1-R3/R5')
