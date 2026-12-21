"""Small executable model for the WRP v0.6 item interaction draft.

This checks local semantic examples. It is not a wire protocol or a distributed
database implementation.
"""
from dataclasses import dataclass
import hashlib
import json
import threading
import unittest
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from wrp.replay import classify, Outcome


def digest(value):
    raw = json.dumps(value, sort_keys=True, separators=(",", ":")).encode()
    return hashlib.sha256(raw).hexdigest()


@dataclass
class Item:
    owner: str
    container: str
    version: int = 0
    quantity: int = 1
    unit: str = "each"
    state: str = "ACTIVE"


class Inventory:
    def __init__(self):
        self.items = {}
        self.capacity = {}
        self.used = {}
        self.decisions = {}
        self.lock = threading.Lock()

    def _apply(self, actor, operation, command, action):
        key = (actor, operation)
        command_digest = digest(command)
        with self.lock:
            old = self.decisions.get(key)
            outcome = classify(command_digest, old[0] if old else None, absence_proven=True)
            if outcome == Outcome.REPLAY:
                return old[1]
            if outcome != Outcome.NEW:
                return outcome.value
            result = action()
            self.decisions[key] = (command_digest, result)
            return result

    def move(self, actor, operation, item_id, target, expected_version):
        cmd = {"action": "Move", "item": item_id, "target": target,
               "expected_version": expected_version}

        def action():
            item = self.items[item_id]
            if item.state != "ACTIVE":
                return "NOT_ACTIVE"
            if item.version != expected_version:
                return "STALE_VERSION"
            if target not in self.capacity:
                return "UNKNOWN_CONTAINER"
            source = item.container
            if source == target:
                return "COMMITTED"
            if self.used[target] + item.quantity > self.capacity[target]:
                return "NO_CAPACITY"
            self.used[source] -= item.quantity
            self.used[target] += item.quantity
            item.container = target
            item.version += 1
            return "COMMITTED"

        return self._apply(actor, operation, cmd, action)

    def accept_trade(self, actor, operation, trade_id, buyer, expected_version):
        cmd = {"action": "AcceptTrade", "trade": trade_id, "buyer": buyer,
               "expected_version": expected_version}

        def action():
            offer = self.offers.get(trade_id)
            if offer is None or offer["state"] != "OPEN":
                return "OFFER_CLOSED"
            item = self.items[offer["item"]]
            if item.version != expected_version:
                return "STALE_VERSION"
            if item.owner != offer["seller"]:
                return "DENIED"
            item.owner = buyer
            item.version += 1
            offer["state"] = "SETTLED"
            return "COMMITTED"

        return self._apply(actor, operation, cmd, action)

    def open_trade(self, trade_id, item_id, seller):
        if not hasattr(self, "offers"):
            self.offers = {}
        item = self.items[item_id]
        if item.owner != seller or item.state != "ACTIVE":
            return "DENIED"
        self.offers[trade_id] = {"item": item_id, "seller": seller,
                                 "state": "OPEN"}
        return "OPEN"


class ItemInteractionTests(unittest.TestCase):
    def setUp(self):
        self.inv = Inventory()
        self.inv.capacity = {"bag-a": 4, "bag-b": 2, "floor": 10}
        self.inv.used = {"bag-a": 1, "bag-b": 0, "floor": 0}
        self.inv.items["ore-1"] = Item("alice", "bag-a", quantity=1,
                                      unit="ore")

    def test_move_is_idempotent_and_versioned(self):
        self.assertEqual(self.inv.move("alice", "op-1", "ore-1", "bag-b", 0),
                         "COMMITTED")
        self.assertEqual(self.inv.move("alice", "op-1", "ore-1", "bag-b", 0),
                         "COMMITTED")
        self.assertEqual(self.inv.items["ore-1"].container, "bag-b")
        self.assertEqual(self.inv.items["ore-1"].version, 1)
        self.assertEqual(self.inv.used, {"bag-a": 0, "bag-b": 1, "floor": 0})

    def test_same_key_different_content_conflicts(self):
        self.inv.move("alice", "op-1", "ore-1", "bag-b", 0)
        self.assertEqual(self.inv.move("alice", "op-1", "ore-1", "floor", 0),
                         "ID_CONFLICT")
        self.assertEqual(self.inv.items["ore-1"].container, "bag-b")

    def test_noop_move_into_full_same_container_succeeds_without_version_bump(self):
        self.inv.capacity["bag-a"] = 1
        self.assertEqual(self.inv.move("alice", "op-noop", "ore-1", "bag-a", 0),
                         "COMMITTED")
        self.assertEqual(self.inv.items["ore-1"].version, 0)
        self.assertEqual(self.inv.used["bag-a"], 1)

    def test_stale_version_and_capacity_reject_without_mutation(self):
        self.assertEqual(self.inv.move("alice", "op-old", "ore-1", "floor", 9),
                         "STALE_VERSION")
        self.inv.items["heavy"] = Item("bob", "floor", quantity=3, unit="ore")
        self.inv.used["bag-b"] = 0
        self.inv.capacity["bag-b"] = 2
        before = (self.inv.items["heavy"].container, dict(self.inv.used))
        self.assertEqual(self.inv.move("bob", "op-heavy", "heavy", "bag-b", 0),
                         "NO_CAPACITY")
        self.assertEqual((self.inv.items["heavy"].container, self.inv.used), before)

    def test_competing_trade_accepts_settle_once(self):
        self.assertEqual(self.inv.open_trade("trade-1", "ore-1", "alice"), "OPEN")
        results = []
        barrier = threading.Barrier(3)

        def accept(buyer):
            barrier.wait()
            results.append(self.inv.accept_trade(buyer, f"accept-{buyer}",
                                                 "trade-1", buyer, 0))

        threads = [threading.Thread(target=accept, args=(buyer,))
                   for buyer in ("bob", "carol")]
        for thread in threads:
            thread.start()
        barrier.wait()
        for thread in threads:
            thread.join()
        self.assertEqual(results.count("COMMITTED"), 1)
        self.assertEqual(results.count("OFFER_CLOSED"), 1)
        self.assertIn(self.inv.items["ore-1"].owner, {"bob", "carol"})
        self.assertEqual(self.inv.items["ore-1"].version, 1)


if __name__ == "__main__":
    unittest.main(verbosity=2)
