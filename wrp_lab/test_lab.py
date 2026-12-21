"""Wire rejection and domain boundary tests."""
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
import cbor2
from cryptography.exceptions import InvalidSignature
from .wire import decode, encode, public, verify, seal, digest
from .domain import setup, apply


class Checks(unittest.TestCase):
    def test_auth(self):
        seed = bytes(range(32))
        key = public(seed)
        nonce = bytes(reversed(range(32)))
        msg = dict(kind="request", nonce=nonce, actor="a",
                   command={"action": "Start", "version": 17, "op": "test"})
        packet = decode(encode(seal(seed, msg)))
        self.assertEqual(verify(key, packet, "request", nonce), msg)
        with self.assertRaises(InvalidSignature):
            verify(public(bytes(32)), packet, "request", nonce)
        with self.assertRaises(ValueError):
            verify(key, packet, "request", bytes(32))
        packet["body"]["command"]["version"] = 18
        with self.assertRaises(InvalidSignature):
            verify(key, packet, "request", nonce)

    def test_canonical(self):
        self.assertEqual(encode({"z": 0, "a": 17}).hex(), "a2616111617a00")
        for raw in ("a2616101616102", "a161611800", "bf616101ff", "a000", "a16161f5"):
            with self.assertRaises((ValueError, cbor2.CBORDecodeError)):
                decode(bytes.fromhex(raw))

    def test_authority_and_cost(self):
        with TemporaryDirectory() as folder:
            path = Path(folder) / "world.db"
            setup(path)
            for i in range(3):
                key = str(i)
                task = apply(path, "a", dict(action="Start", version=17, op=key))["task"]
                req = dict(action="Finish", op="done"+key, task=task,
                           result=digest(["trial", task, 17]))
                self.assertEqual(apply(path, "b", req)["status"], "DENIED")
                bad = req | {"op": "bad"+key, "result": bytes(32)}
                self.assertEqual(apply(path, "a", bad)["status"], "BAD_RESULT")
                self.assertEqual(apply(path, "a", req)["cost"], 3)
            self.assertEqual(apply(path, "a", dict(action="Start", version=17,
                                                   op="four"))["status"], "BUDGET")
            self.assertEqual(apply(path, "b", dict(action="Lookup", op="0"))["status"], "UNKNOWN")


if __name__ == "__main__":
    unittest.main()
