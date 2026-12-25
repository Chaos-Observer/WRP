import base64
import json
import tempfile
import unittest
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from tools.release import sign_manifest


class SignedManifestTests(unittest.TestCase):
    def test_create_and_verify_binds_inventory_and_publisher(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory) / "release"
            root.mkdir()
            (root / "README.md").write_text("WRP preview\n", encoding="utf-8")
            (root / "bin").mkdir()
            (root / "bin" / "wrp-node").write_bytes(b"node\x00")
            key = Ed25519PrivateKey.generate()
            private = Path(directory) / "publisher.key"
            private.write_bytes(
                key.private_bytes(
                    serialization.Encoding.Raw,
                    serialization.PrivateFormat.Raw,
                    serialization.NoEncryption(),
                )
            )
            manifest = Path(directory) / "release.json"
            args = type(
                "Args",
                (),
                {
                    "release_dir": str(root),
                    "output": str(manifest),
                    "release": "0.1.0-alpha.14",
                    "commit": "a" * 40,
                    "build_epoch": 1_735_689_600,
                    "private_key": str(private),
                },
            )()
            self.assertEqual(sign_manifest.create(args), 0)
            check = type(
                "Args",
                (),
                {"release_dir": str(root), "manifest": str(manifest), "public_key": None},
            )()
            self.assertEqual(sign_manifest.verify(check), 0)
            document = json.loads(manifest.read_text(encoding="utf-8"))
            self.assertEqual(document["profile"], sign_manifest.PROFILE)
            self.assertEqual(len(document["artifacts"]), 2)

            (root / "README.md").write_text("tampered\n", encoding="utf-8")
            with self.assertRaises(ValueError):
                sign_manifest.verify(check)

    def test_signature_and_unknown_profile_fail_closed(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory) / "release"
            root.mkdir()
            (root / "file").write_bytes(b"x")
            path = Path(directory) / "manifest.json"
            path.write_text(
                json.dumps(
                    {
                        "profile": "wrp.unknown/1.0.0",
                        "publisher_key": "00" * 32,
                        "signature": base64.b64encode(b"bad").decode("ascii"),
                        "artifacts": [],
                    }
                ),
                encoding="utf-8",
            )
            with self.assertRaises(ValueError):
                sign_manifest.verify(
                    type("Args", (), {"release_dir": str(root), "manifest": str(path), "public_key": None})()
                )


if __name__ == "__main__":
    unittest.main()
