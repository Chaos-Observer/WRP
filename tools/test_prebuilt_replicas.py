"""Offline checks of the opt-in, space-constrained replica verification path."""
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock

from verify_rust_replica_multihost import digest, install_replicas, workshop_placement


class WorkshopPlacement(unittest.TestCase):
    def setUp(self):
        self.records = [dict(address=f'host-{i}', ssh_host_key_sha256=f'pin-{i}', architecture=a)
                        for i, a in enumerate(('aarch64', 'x86_64'))]

    def test_default_requires_two_distinct_remote_hosts(self):
        self.assertEqual(workshop_placement(self.records), self.records)
        for field in ('address', 'ssh_host_key_sha256'):
            duplicate = dict(self.records[1])
            duplicate[field] = self.records[0][field]
            with self.assertRaises(ValueError):
                workshop_placement([self.records[0], duplicate])

    def test_two_host_fallback_is_explicit_and_unambiguous(self):
        self.assertEqual(workshop_placement(self.records, 'x86_64'), [self.records[1]] * 2)
        with self.assertRaises(ValueError):
            workshop_placement(self.records, 'unsupported')
        self.records[1]['architecture'] = 'aarch64'
        with self.assertRaises(ValueError):
            workshop_placement(self.records, 'aarch64')


class ReplicaUpload(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.remote = Mock(directory='/test', record={'architecture': 'aarch64'})
        self.payload = b'\x7fELF\x02\x01' + bytes(12) + bytes([183]) + bytes(45)
        self.binary = self.root / 'aarch64-unknown-linux-musl/debug/wrp-world-replica'
        self.binary.parent.mkdir(parents=True)
        self.binary.write_bytes(self.payload)

    def test_matches_selected_arch_and_digest_before_chmod(self):
        expected = digest(self.payload)
        self.remote.command.side_effect = [(0, b''), (0, expected.encode() + b'  file')]
        result = install_replicas(self.remote, self.root, ['world'])
        self.assertEqual(result['verified_sha256'], {self.binary.name: expected})
        self.assertEqual(self.remote.sftp.putfo.call_args.args[0].getvalue(), self.payload)
        self.remote.sftp.chmod.assert_called_with('/test/target/debug/' + self.binary.name, 0o700)

    def test_rejects_wrong_architecture_before_transfer(self):
        self.remote.command.return_value = (0, b'')
        self.binary.write_bytes(self.payload[:18] + bytes([62]) + self.payload[19:])
        with self.assertRaisesRegex(RuntimeError, 'wrong ELF'):
            install_replicas(self.remote, self.root, ['world'])
        self.remote.sftp.putfo.assert_not_called()

    def test_rejects_corruption_before_execution(self):
        self.remote.command.side_effect = [(0, b''), (0, b'0' * 64 + b'  file')]
        with self.assertRaisesRegex(RuntimeError, 'upload mismatch'):
            install_replicas(self.remote, self.root, ['world'])
        self.remote.sftp.chmod.assert_called_once_with('/test/target/debug/' + self.binary.name, 0o600)


if __name__ == '__main__':
    unittest.main()
