"""Offline checks of the opt-in, space-constrained replica verification path."""

from contextlib import redirect_stderr, redirect_stdout
import io
import json
import os
import sys
import tarfile
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

import verify_rust_replica_multihost as runner

from verify_rust_replica_multihost import digest, install_replicas, workshop_placement


class FailureContextTests(unittest.TestCase):
    def test_election_summary_keeps_only_fixed_member_states(self):
        failure = runner.ElectionFailure({
            1: "process-exited", 2: "no-quorum", 3: "request-timeout",
            4: "secret-address", "secret-member": "private",
        })
        self.assertEqual(
            runner.failure_context(failure),
            {
                "kind": "leader-election-timeout",
                "members": [
                    {"member": 1, "state": "process-exited"},
                    {"member": 2, "state": "no-quorum"},
                    {"member": 3, "state": "request-timeout"},
                ],
            },
        )
        self.assertNotIn("secret", json.dumps(runner.failure_context(failure)))

    def test_arbitrary_exception_messages_are_not_retained(self):
        context = runner.failure_context(RuntimeError("private endpoint and credentials"))
        self.assertEqual(context, {"kind": "runtime-error", "code": "runtime-error"})
        self.assertNotIn("private", json.dumps(context))


class ClientFailureTests(unittest.TestCase):
    def test_failure_codes_do_not_publish_client_diagnostics(self):
        for code, text, expected in (
            (1, '{"error":"offline","input":"private"}', "quorum-read-unavailable"),
            (1, '{"outcome":"unknown_if_sent","input":"private"}', "submission-uncertain"),
            (1, '{"error":"private"}', "client-rejected"),
            (124, 'private', "client-deadline"),
            (1, 'private', "client-exit"),
        ):
            result = Mock(stderr=text.encode(), returncode=code)
            failure = runner.ClientFailure("group", result, "offline")
            self.assertEqual(failure.reason, expected)
            self.assertEqual(vars(failure), {"phase": "group", "reason": expected})
            self.assertNotIn("private", str(failure))


class WorkshopPlacement(unittest.TestCase):
    def setUp(self):
        self.records = [
            dict(address=f"host-{i}", ssh_host_key_sha256=f"pin-{i}", architecture=a)
            for i, a in enumerate(("aarch64", "x86_64"))
        ]

    def test_default_requires_two_distinct_remote_hosts(self):
        self.assertEqual(workshop_placement(self.records), self.records)
        for field in ("address", "ssh_host_key_sha256"):
            duplicate = dict(self.records[1])
            duplicate[field] = self.records[0][field]
            with self.assertRaises(ValueError):
                workshop_placement([self.records[0], duplicate])

    def test_two_host_fallback_is_explicit_and_unambiguous(self):
        self.assertEqual(workshop_placement(self.records, "x86_64"), [self.records[1]] * 2)
        with self.assertRaises(ValueError):
            workshop_placement(self.records, "unsupported")
        self.records[1]["architecture"] = "aarch64"
        with self.assertRaises(ValueError):
            workshop_placement(self.records, "aarch64")


class ReplicaUpload(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.remote = Mock(directory="/test", record={"architecture": "aarch64"})
        self.payload = b"\x7fELF\x02\x01" + bytes(12) + bytes([183]) + bytes(45)
        self.binary = self.root / "aarch64-unknown-linux-musl/debug/wrp-world-replica"
        self.binary.parent.mkdir(parents=True)
        self.binary.write_bytes(self.payload)

    def test_matches_selected_arch_and_digest_before_chmod(self):
        expected = digest(self.payload)
        self.remote.command.side_effect = [(0, b""), (0, expected.encode() + b"  file")]
        result = install_replicas(self.remote, self.root, ["world"])
        self.assertEqual(result["verified_sha256"], {self.binary.name: expected})
        self.assertEqual(self.remote.sftp.putfo.call_args.args[0].getvalue(), self.payload)
        self.remote.sftp.chmod.assert_called_with("/test/target/debug/" + self.binary.name, 0o700)

    def test_extracted_release_or_debug_but_not_both(self):
        target = self.binary.parent.parent
        self.binary.parent.rename(target / "bin")
        self.remote.command.side_effect = [(0, b""), (0, digest(self.payload).encode() + b"  file")]
        result = install_replicas(self.remote, self.root, ["world"])
        self.assertIn(self.binary.name, result["verified_sha256"])
        self.binary.parent.mkdir()
        with self.assertRaises(ValueError):
            install_replicas(self.remote, self.root, ["world"])

    def test_gnu_debug_input_is_explicit_and_reported_as_gnu(self):
        gnu = self.root / "aarch64-unknown-linux-gnu/debug"
        gnu.mkdir(parents=True)
        (gnu / self.binary.name).write_bytes(self.payload)
        expected = digest(self.payload)
        self.remote.command.side_effect = [(0, b""), (0, expected.encode() + b"  file")]

        self.binary.parent.parent.rename(self.root / "musl-unused")
        with self.assertRaisesRegex(ValueError, "exactly one"):
            install_replicas(self.remote, self.root, ["world"])

        result = install_replicas(self.remote, self.root, ["world"], target_abi="gnu")
        self.assertEqual(result["target"], "aarch64-unknown-linux-gnu")
        self.assertEqual(result["verified_sha256"], {self.binary.name: expected})

    def test_requested_linux_abi_must_match_input_directory(self):
        gnu = self.root / "aarch64-unknown-linux-gnu/debug"
        gnu.mkdir(parents=True)
        (gnu / self.binary.name).write_bytes(self.payload)
        self.binary.parent.parent.rename(self.root / "musl-unused")
        self.remote.command.return_value = (0, b"")
        with self.assertRaisesRegex(ValueError, "exactly one"):
            install_replicas(self.remote, self.root, ["world"], target_abi="musl")
        self.remote.sftp.putfo.assert_not_called()

    def test_rejects_wrong_architecture_before_transfer(self):
        self.remote.command.return_value = (0, b"")
        self.binary.write_bytes(self.payload[:18] + bytes([62]) + self.payload[19:])
        with self.assertRaisesRegex(RuntimeError, "wrong ELF"):
            install_replicas(self.remote, self.root, ["world"])
        self.remote.sftp.putfo.assert_not_called()

    def test_rejects_corruption_before_execution(self):
        self.remote.command.side_effect = [(0, b""), (0, b"0" * 64 + b"  file")]
        with self.assertRaisesRegex(RuntimeError, "upload mismatch"):
            install_replicas(self.remote, self.root, ["world"])
        self.remote.sftp.chmod.assert_called_once_with("/test/target/debug/" + self.binary.name, 0o600)

    def test_account_client_is_opt_in_and_verified_separately(self):
        names = ["wrp-account-assets-replica", "wrp-account-assets-client"]
        for n in names:
            (self.binary.parent / n).write_bytes(self.payload)
        expected = digest(self.payload)
        self.remote.command.side_effect = [(0, b""), (0, expected.encode()), (0, expected.encode())]
        result = install_replicas(self.remote, self.root, ["account-assets"], account_client=True)
        self.assertEqual(result["verified_sha256"], dict.fromkeys(names, expected))
        self.assertEqual(self.remote.sftp.putfo.call_count, 2)


class NativePlacement(unittest.TestCase):
    def test_distributed_client_uses_only_assigned_host_and_passes_data_as_stdin(self):
        from multihost.clients import NativeClients
        from multihost.account_assets import ACTORS, PLACEMENTS

        self.assertEqual(set(ACTORS), set(PLACEMENTS))
        self.assertEqual([PLACEMENTS[n] for n in (1, 8, 7)], [1, 2, 3])
        arm, linux = Mock(), Mock(directory="/test")
        stdin, stdout, stderr = Mock(), Mock(), Mock()
        stdout.channel.recv_exit_status.return_value = 0
        stdout.read.return_value = b'{"ok":true}'
        stderr.read.return_value = b""
        linux.client.exec_command.return_value = (stdin, stdout, stderr)
        client = NativeClients(Path("test"), Path("."), [arm, linux], PLACEMENTS)
        client.install_route(7, {"pin": True})
        linux.put.assert_called_once_with("routed-7.json", b'{"pin": true}', private=True)
        result = client.invoke(7, {"private": "not-in-shell"}, journal=True, option="--recover-file")
        self.assertEqual(json.loads(result.stdout), {"ok": True})
        stdin.write.assert_called_once_with(b'{"private": "not-in-shell"}')
        command = linux.client.exec_command.call_args.args[0]
        self.assertNotIn("not-in-shell", command)
        self.assertIn("private-7.sqlite --recover-file", command)
        self.assertEqual(client.summary()[2]["completed_calls"], 1)
        arm.client.exec_command.assert_not_called()
        with self.assertRaises(ValueError):
            client.invoke(7, {}, option="--export")
        with self.assertRaises(ValueError):
            client.invoke(7, {}, journal=True, option="--other")

    def test_only_aggregate_status_fields_are_released_by_diagnostics(self):
        from multihost.relay import inspect

        client = Mock()
        result = client.invoke.return_value
        result.returncode = 0
        row = {"index": 0, "family": "ipv4", "adapter": "direct", "status": "quorum_read"}
        report = {"profile": "wrp-account-asset-paths/1", "paths": [row]}
        result.stdout = json.dumps(report).encode()
        self.assertEqual(inspect(client, 7), [row])
        client.invoke.assert_called_once_with(7, None, option="--diagnose")
        for extra in (
            {"endpoint": "private"},
            {"status": "unknown"},
            {"index": 1},
            {"adapter": "unknown"},
        ):
            result.stdout = json.dumps({**report, "paths": [{**row, **extra}]}).encode()
            with self.assertRaises(RuntimeError):
                inspect(client, 7)

    def test_relay_route_retains_invited_voter_and_declares_no_credential(self):
        from multihost.relay import AccountRelay

        instance = object.__new__(AccountRelay)
        instance.node = "trial"
        instance.endpoint = "127.0.0.1:5000"
        native = Mock()
        config = {"server_address": "127.0.0.1:4242", "server_certificate": "voter-1.cert.der"}
        instance.add_route(native, 8, config)
        self.assertEqual(native.install_input.call_count, 2)
        invite, route = [call.args[2] for call in native.install_input.call_args_list]
        self.assertEqual(invite["candidates"][0]["port"], "4242")
        self.assertEqual(route["peer"], invite["node_id"])
        self.assertEqual(route["tunnel"]["session"], "auto")
        self.assertNotIn("private_key", json.dumps(route))
        self.assertEqual(config["server_certificate"], "voter-1.cert.der")


class IndependentTrials(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()
        self.out = self.root / "artifacts/run"
        self.services = ("world", "social", "alpine", "asset", "account", "workshop", "account-assets")
        for service in self.services:
            for role in ("replica", "client"):
                (self.root / f"wrp-{service}-{role}").write_bytes((service + role).encode())
        self.args = [
            "runner",
            "--output",
            str(self.out),
            "--replica-binary",
            str(self.root / "wrp-world-replica"),
            "--client-binary",
            str(self.root / "wrp-world-client"),
        ]

    def test_mutually_exclusive_topologies(self):
        for flags in (
            [],
            ["--local-processes", "--prior-evidence", "unused"],
            ["--local-processes", "--distributed-account-clients"],
            ["--local-processes", "--account-relay"],
            [
                "--prior-evidence",
                "unused",
                "--distributed-account-clients",
                "--prebuilt-root",
                "unused",
            ],
            ["--local-processes", "--prebuilt-root", "unused"],
            ["--local-processes", "--prebuilt-linux-abi", "gnu"],
            ["--prior-evidence", "unused", "--prebuilt-linux-abi", "gnu"],
            ["--local-processes", "--cohost-workshop-on", "x86_64"],
            [
                "--prior-evidence",
                "unused",
                "--cohost-workshop-on",
                "aarch64",
                "--prebuilt-root",
                "unused",
            ],
        ):
            with (
                self.subTest(flags=flags),
                patch.object(sys, "argv", self.args + flags),
                redirect_stderr(io.StringIO()),
                self.assertRaises(SystemExit) as failure,
            ):
                runner.main()
            self.assertEqual(failure.exception.code, 2)
            self.assertFalse(self.out.exists())

    def test_local_exercise_runs_every_service_without_ssh_or_prior_records(self):
        flags = [
            "--local-processes",
            "--include-social",
            "--include-alpine",
            "--include-assets",
            "--include-account",
            "--include-workshop",
            "--include-account-assets",
        ]
        observed = []

        def visit(name, replica, client, **context):
            self.assertNotIn("WRP_VERIFY_SSH_CREDENTIALS", os.environ)
            self.assertEqual(context["bind"], "127.0.0.1")
            self.assertEqual(set(context["addresses"].values()), {"127.0.0.1"})
            self.assertFalse(context["remotes"])
            self.assertTrue(context["root"].is_dir())
            self.assertEqual([replica.name, client.name], [f"wrp-{name}-replica", f"wrp-{name}-client"])
            observed.append(name)

        with (
            patch.object(sys, "argv", self.args + flags),
            patch.object(runner, "ROOT", self.root),
            patch.object(runner, "scenario_inputs", return_value={"tools/controller.py": "abc"}),
            patch.object(runner, "bundle", side_effect=lambda: (b"sample", {})),
            patch.object(runner.cluster, "run", side_effect=visit),
            patch.dict(os.environ, WRP_VERIFY_SSH_CREDENTIALS="never-handoff"),
            patch.dict(sys.modules, {"paramiko": None, "verify_rust_multihost": None}),
            redirect_stdout(io.StringIO()),
        ):
            self.assertEqual(runner.main(), 0)
        report = json.loads((self.out / "verification.json").read_text(encoding="utf8"))
        self.assertTrue(report["passed"])
        self.assertEqual(observed, list(self.services))
        self.assertEqual(report["services"], observed)
        self.assertEqual(report["schema"], "wrp-rust-process-replication/1")
        self.assertEqual(report["physical_hosts"], 1)
        self.assertEqual(report["voter_hosts"], [1, 1, 1])
        self.assertFalse(report["source_archive_uploaded"])
        self.assertEqual(report["cleanup"], [{"member": 1, "removed_temporary_directory": True}])
        self.assertNotIn("never-handoff", json.dumps(report))

    def test_changed_scenario_fails_the_run(self):
        with (
            patch.object(sys, "argv", self.args + ["--local-processes"]),
            patch.object(runner, "ROOT", self.root),
            patch.object(
                runner, "scenario_inputs", side_effect=[{"scenario": "old"}, {"scenario": "new"}]
            ),
            patch.object(runner, "bundle", side_effect=lambda: (b"sample", {})),
            patch.object(runner.cluster, "run"),
            redirect_stdout(io.StringIO()),
        ):
            self.assertEqual(runner.main(), 1)
        report = json.loads((self.out / "verification.json").read_text(encoding="utf8"))
        self.assertEqual(report["changed_inputs"], ["scenario"])
        self.assertFalse(report["passed"])

    def test_source_bundle_is_reproducible_and_inventories_every_scenario(self):
        archive, inventory = runner.bundle()
        self.assertEqual((archive, inventory), runner.bundle())
        self.assertIn("specs/assets/recovery-vectors.json", inventory)
        with tarfile.open(fileobj=io.BytesIO(archive), mode="r:gz") as source:
            self.assertEqual(source.getnames(), list(inventory))
            for file in source:
                self.assertTrue(file.isfile())
                self.assertEqual(digest(source.extractfile(file).read()), inventory[file.name])
        scripts = runner.scenario_inputs()
        self.assertEqual(
            set(scripts),
            {"tools/verify_rust_replica_multihost.py"}
            | {
                path.relative_to(runner.ROOT).as_posix()
                for path in (runner.ROOT / "tools/multihost").glob("*.py")
            },
        )
        for name in self.services:
            self.assertIn(
                "tools/multihost/" + ("assets" if name == "asset" else name.replace("-", "_")) + ".py",
                scripts,
            )

    def test_error_location_excludes_private_context_and_host_paths(self):
        try:
            workshop_placement([], "private-value")
        except ValueError as error:
            locations = runner.failure_locations(error)
        self.assertEqual([entry["file"] for entry in locations], ["tools/multihost/hosts.py"])
        self.assertGreater(locations[0]["line"], 0)
        self.assertNotIn("private-value", json.dumps(locations))


if __name__ == "__main__":
    unittest.main()
