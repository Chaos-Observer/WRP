"""Run a bounded native client command on the device assigned to its synthetic key."""

import json
import shlex
import subprocess
from collections import Counter
from threading import Lock


class ClientFailure(RuntimeError):
    """Fixed classifications only. Client diagnostics can contain private inputs."""

    def __init__(self, phase, result, quorum_error=None):
        try:
            failure = json.loads(result.stderr)
        except (ValueError, TypeError, RecursionError):
            failure = None
        if result.returncode in (124, 137):
            reason = "client-deadline"
        elif not isinstance(failure, dict):
            reason = "client-exit"
        elif quorum_error and failure.get("error") == quorum_error:
            reason = "quorum-read-unavailable"
        elif failure.get("outcome") == "unknown_if_sent":
            reason = "submission-uncertain"
        else:
            reason = "client-rejected"
        if phase not in ("direct", "group", "journal"):
            raise ValueError("invalid client phase")
        self.phase = phase
        self.reason = reason
        super().__init__(phase + ": " + reason)


class NativeClients:
    """A journal and a synthetic device key stay on the same assigned machine.

    Only the lab controller sees the input and result of a command. No client
    output or device credential goes into the public trial record.
    """

    def __init__(self, binary, local, remotes, placements):
        self.binary = binary.resolve()
        self.local = local
        self.remotes = {i + 2: remote for i, remote in enumerate(remotes)}
        self.placements = placements
        self.counts = Counter()
        self.lock = Lock()

    def install_route(self, actor, config):
        self.install_input(actor, f"routed-{actor}.json", config)

    def install_input(self, actor, name, config):
        host = self.placements[actor]
        data = json.dumps(config).encode()
        if host == 1:
            (self.local / name).write_bytes(data)
        else:
            self.remotes[host].put(name, data, private=True)

    def invoke(self, actor, body, *, journal=False, option=None):
        host = self.placements[actor]
        if (
            type(actor) is not int
            or actor < 1
            or (
                option is not None
                and option not in (("--export", "--recover-file") if journal else ("--diagnose",))
            )
        ):
            raise ValueError("unexpected client invocation")
        args = [f"routed-{actor}.json"]
        if journal:
            args.extend(["--journal", f"private-{actor}.sqlite"])
        if option:
            args.append(option)
        data = b"" if option == "--diagnose" else json.dumps(body).encode()
        if host == 1:
            result = subprocess.run(
                [str(self.binary), *args], cwd=self.local, input=data, capture_output=True, timeout=22
            )
        else:
            remote = self.remotes[host]
            command = (
                "cd "
                + shlex.quote(remote.directory)
                + " && umask 077 && timeout -k 2 22 ./target/debug/wrp-account-assets-client "
                + shlex.join(args)
            )
            stdin, stdout, stderr = remote.client.exec_command(command, timeout=27)
            try:
                stdin.write(data)
                stdin.flush()
                stdin.channel.shutdown_write()
                out, err = stdout.read(), stderr.read()
                result = subprocess.CompletedProcess(args, stdout.channel.recv_exit_status(), out, err)
            finally:
                stdin.close()
                stdout.close()
                stderr.close()
        if result.returncode == 0:
            with self.lock:
                self.counts[host] += 1
        return result

    def summary(self):
        return [
            {
                "host": h,
                "synthetic_devices": sorted(k for k, v in self.placements.items() if v == h),
                "completed_calls": self.counts[h],
            }
            for h in sorted(set(self.placements.values()))
        ]
