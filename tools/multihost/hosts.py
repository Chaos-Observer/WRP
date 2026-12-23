"""Process lifecycle, per-run temporary storage and verified replica uploads."""

import io
import shlex
import socket
import subprocess

from .inputs import digest


class LocalProcess:
    def __init__(self, binary, config, initialize=False):
        self.child = subprocess.Popen(
            [str(binary), str(config)] + (["--initialize"] if initialize else []),
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        self.stdout = self.child.stdout

    def running(self):
        return self.child.poll() is None

    def stop(self):
        if self.child.poll() is None:
            self.child.kill()
        self.child.communicate(timeout=15)


class RemoteProgram:
    """A per-run bounded process with its own lifetime and PID file."""

    def __init__(self, remote, name, args):
        self.remote = remote
        if name not in ("relay", "replica"):
            raise ValueError("unexpected program role")
        self.pid = remote.directory + "/" + name + ".pid"
        script = "echo $$ > " + shlex.quote(self.pid) + "; exec " + shlex.join(args)
        _, self.stdout, self.stderr = remote.client.exec_command(
            "timeout -k 5 600 sh -c " + shlex.quote(script), timeout=20
        )
        self.stopped = False

    def running(self):
        channel = self.stdout.channel
        return not self.stopped and not channel.closed and not channel.exit_status_ready()

    def stop(self):
        if self.stopped or self.stdout.channel.exit_status_ready():
            self.stopped = True
            return
        # Only the exact generated test PID is terminated.
        code, raw = self.remote.command(
            "test ! -f " + shlex.quote(self.pid) + " || kill -KILL $(cat " + shlex.quote(self.pid) + ")"
        )
        self.stdout.channel.settimeout(20)
        self.stdout.read()
        self.stderr.read()
        self.stdout.channel.recv_exit_status()
        self.stopped = True


class RemoteProcess(RemoteProgram):
    def __init__(self, remote, initialize=False, service="world"):
        args = [
            remote.directory + f"/target/debug/wrp-{service}-replica",
            remote.directory + "/replica.json",
        ]
        if initialize:
            args.append("--initialize")
        super().__init__(remote, "replica", args)


def loopback_ports():
    from contextlib import ExitStack

    ports = {}
    with ExitStack() as stack:
        for i in (1, 2, 3):
            sock = stack.enter_context(socket.socket(socket.AF_INET, socket.SOCK_DGRAM))
            sock.bind(("127.0.0.1", 0))
            ports[i] = sock.getsockname()[1]
    return ports


def free_port():
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.bind(("0.0.0.0", 0))
        return s.getsockname()[1]


def remote_port(remote):
    code, raw = remote.command(
        "python3 -c 'import socket;s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM);s.bind((\"0.0.0.0\",0));print(s.getsockname()[1])'"
    )
    if code:
        raise RuntimeError("remote UDP allocation probe failed")
    return int(raw.strip())


def binary_hashes(binaries):
    return {path.name: digest(path.read_bytes()) for pair in binaries.values() for path in pair}


def install_replicas(
    remote, root, binaries, *, account_client=False, relay=False, target_abi="musl"
):
    """Install only selected Linux trial binaries in the existing per-run private directory."""
    arch = remote.record["architecture"]
    if arch not in ("aarch64", "x86_64"):
        raise RuntimeError("unsupported remote architecture")
    if target_abi not in ("gnu", "musl"):
        raise ValueError("unsupported Linux target ABI")
    target = arch + "-unknown-linux-" + target_abi
    # A release archive extracts into bin/. Never mix that input with a live Cargo tree.
    folders = [root / target / part for part in ("bin", "debug") if (root / target / part).is_dir()]
    if len(folders) != 1:
        raise ValueError("expected exactly one extracted bin or debug directory per target")
    source = folders[0]
    destination = remote.directory + "/target/debug"
    code, _ = remote.command("mkdir -p " + shlex.quote(destination))
    if code:
        raise RuntimeError("cannot create remote binary directory")
    hashes = {}
    names = [f"wrp-{service}-replica" for service in binaries]
    if account_client:
        if names != ["wrp-account-assets-replica"]:
            raise ValueError("client placement requires one isolated account assets group")
        names.append("wrp-account-assets-client")
    if relay:
        if not account_client:
            raise ValueError("account relay must run on its assigned Linux host")
        names.append("wrp-zeroconf")
    for name in names:
        data = (source / name).read_bytes()
        machine = 183 if arch == "aarch64" else 62
        if (
            len(data) < 64
            or data[:6] != b"\x7fELF\x02\x01"
            or int.from_bytes(data[18:20], "little") != machine
        ):
            raise RuntimeError("wrong ELF architecture: " + name)
        path = destination + "/" + name
        # Pipelined transfer inside the run's private mktemp directory.
        remote.sftp.putfo(io.BytesIO(data), path, file_size=len(data), confirm=True)
        remote.sftp.chmod(path, 0o600)
        expected = digest(data)
        code, raw = remote.command("sha256sum -- " + shlex.quote(path))
        if code or raw.split(maxsplit=1)[:1] != [expected.encode("ascii")]:
            raise RuntimeError("replica upload mismatch: " + name)
        remote.sftp.chmod(path, 0o700)
        hashes[name] = expected
    return {
        "target": target,
        "verified_sha256": hashes,
        "ssh_pin_matches_prior_evidence": True,
        "trust_limit": "Original first-use SSH pins were not independently confirmed out of band.",
    }


def workshop_placement(records, cohost=None):
    """Use two private directories on one host only if explicitly requested."""
    if len(records) != 2 or any(
        len({r[field] for r in records}) != 2 for field in ("address", "ssh_host_key_sha256")
    ):
        raise ValueError("expected two distinct prior host records")
    if {r["architecture"] for r in records} != {"aarch64", "x86_64"}:
        raise ValueError("expected distinct ARM64 and x86_64 prior hosts")
    if cohost is None:
        return records
    selected = [r for r in records if r["architecture"] == cohost]
    if len(selected) != 1:
        raise ValueError("expected a unique matching workshop host")
    return selected * 2
