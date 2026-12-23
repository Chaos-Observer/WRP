"""An opt-in private WRP datagram relay for the first voter's client port."""

from concurrent.futures import ThreadPoolExecutor
import json
import secrets
import subprocess
from .hosts import RemoteProgram


def start_local(stack, args, event):
    process = subprocess.Popen(
        args, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL
    )

    def stop():
        if process.poll() is None:
            process.kill()
        process.communicate(timeout=10)

    stack.callback(stop)
    with ThreadPoolExecutor(max_workers=1) as pool:
        future = pool.submit(process.stdout.readline)
        try:
            row = json.loads(future.result(timeout=15))
        except TimeoutError:
            process.kill()
            raise RuntimeError("local relay program readiness timed out") from None
    if row.get("event") != event:
        raise RuntimeError("local relay program not ready")
    return row, stop


class AccountRelay:
    """The relay never receives client keys. Traffic remains pinned end to end."""

    def __init__(self, stack, binary, addresses, remotes, *, member=3):
        if member not in (2, 3):
            raise ValueError("relay must be assigned to voter host 2 or 3")
        self.stack, self.binary = stack, binary
        self.addresses, self.remotes = addresses, remotes
        self.member = member
        self.client_port = None
        self.stop_listener = None
        self.withdrawn = False
        address = addresses[member]
        args = ["serve", "--listen", address + ":0"]
        if remotes:
            remote = remotes[member - 2]
            if remote.record["architecture"] != {2: "aarch64", 3: "x86_64"}[member]:
                raise ValueError("unexpected private relay placement")
            process = RemoteProgram(
                remote, "relay", [remote.directory + "/target/debug/wrp-zeroconf", *args]
            )
            self.stop_server = process.stop
            stack.callback(process.stop)
            ready = json.loads(process.stdout.readline())
        else:
            ready, self.stop_server = start_local(stack, [binary, *args], "listening")
        if ready.get("event") != "listening" or not 1 <= ready["port"] <= 65535:
            raise RuntimeError("missing WRP relay readiness")
        self.endpoint = f"{address}:{ready['port']}"

    def listen(self, port):
        if self.withdrawn:
            return
        if self.stop_listener:
            self.stop_listener()
        self.client_port = port
        self.node = "account-" + secrets.token_hex(8)
        _, self.stop_listener = start_local(
            self.stack,
            [
                self.binary,
                "tunnel-host",
                "--id",
                self.node,
                "--relay",
                self.endpoint,
                "--target",
                f"127.0.0.1:{port}",
            ],
            "tunnel-host-ready",
        )

    def standby(self):
        if self.member != 3 or self.withdrawn or self.client_port is None:
            raise RuntimeError("cannot mirror inactive primary tunnel")
        alternate = AccountRelay(self.stack, self.binary, self.addresses, self.remotes, member=2)
        alternate.listen(self.client_port)
        return alternate

    def withdraw(self):
        if self.stop_listener:
            self.stop_listener()
            self.stop_listener = None
        self.stop_server()
        self.withdrawn = True

    def only_tunnel(self, native, actor, initial, quota):
        # discovery_file replaces the configured address. No invite, directory
        # or alternate is allowed to supply a direct route in this phase.
        config = json.loads((initial / f"client-1-{actor}.json").read_bytes())
        if config["replica_group"]["alternates"] != []:
            raise ValueError("the relay phase requires exactly one voter target")
        name = f"only-relay-{actor}.json"
        native.install_input(actor, name, {
            "peer": self.node,
            "tunnel": {"relay": self.endpoint, "node_id": f"writer-{actor}",
                       "session": "auto", "quota_bytes": quota},
        })
        config["discovery_file"] = name
        native.install_route(actor, config)

    def add_route(self, native, actor, config):
        # Keep the original route. Both candidates use the SAME voter pin.
        address, port = config["server_address"].rsplit(":", 1)
        invite = f"candidate-{actor}.json"
        name = f"discovery-{actor}.json"
        native.install_input(
            actor,
            invite,
            {
                "profile": "wrp-zero-config/1",
                "node_id": self.node,
                "candidates": [
                    {
                        "scope": "near-local",
                        "address": address,
                        "port": port,
                        "priority": "250",
                        "generation": "1",
                    }
                ],
            },
        )
        native.install_input(
            actor,
            name,
            {
                "invite_file": invite,
                "peer": self.node,
                "allow_loopback": address == "127.0.0.1",
                "tunnel": {
                    "relay": self.endpoint,
                    "node_id": f"reader-{actor}",
                    "session": "auto",
                    "quota_bytes": 131072,
                },
            },
        )
        config["discovery_file"] = name


def inspect(native, actor):
    result = native.invoke(actor, None, option="--diagnose")
    if result.returncode:
        raise RuntimeError("native read-only diagnosis failed")
    row = json.loads(result.stdout)
    statuses = {
        "quorum_read",
        "unavailable",
        "rejected",
        "unexpected",
        "handshake_timeout",
        "handshake",
        "read_timeout",
        "read",
    }
    if (
        set(row) != {"profile", "paths"}
        or row["profile"] != "wrp-account-asset-paths/1"
        or not all(
            set(p) == {"index", "family", "adapter", "status"}
            and p["index"] == i
            and p["family"] == "ipv4"
            and p["adapter"] in {"direct", "tunnel"}
            and p["status"] in statuses
            for i, p in enumerate(row["paths"])
        )
    ):
        raise RuntimeError("unexpected path diagnostic")
    return row["paths"]
