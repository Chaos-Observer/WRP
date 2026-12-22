"""Opt-in three-device Pelagos verification. Uses pre-enrolled SSH hosts only."""
import argparse
import base64
from contextlib import ExitStack
from datetime import datetime, timezone
import getpass
import hashlib
import json
from pathlib import Path
import re
import secrets
import subprocess
import tempfile
import time
import threading
from queue import Queue

import paramiko


class Pin(paramiko.MissingHostKeyPolicy):
    def __init__(self, expected):
        self.expected = expected

    def missing_host_key(self, client, hostname, key):
        fingerprint = base64.b64encode(hashlib.sha256(key.asbytes()).digest()).decode()
        if "SHA256:" + fingerprint.rstrip("=") != self.expected:
            raise paramiko.SSHException("Unrecognized verification host")


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def require(condition, reason):
    if not condition:
        raise RuntimeError(reason)


def command(client, cmd):
    stdin, stdout, _ = client.exec_command(cmd, timeout=30)
    stdin.close()
    out = stdout.read().decode().strip()
    require(stdout.channel.recv_exit_status() == 0, "remote command failed")
    return out


def connect(stack, peer, index, path):
    client = stack.enter_context(paramiko.SSHClient())
    client.set_missing_host_key_policy(Pin(peer["ssh_host_key_sha256"]))
    client.connect(peer["address"], username=peer["user"], timeout=10,
                   auth_timeout=10, banner_timeout=10, look_for_keys=False,
                   allow_agent=False, password=getpass.getpass(f"SSH worker {index}: "))
    arch = command(client, "uname -m")
    require(arch == peer["architecture"], "unexpected architecture")
    sftp = stack.enter_context(client.open_sftp())
    sftp.get_channel().settimeout(60)
    folder = "/tmp/wrp-survey-test-" + secrets.token_hex(16)
    sftp.mkdir(folder, 0o700)
    stack.callback(sftp.rmdir, folder)
    name = folder + "/wrp-link"
    sftp.put(str(path), name)
    stack.callback(sftp.remove, name)
    sftp.chmod(name, 0o700)
    require(command(client, "sha256sum " + name).split()[0] == digest(path),
            "remote binary mismatch")
    return client, sftp, folder


def run_pair(workers, binary, relay_only):
    start = time.monotonic()
    flag = ["--relay-only"] if relay_only else []
    streams, tickets = [], []
    try:
        for client, _, folder in workers:
            channel = client.exec_command(
                "cd " + folder + " && timeout 150 ./wrp-link --survey-node " + " ".join(flag),
                timeout=80)
            streams.append(channel)
        for _, stdout, _ in streams:
            stdout.readline()
            ticket = stdout.readline().strip()
            require(re.fullmatch(r"survey1-(?:wrp1-[a-zA-Z0-9_-]{66}|wrp2-[a-zA-Z0-9_-]{107})", ticket), "no invite")
            tickets.append(ticket)
        with tempfile.TemporaryDirectory() as work:
            result = subprocess.run([binary, "--survey", *flag], cwd=work,
                                    input="\n".join(tickets) + "\n", timeout=75,
                                    capture_output=True, encoding="utf8")
            if result.returncode:
                reason = result.stderr.replace(tickets[0], "[hidden]").replace(tickets[1], "[hidden]")
                reason = re.sub(r"[A-Za-z0-9:_./-]{16,}", "[redacted]", reason)
                raise RuntimeError(f"coordinator failed relay_only={relay_only}: {reason[:260]}")
            receipt = re.search(r"WRP_REPLICATED sha256=([a-f0-9]{64}) bytes=(\d+) first=(\w+) second=(\w+)", result.stdout)
            require(receipt, "missing verification receipt")
            key, size, first, second = receipt.groups()
            if relay_only:
                require(first == second == "relay", "relay path not confirmed")
            require("WRP_RECOVERED sha256=" + key + " source=second" in result.stdout,
                    "second replica not fetched")
            saved, = Path(work).glob("wrp-survey-*/checkpoint.json")
            require(digest(saved) == key and saved.stat().st_size == int(size), "local restore failed")
            subprocess.run([binary, "--survey-verify", saved, key], check=True,
                           timeout=10, capture_output=True)
        for (client, _, folder), (_, stdout, _) in zip(workers, streams):
            text = stdout.read().decode()
            require(stdout.channel.recv_exit_status() == 0, "worker exit failed")
            match = re.search(r"WRP_STORED ([0-9a-f]{64}) (wrp-survey-[0-9a-f]{32}/checkpoint.json)", text)
            require(match and match[1] == key, "remote receipt mismatch")
            replay = command(client, f"cd {folder} && ./wrp-link --survey-verify {match[2]} {key}")
            require(replay == "WRP_REPLAY_OK sha256=" + key, "remote replay mismatch")
        print("Verified survey", "relay" if relay_only else "auto", flush=True)
        return {"mode": "relay-only" if relay_only else "auto", "paths": [first, second],
                "sha256": key, "bytes": int(size), "fresh_process_replays": 3,
                "recovery_source": "second", "elapsed_ms": round((time.monotonic()-start)*1000)}
    finally:
        for _, stdout, _ in streams:
            stdout.channel.close()
        for _, sftp, folder in workers:
            for name in sftp.listdir(folder):
                if re.fullmatch("wrp-survey-[0-9a-f]{32}", name):
                    path = folder + "/" + name
                    for child in sftp.listdir(path):
                        if child in {"checkpoint.json", "writing.tmp"}:
                            sftp.remove(path + "/" + child)
                    sftp.rmdir(path)



def visit(worker, binary):
    """Run the released Helios prompt flow between the operator and one worker."""
    client, _, folder = worker
    local = command(client, "cd " + folder + " && ./wrp-link --check-local")
    require("WRP_LINK_OK" in local, "worker loopback failed")
    host = subprocess.Popen([binary], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                            stderr=subprocess.STDOUT, encoding="utf8")
    events = Queue()

    def reader():
        for line in host.stdout:
            if line.startswith(("wrp1-", "wrp2-")):
                events.put(line.strip())
            elif "Helios #3" in line:
                events.put("moved")

    threading.Thread(target=reader, daemon=True).start()
    try:
        host.stdin.write("\n")
        host.stdin.flush()
        ticket = events.get(timeout=35)
        require(re.fullmatch(r"wrp1-[a-zA-Z0-9_-]{66}|wrp2-[a-zA-Z0-9_-]{107}", ticket), "no Helios invitation")
        stdin, stdout, _ = client.exec_command("cd " + folder + " && timeout 75 ./wrp-link", timeout=85)
        stdin.write(ticket + "\nd\n\nq\n")
        stdin.flush()
        stdin.channel.shutdown_write()
        output = stdout.read().decode()
        require(stdout.channel.recv_exit_status() == 0 and all(s in output for s in (
            "Helios #2  Committed(2)", "Helios #3  Committed(3)",
            "Helios #3  View", "(250, 0) mm")), "guest state mismatch")
        require(events.get(timeout=10) == "moved", "host state mismatch")
        host.stdin.write("q\n")
        host.stdin.flush()
        require(host.wait(timeout=10) == 0, "host failed")
        paths = re.findall("路径 (direct|relay|unknown)", output)
        require(len(paths) == 3, "incomplete guest routing evidence")
        return {"revision": 3, "paths": paths}
    finally:
        if host.poll() is None:
            host.kill()
            host.wait()

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for opt in ["peers", "coordinator", "aarch64", "x86_64", "output"]:
        parser.add_argument("--" + opt, type=Path, required=True)
    args = parser.parse_args()
    peers = json.loads(args.peers.read_bytes())["remote_hosts"]
    require(len(peers) == 2 and len({p["ssh_host_key_sha256"] for p in peers}) == 2,
            "two known host keys needed")
    require({p["architecture"] for p in peers} == {"x86_64", "aarch64"}, "check targets")
    require(not args.output.exists(), "choose a new evidence path")
    binaries = {name: getattr(args, name).resolve() for name in ("coordinator", "aarch64", "x86_64")}
    report = {"scope": "three enrolled hosts; private network plus public relay",
              "started_utc": datetime.now(timezone.utc).isoformat(),
              "binaries": {name: digest(path) for name, path in binaries.items()}}
    with ExitStack() as stack:
        workers = [connect(stack, p, i+1, binaries[p["architecture"]]) for i, p in enumerate(peers)]
        report["helios"] = {p["architecture"]: visit(w, binaries["coordinator"])
                            for p, w in zip(peers, workers)}
        report["runs"] = [run_pair(workers, binaries["coordinator"], mode) for mode in (False, True)]
    report["passed"] = True
    args.output.parent.mkdir(parents=True, exist_ok=True)
    with args.output.open("x", encoding="utf8") as f:
        json.dump(report, f, indent=2)
        f.write("\n")
    print(json.dumps(report))


if __name__ == "__main__":
    main()
