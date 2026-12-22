"""Exercise the same two-process UI as a user. Never save or print an invite."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import subprocess
import sys
import threading
from queue import Queue, Empty
from time import monotonic


def run(exe: Path) -> dict:
    host = subprocess.Popen([exe], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                            stderr=subprocess.STDOUT, text=True, encoding="utf-8")
    lines = Queue()

    def reader():
        for line in host.stdout:
            # Only retain a ticket in memory until it can be piped to the peer.
            if line.startswith(("wrp1-", "wrp2-")):
                lines.put(line.strip())
            elif "Helios #3" in line:
                lines.put("moved")

    threading.Thread(target=reader, daemon=True).start()
    start = monotonic()
    try:
        host.stdin.write("\n")
        host.stdin.flush()
        invite = lines.get(timeout=35)
        if not re.fullmatch(r"wrp1-[a-zA-Z0-9_-]{66}|wrp2-[a-zA-Z0-9_-]{107}", invite):
            raise RuntimeError("host did not return a valid ticket")
        guest = subprocess.run([exe], input=invite + "\nd\n\nq\n", capture_output=True,
                               text=True, encoding="utf-8", timeout=75)
        if guest.returncode or not all(expected in guest.stdout for expected in (
            "Helios #2  Committed(2)", "Helios #3  Committed(3)",
            "Helios #3  View", "(250, 0) mm"
        )):
            raise RuntimeError("guest join, move or snapshot failed")
        if lines.get(timeout=10) != "moved":
            raise RuntimeError("host did not observe the guest move")
        paths = re.findall(r"路径 (relay|direct|unknown)", guest.stdout)
        if len(paths) != 3:
            raise RuntimeError("missing route evidence")
        host.stdin.write("q\n")
        host.stdin.flush()
        if host.wait(timeout=10):
            raise RuntimeError("host exit failed")
        return {"passed": True, "scope": "single-machine-two-process",
                "sha256": hashlib.sha256(exe.read_bytes()).hexdigest(),
                "elapsed_ms": round((monotonic() - start) * 1000),
                "guest_routes": paths, "host_observed_revision": 3}
    finally:
        if host.poll() is None:
            host.kill()
            host.wait()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Uses configured relays and local discovery with synthetic Helios data.")
    parser.add_argument("binary", type=Path)
    try:
        print(json.dumps(run(parser.parse_args().binary.resolve())))
    except (Empty, subprocess.TimeoutExpired, RuntimeError, OSError) as error:
        print(json.dumps({"passed": False, "reason": type(error).__name__}), file=sys.stderr)
        sys.exit(1)
