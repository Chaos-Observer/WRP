"""Private SSH test worker. Only starts the two supplied WRP programs."""
import json
import signal
import subprocess
import sys

ALLOWED = {
    "directory": "serve",
    "turn": "turn-server",
    "publisher": "node",
    "control": "node",
    "withdraw": "node",
    "tunnel": "tunnel-host",
    "turn-host": "turn-host",
}


def command(role, args):
    if role == "world" and args == ["host.json"]:
        return ["./wrp-world-host", "host.json"]
    if role not in ALLOWED or not args or args[0] != ALLOWED[role] or not all(isinstance(a, str) for a in args):
        raise ValueError("unexpected role")
    return ["./wrp-zeroconf", *args]


def startup(role, args, legacy):
    """Only compatibility trials may pass short-lived synthetic data as arguments."""
    argv = command(role, args)
    if legacy or role not in ("turn", "turn-host", "publisher", "control", "withdraw"):
        return argv, None
    flag = {"turn": "--user", "turn-host": "--password"}.get(role, "--signing-key")
    if argv.count(flag) != 1:
        raise ValueError("missing private field")
    i = argv.index(flag)
    value = argv[i + 1]
    del argv[i:i+2]
    if any(field in argv for field in ("--password", "--signing-key", "--secret", "--user", "--private-stdin")):
        raise ValueError("ambiguous private input")
    if role == "turn":
        user, password = value.split("=", 1)
        data = {"users": [{"username": user, "password": password}]}
    else:
        data = {"password" if role == "turn-host" else "signing_key": value}
    return [*argv[:2], "--private-stdin", *argv[2:]], json.dumps(data).encode()


def stop(child):
    if child.poll() is None:
        child.terminate()
    try:
        child.communicate(timeout=6)
    except subprocess.TimeoutExpired:
        child.kill()
        child.communicate(timeout=5)


def done(*_):
    raise SystemExit(2)


def say(**row):
    print(json.dumps(row), flush=True)


def main():
    children = {}
    signal.signal(signal.SIGTERM, done)
    signal.signal(signal.SIGALRM, done)
    signal.alarm(540)
    try:
        while raw := sys.stdin.buffer.readline(8193):
            if len(raw) > 8192:
                raise ValueError("oversized instruction")
            request = json.loads(raw)
            role = request["role"]
            if role == "end":
                break
            if request.get("stop"):
                stop(children[role])
                del children[role]
                say(stopped=True)
                continue
            if role in children:
                raise ValueError("role already running")
            argv, secret = startup(role, request["args"], request.get("legacy") is True)
            child = subprocess.Popen(argv, stdin=subprocess.PIPE if secret else subprocess.DEVNULL,
                                     stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
            children[role] = child
            if secret:
                with child.stdin:
                    child.stdin.write(secret)
                child.stdin = None
                del secret
            del request, raw
            line = child.stdout.readline(16385)
            if not line or len(line) > 16384:
                say(error="no readiness")
                break
            say(ready=json.loads(line))
    finally:
        signal.alarm(0)
        for role in reversed(list(children)):
            stop(children[role])
            del children[role]
        say(finished=True)


if __name__ == "__main__":
    main()
