"""Run two personalized peers and one restartable writer, with the parent as test driver."""
from multiprocessing import get_context
from pathlib import Path
import secrets
from tempfile import TemporaryDirectory

from .server import issue_tls, serve
from .wire import call, digest, public

CTX = get_context("spawn")


def peer(control, cert, server_key, actor, seed):
    while True:
        args = control.recv()
        if args is None:
            return
        address, command = args
        try:
            reply = call(address, cert, server_key, actor, seed, command)
        except (EOFError, ConnectionError) as err:
            reply = dict(status="DISCONNECTED", reason=type(err).__name__)
        control.send(reply)


def spawn(target, *args):
    parent, child = CTX.Pipe()
    proc = CTX.Process(target=target, args=(child, *args))
    proc.start()
    child.close()
    return proc, parent


def writer(pipe, root, members, key, fault):
    serve(root, members, key, pipe, fault)


def read(pipe):
    if not pipe.poll(12):
        raise TimeoutError("node did not respond")
    return pipe.recv()


def check(ok, item):
    if not ok:
        raise AssertionError(item)


def run(root):
    cert = issue_tls(root)
    keys = {name: secrets.token_bytes(32) for name in ("a", "b", "c")}
    members = {name: public(keys[name]) for name in ("a", "b")}
    nodes = []
    try:
        peers = {}
        for name in members:
            node = spawn(peer, cert, public(keys["c"]), name, keys[name])
            nodes.append(node)
            peers[name] = node[1]

        def boot(fault):
            server = spawn(writer, root, members, keys["c"], fault)
            nodes.append(server)
            return server[0], read(server[1])

        def ask(name, action, expected, **kw):
            peers[name].send((address, dict(action=action, **kw)))
            result = read(peers[name])
            check(result["status"] == expected, (name, action, result))
            return result

        c, address = boot(True)
        print("A/B join C via TLS 1.3. Concurrent Start, version 17.")
        start = dict(action="Start", op="request", version=17)
        for pipe in peers.values():
            pipe.send((address, start))
        initial = [read(pipe)["status"] for pipe in peers.values()]
        c.join(8)
        check(c.exitcode == 73 and "DISCONNECTED" in initial, (c.exitcode, initial))
        print("Writer stopped after COMMIT. Client responses:", initial)
        c, address = boot(False)
        for pipe in peers.values():
            pipe.send((address, {"action":"Lookup", "op":"request"}))
        found = {name: read(pipe) for name, pipe in peers.items()}
        winner, = [a for a in peers if found[a]["status"] == "RESERVED"]
        other = "a" if winner == "b" else "b"
        check(found[other]["status"] in ("UNKNOWN", "BUSY"), found)
        for name in peers:
            peers[name].send((address, start))
        retried = {name: read(pipe) for name, pipe in peers.items()}
        check(retried[winner] == found[winner] and retried[other]["status"] == "BUSY", retried)
        print("Recovered one reservation:", winner, "other: BUSY")
        ask(winner, "Start", "ID_CONFLICT", op="request", version=18)
        task = found[winner]["task"]
        ask(other, "Publish", "PUBLISHED", op="publish", version=17)
        args = dict(task=task, result=digest(["trial", task, 17]))
        finished = ask(winner, "Finish", "COMPLETED", op="finish", **args)
        check(finished == ask(winner, "Finish", "COMPLETED", op="finish", **args), finished)
        ask(winner, "Finish", "ALREADY_DONE", op="duplicate", **args)
        ask(winner, "Adopt", "STALE_INPUT", op="adopt17", task=task)
        ask(winner, "Revoke", "REVOKED", op="stop")
        ask(winner, "Adopt", "DENIED", op="again", task=task)
        ask(winner, "Start", "DENIED", op="denied", version=18)
        prefix = ask(winner, "Sync", "SYNC", cursor=0)
        task = ask(other, "Start", "RESERVED", op="second", version=18)["task"]
        ask(other, "Finish", "COMPLETED", op="done", task=task, result=digest(["trial", task, 18]))
        ask(other, "Adopt", "ADOPTED", op="confirm", task=task)
        tail = ask(winner, "Sync", "SYNC", cursor=prefix["head"])
        full = ask(other, "Sync", "SYNC", cursor=0)
        events = full["events"]
        check(prefix["events"] + tail["events"] == events, full)
        check([e["seq"] for e in events] == list(range(1, 8)), events)
        check(sum(e.get("cost", 0) for e in events) == 6, events)
        check([e["version"] for e in events if e["status"] == "ADOPTED"] == [18], events)
        print("17: STALE_INPUT. Revoked actor: DENIED. 18: ADOPTED.")
        print("Full and incremental sync agree:", len(events), "events, 6 test credits.")
    finally:
        for proc, pipe in reversed(nodes):
            if proc.is_alive():
                try:
                    pipe.send(None)
                except OSError:
                    pass
                proc.join(3)
                if proc.is_alive():
                    proc.terminate()
                    proc.join()
            pipe.close()
            proc.close()


if __name__ == "__main__":
    with TemporaryDirectory(prefix="wrp-three-") as tmp:
        run(Path(tmp))
