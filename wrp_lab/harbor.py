"""Persistent loopback trial. Each process holds a distinct signing identity."""
import argparse
from contextlib import closing
import json
from pathlib import Path
import secrets
import sqlite3

from .domain import apply, setup
from .server import issue_tls, serve
from .wire import call, digest, encode, public

HOST = "127.0.0.1"
ROOT = Path.home() / ".wrp-harbor"


def init(root, port):
    # Exclusive creation prevents resetting a live world or regenerating identities.
    root.mkdir(mode=0o700, parents=True, exist_ok=False)
    keys = {}
    for node in "abcd":
        folder = root / node
        folder.mkdir(mode=0o700)
        seed = secrets.token_bytes(32)
        (folder / "seed").write_bytes(seed)
        keys[node] = public(seed).hex()
        if node in "cd":
            issue_tls(folder, hours=24 * 365)
    path = root / "world.db"
    setup(path)
    with closing(sqlite3.connect(path)) as db:
        db.executescript("""
            CREATE TABLE authority(id INTEGER PRIMARY KEY CHECK(id=1),
                writer TEXT CHECK(writer IN ('c','d')), epoch INTEGER);
            INSERT INTO authority VALUES(1,'c',1);
            CREATE TABLE transfers(epoch INTEGER PRIMARY KEY, previous TEXT, writer TEXT,
                seq INTEGER, moved_at TEXT DEFAULT CURRENT_TIMESTAMP);
        """)
    cfg = dict(keys=keys, ports=dict(zip("abcd", range(port, port+4))))
    (root / "config.json").write_text(json.dumps(cfg, indent=2), encoding="utf8")


def connect(root):
    return sqlite3.connect((root / "world.db").resolve().as_uri() + "?mode=rw",
                           uri=True, isolation_level=None)


def route(root):
    with closing(connect(root)) as db:
        return db.execute("SELECT writer,epoch FROM authority WHERE id=1").fetchone()


def move(root, source, epoch):
    target = {"c": "d", "d": "c"}[source]
    with closing(connect(root)) as db:
        db.execute("PRAGMA synchronous=FULL")
        db.execute("BEGIN IMMEDIATE")
        changed = db.execute("UPDATE authority SET writer=?,epoch=epoch+1 "
                             "WHERE id=1 AND writer=? AND epoch=?",
                             (target, source, epoch)).rowcount
        if changed != 1:
            raise ValueError("Stale writer or epoch. Run status before retrying.")
        seq = db.execute("INSERT INTO events(body) VALUES(?)",
                         (encode(dict(status="MOVED", actor=source,
                                      writer=target, epoch=epoch+1)),)).lastrowid
        db.execute("INSERT INTO transfers(epoch,previous,writer,seq) VALUES(?,?,?,?)",
                   (epoch+1, source, target, seq))
        db.commit()
        return target, epoch + 1


def config(root):
    return json.loads((root / "config.json").read_text(encoding="utf8"))


def run_writer(root, name):
    cfg = config(root)
    folder = root / name
    seed = (folder / "seed").read_bytes()
    if public(seed).hex() != cfg["keys"][name]:
        raise ValueError("Key mismatch")
    # A standby is armed for exactly the next term. Older processes cannot regain writes.
    current, epoch = route(root)
    fence = name, epoch if current == name else epoch + 1
    members = {actor: bytes.fromhex(cfg["keys"][actor]) for actor in "ab"}

    def dispatch(actor, command):
        return apply((root / "world.db").resolve().as_uri() + "?mode=rw",
                     actor, command, fence=fence)

    print("Writer endpoint pinned to", fence, flush=True)
    serve(folder, members, seed, None, False, port=cfg["ports"][name], dispatch=dispatch)


def rpc(root, actor, command, target=None):
    cfg = config(root)
    writer = target or route(root)[0]
    return call((HOST, cfg["ports"][writer]), (root / writer / "tls.pem").read_text("ascii"),
                bytes.fromhex(cfg["keys"][writer]), actor, (root / actor / "seed").read_bytes(),
                command)


def snapshot(root, actor):
    writer, epoch = route(root)
    events = []
    cursor = 0
    while True:
        page = rpc(root, actor, dict(action="Sync", cursor=cursor), writer)
        if page["status"] != "SYNC":
            raise ConnectionError(page["status"])
        events.extend(page["events"])
        if not page["events"] or events[-1]["seq"] >= page["head"]:
            break
        cursor = events[-1]["seq"]
    if route(root) != (writer, epoch):
        raise ConnectionError("route changed")
    tasks = {}
    version, spent, revoked = 17, 0, []
    for e in events:
        status = e["status"]
        if status == "PUBLISHED":
            version = e["version"]
        if status == "REVOKED":
            revoked.append(e["actor"])
        if "task" in e:
            tasks[e["task"]] = e
        spent += e.get("cost", 0)
    pending = next((x for x in tasks.values() if x["status"] == "RESERVED"), None)
    return dict(actor=actor, writer=writer, epoch=epoch, version=version, spent=spent,
                revoked=revoked, pending=pending, tasks=list(tasks.values()),
                events=events[-10:][::-1], head=page["head"])


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("action", choices=["init","status","move","a","b","c","d"])
    parser.add_argument("--root", type=Path, default=ROOT)
    parser.add_argument("--port", type=int, default=8741)
    parser.add_argument("--source", choices=["c","d"])
    parser.add_argument("--epoch", type=int)
    args = parser.parse_args()
    root, action = args.root, args.action
    if action == "init":
        if not 1024 <= args.port <= 65532:
            parser.error("Base port outside safe range")
        init(root, args.port)
        print("Initialized", root)
    elif action == "status":
        print("Writer and epoch:", route(root), "ports:", config(root)["ports"])
    elif action == "move":
        if not args.source or not args.epoch:
            parser.error("move requires --source and --epoch")
        # Verify the target holds its expected private key and is answering.
        dst = "d" if args.source == "c" else "c"
        if rpc(root, "a", {"action":"Sync","cursor":0}, dst) != dict(
                status="FENCED", ready_epoch=args.epoch + 1):
            parser.error("Expected a standby endpoint")
        print("New writer and epoch:", move(root, args.source, args.epoch))
    elif action in ("c","d"):
        run_writer(root, action)
    else:
        from .web import serve_ui
        serve_ui(root, action)


if __name__ == "__main__":
    main()
