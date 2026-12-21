"""Operate one local WRP orbit cluster from a persistent directory."""
import argparse
import asyncio
import json
from pathlib import Path
import sqlite3
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]/'conformance'))
from orbit_cluster import Cluster, create, exclusive


def emit(data):
    print(json.dumps(data, separators=(',', ':')), flush=True)


async def run(root):
    cluster = Cluster(root)
    try:
        await cluster.start()
        emit(await cluster.command(['status']))
        while True:
            line = await asyncio.to_thread(sys.stdin.readline)
            words = line.split()
            if not line or words == ['quit']:
                break
            if not words:
                continue
            try:
                emit(await cluster.command(words))
            except ValueError as exc:
                emit(dict(error=str(exc)))
    finally:
        await cluster.close()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--directory', required=True, type=Path)
    actions = parser.add_subparsers(dest='action', required=True)
    init = actions.add_parser('init')
    modes = init.add_mutually_exclusive_group()
    modes.add_argument('--lifecycle', action='store_true', help='versioned panel placement and recycling')
    modes.add_argument('--workshop', action='store_true', help='enable replicated on-deck inventory')
    init.add_argument('--world', default='port')
    init.add_argument('--seed', default='aurora')
    init.add_argument('--size', type=int, default=8)
    actions.add_parser('run')
    args = parser.parse_args()
    root = args.directory.resolve()
    try:
        if args.action == 'init':
            emit(create(root, args.world, args.seed, args.size, workshop=args.workshop, lifecycle=args.lifecycle))
        else:
            with exclusive(root):
                asyncio.run(run(root))
    except (ValueError, KeyError, RuntimeError, OSError, sqlite3.Error, asyncio.TimeoutError) as exc:
        print(json.dumps(dict(error=str(exc) or type(exc).__name__)), file=sys.stderr)
        return 2
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
