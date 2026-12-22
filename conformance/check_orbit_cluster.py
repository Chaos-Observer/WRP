"""Exercise the operator entry point across full shutdown, takeover and replay."""
import asyncio
import json
import os
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory

from orbit_cluster import Cluster, exclusive

ROOT = Path(__file__).resolve().parents[1]


def session(folder, *actions, code=0, inputs=''):
    args = [sys.executable, '-m', 'tools.lab.orbit_node', '--directory', str(folder), *actions]
    env = dict(os.environ)
    env['PYTHONPATH'] = str(ROOT) + os.pathsep + env.get('PYTHONPATH', '')
    run = subprocess.run(args, input=inputs.encode(), capture_output=True,
                         cwd=folder.parent, env=env, timeout=50)
    assert run.returncode == code, (run.stdout, run.stderr)
    if code:
        assert 'error' in json.loads(run.stderr)
        return
    return [json.loads(line) for line in run.stdout.splitlines()]


async def lose_leader(folder, expected):
    with exclusive(folder):
        cluster = Cluster(folder)
        try:
            await cluster.start()
            session(folder, 'run', code=2)
            slot, term, _ = await cluster.active()
            child = cluster.writers[slot].proc
            child.kill()
            await child.wait()
            result = await cluster.command(['status'])
            assert result['slot'] != slot and result['term'] > term
            assert result['cursor'] == expected
            assert len((await cluster.command(['map']))['corridors']) == 77
        finally:
            await cluster.close()


def check(folder):
    session(folder, 'run', code=2)
    assert not folder.exists()
    initial, = session(folder, 'init')
    session(folder, 'init', code=2)
    assert initial['rooms'] == 64 and initial['corridors'] == 79
    start, edit, stale, switch, history = session(
        folder, 'run', inputs='remove 0 0 1\nremove 0 0 1\nswitch\nhistory\nquit\n')
    assert start['cursor'] == initial['cursor']
    assert 'stale' in stale['error'] and switch['term'] > start['term']
    assert edit['cursor'] == switch['cursor'] == history['cursor']
    assert history['edits'][0][:3] == [1,0,1]
    restored, second, invalid, layout = session(
        folder, 'run', inputs='remove 1 2 3\nremove 2 0 8\nmap\nquit\n')
    assert restored['cursor'] == edit['cursor'] and restored['term'] > switch['term']
    assert 'error' in invalid and second['cursor'] == layout['cursor']
    assert len(layout['corridors']) == 77 and [0,8] in layout['corridors']
    asyncio.run(lose_leader(folder, second['cursor']))
    print('PASS: persistent node CLI, operator lock, stale request, handoff, restart and leader loss')


if __name__ == '__main__':
    with TemporaryDirectory() as directory:
        check(Path(directory)/'local orbit')
