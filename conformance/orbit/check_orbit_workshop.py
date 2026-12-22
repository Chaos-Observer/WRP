"""Verify one material balance through a lost reply, election, and full restart."""
import asyncio
from copy import deepcopy
from pathlib import Path
from tempfile import TemporaryDirectory

import sys
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from check_orbit_cluster import session
from check_orbit_peer import refused
from orbit_cluster import Cluster, exclusive
from orbit_generation import Deck, digest
from orbit_workshop import PROFILE


def validate_replay():
    manifest = dict(profile=PROFILE, world='port', seed='aurora', size=8)
    deck = Deck(manifest)
    origin = deck.cursor()
    deck.production('craft', 'hull-01', '-')
    deck.production('finish', 'hull-01', '-')
    deck.production('install', 'hull-01', 7)
    page = deck.page(origin)
    restored = Deck(manifest)
    invalid = deepcopy(page)
    head = digest([PROFILE, 'install', invalid[1][1][-1], 3, 'hull-01', 64])
    invalid[1][2][3:] = [64, head]
    invalid[2][-1] = head
    with refused(ValueError):
        restored.apply(invalid)
    assert restored.cursor() == origin and restored.inventory()['available'] == 3
    restored.apply(page)
    assert restored.inventory() == deck.inventory()
    with refused(ValueError):
        restored.production('install', 'hull-01', 8)
    assert deck.cursor() == restored.cursor()
    legacy = Deck(dict(manifest, profile='orbit-grid/1'))
    with refused(ValueError):
        legacy.production('craft', 'hull-01', '-')


async def lost_reply(path, expected):
    with exclusive(path):
        cluster = Cluster(path)
        try:
            await cluster.start()
            slot, _, start = await cluster.active()
            assert start == expected
            # Consume the raw response without delivering it to the operator.
            child = cluster.writers[slot]
            await child.write(['production', start, 'install', 'hull-01', 7])
            await child.read()
            child.proc.kill()
            await child.proc.wait()
            retry = await cluster.command(['install', 'hull-01', '7'])
            assert retry['duplicate'] and retry['position'] == 4
            assert retry['cursor'][1] == 4 and retry['installed'] == {'hull-01': 7}
            assert retry['stock'] == [] and retry['available'] == 0
            with refused(ValueError):
                await cluster.command(['install', 'hull-01', '8'])
            return retry['cursor']
        finally:
            await cluster.close()


def run(folder):
    validate_replay()
    session(folder, 'init', '--workshop')
    rows = session(folder, 'run', inputs=(
        'inventory\nfinish hull-01\ncraft hull-01\ncraft hull-01\ncraft extra\n'
        'install hull-01 7\nswitch\nfinish hull-01\ninstall hull-01 64\n'
        'remove 2 0 1\ninventory\nquit\n'))
    _, before, missing, craft, repeat, shortage, early, switch, finished, bad, edit, stock = rows
    assert before['available'] == 3 and craft['reserved'] == 3
    assert craft['cursor'] == repeat['cursor'] == switch['cursor'] and repeat['duplicate']
    assert all('error' in x for x in (missing, shortage, early, bad))
    assert finished['stock'] == ['hull-01'] and not finished['pending']
    assert stock['cursor'] == edit['cursor'] and stock['cursor'][1] == 3
    final = asyncio.run(lost_reply(folder, stock['cursor']))
    state, after, replay, history, layout = session(
        folder, 'run', inputs='inventory\nfinish hull-01\nhistory\nmap\nquit\n')
    assert state['cursor'] == after['cursor'] == history['cursor'] == layout['cursor'] == final
    assert replay['duplicate'] and replay['position'] == 2 and not replay['stock']
    assert after['available'] == after['reserved'] == 0 and not after['pending']
    assert after['installed'] == layout['installed'] == {'hull-01': 7}
    assert [row[1] for row in history['edits']] == ['craft','finish',0,'install']
    print('PASS: deck workshop, 3 alloy -> 1 installed panel, lost ACK, failover, replay and restart')


if __name__ == '__main__':
    with TemporaryDirectory() as directory:
        run(Path(directory)/'port')
