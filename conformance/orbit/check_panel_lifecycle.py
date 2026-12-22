"""Lifecycle regression through the actual five-process operator."""
from pathlib import Path
from tempfile import TemporaryDirectory
import sys
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from check_orbit_cluster import session
from check_orbit_peer import refused
from orbit_generation import Deck, LIFECYCLE, digest


def replay():
    manifest = dict(profile=LIFECYCLE, seed='aurora', world='port', size=8)
    deck = Deck(manifest)
    origin = deck.cursor()
    deck.production('craft', 'p', '-')
    deck.production('finish', 'p', '-')
    deck.production('install', 'p', [7, 2])
    deck.production('uninstall', 'p', [7, 3])
    deck.production('install', 'p', [7, 4])
    with refused(ValueError):
        deck.production('recycle', 'p', ['-', 5])
    with refused(ValueError):
        deck.production('uninstall', 'p', [7, True])
    # Even a correctly hashed stale removal cannot mutate a replayed prefix.
    old = [7, 3]
    head = digest([LIFECYCLE, 'uninstall', deck.head, 6, 'p', old])
    bad = [origin, deck.log + [[6, 'uninstall', 'p', old, head]], [deck.base, 6, head]]
    target = Deck(manifest)
    with refused(ValueError):
        target.apply(bad)
    assert target.cursor() == origin and target.inventory()['available'] == 3
    target.apply(deck.page(origin))
    assert target.inventory()['installed'] == {'p': 7}


def scenario(folder):
    session(folder, 'init', '--lifecycle')
    rows = session(folder, 'run', inputs="""craft panel
finish panel
install panel 7 2
recycle panel 3
uninstall panel 8 3
uninstall panel 7 3
switch
install panel 7 4
uninstall panel 7 3
install panel 8 4
inventory
quit
""")
    _, _, _, first, blocked, wrong, off, switch, again, delayed, conflict, inventory = rows
    assert first['position'] == 3 and off['stock'] == ['panel']
    assert 'error' in blocked and 'error' in wrong and 'error' in conflict
    assert switch['cursor'] == off['cursor']
    assert delayed['duplicate'] and delayed['position'] == 4
    assert delayed['cursor'] == again['cursor'] == inventory['cursor']
    assert inventory['installed'] == {'panel': 7} and inventory['versions']['panel'] == 5
    rows = session(folder, 'run', inputs="""uninstall panel 7 5
install panel 9 6
map
uninstall panel 9 7
recycle panel 8
recycle panel 8
craft next
finish next
recycle panel 8
install panel 1 9
inventory
quit
""")
    _, _, moved, layout, _, recovered, retry, _, _, late, invalid, stock = rows
    assert moved['installed'] == layout['installed'] == {'panel': 9}
    assert recovered['available'] == retry['available'] == 3 and retry['duplicate']
    assert late['duplicate'] and late['position'] == 9 and late['available'] == 0
    assert 'error' in invalid and stock['stock'] == ['next'] and stock['recycled'] == ['panel']
    _, current, history = session(folder, 'run', inputs='inventory\nhistory\nquit\n')
    assert current == stock and len(history['edits']) == 11
    print('PASS: lifecycle, stale uninstall, reuse, switch, restart, duplicate refund and conservation')


if __name__ == '__main__':
    replay()
    with TemporaryDirectory() as root:
        scenario(Path(root)/'station')
