"""Finite safety examples for the candidate authority contract. No network or crypto."""
from itertools import combinations, permutations, product


def check(condition, trace):
    if not condition:
        raise AssertionError(trace)


def quorum_cases():
    members = 'ABC'
    majorities = list(combinations(members, 2))
    count = 0
    for chosen, promised in product(majorities, repeat=2):
        # A minority can hold a different value from an earlier proposal.
        accepted = {m: (2, 'reserve') if m in chosen else (1, 'compete') for m in members}
        floors = {m: 3 if m in promised else 2 for m in members}
        recovered = max(accepted[m] for m in promised)[1]
        possible = {m for m in members if floors[m] <= 2}
        check(recovered == 'reserve' and len(possible) < 2, (chosen, promised))
        count += 1
    # Negative control: a lone reader can miss the chosen value.
    check(any(not set(q).intersection([m]) for q in majorities for m in members), 'minority')
    return count


def deliveries():
    count = 0
    # Old and new dispatcher share the same business event key. A new dispatcher
    # must wait for installation. Model an additional retry after installation.
    for order in permutations(('old', 'install', 'new', 'old-retry')):
        if order.index('new') < order.index('install'):
            continue
        floor, effects, seen = 1, [], set()
        for action in order:
            if action == 'install':
                floor = 2
                continue
            term = 2 if action == 'new' else 1
            if term < floor:
                continue
            if 'panel' not in seen:
                seen.add('panel')
                effects.append((action, floor))
        check(len(effects) == 1, order)
        check(not (effects[0][0].startswith('old') and effects[0][1] == 2), order)
        count += 1
    return count


def replay(records, anchor):
    if len(records) < len(anchor) or records[:len(anchor)] != anchor:
        return 'UNTRUSTED'
    if any(i != expected for expected, (i, _) in enumerate(records, 1)):
        return 'UNTRUSTED'
    epoch, available, job = 1, 3, None
    for _, event in records:
        if event == 'reserve' and job is None and epoch == 1:
            available -= 3
            job = 'held'
        elif event == 'revoke':
            epoch += 1
        elif event == 'finish' and job == 'held':
            if epoch == 1:
                job = 'made'
            else:
                job = 'returned'
                available += 3
    return available, job


def history_cases():
    prefix = [(1, 'reserve'), (2, 'revoke')]
    for records in (prefix[:1], [(1, 'reserve'), (2, 'finish')], prefix+[(4, 'finish')]):
        check(replay(records, prefix) == 'UNTRUSTED', records)
    for actions, expected in [(('finish', 'revoke'), (0, 'made')),
                              (('revoke', 'finish'), (3, 'returned'))]:
        for retry in ('reserve', 'finish'):
            log = list(enumerate(['reserve', *actions, retry], 1))
            check(replay(log, log[:2]) == expected, log)
    return 7


if __name__ == '__main__':
    print('PASS: quorum pairs', quorum_cases(), 'delivery schedules', deliveries(),
          'history and revocation cases', history_cases())
