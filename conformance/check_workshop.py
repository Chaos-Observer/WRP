"""Black-box checks across fresh processes, concurrent requests and directories."""
from concurrent.futures import ThreadPoolExecutor
import json
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory

ROOT = Path(__file__).resolve().parents[1]


def run(folder, *args, code=0):
    result = subprocess.run([sys.executable, '-m', 'wrp', '--world', folder, *args],
                            cwd=ROOT, capture_output=True, timeout=30)
    assert result.returncode == code, (args, result.stdout, result.stderr)
    return json.loads(result.stderr if code == 2 else result.stdout)


def check(root):
    a, b = root / 'port #1', root / 'port %2'
    assert 'error' in run(a, 'status', code=2) and not a.exists()
    first = run(a, 'init')
    assert 'error' in run(a, 'init', code=2)
    assert run(a, 'status') == first
    other = run(b, 'init')
    assert first['actor'] != other['actor'] and first['world'] != other['world']
    assert run(a, 'finish', 'unknown', code=1)['state'] == 'UNKNOWN'
    for epoch in ('0', '-1', str(2**63)):
        run(a, 'craft', 'bad', '--epoch', epoch, code=2)
    run(a, 'revoke', '--epoch', '2', code=2)
    assert run(a, 'history') == []
    request = ('craft', 'one', '--epoch', '1')
    with ThreadPoolExecutor(4) as pool:
        receipts = list(pool.map(lambda _: run(a, *request), range(4)))
    assert receipts == [dict(operation='one', decision='RESERVED', position=1)] * 4
    assert run(a, 'craft', 'one', '--epoch', '2', code=1)['decision'] == 'ID_CONFLICT'
    assert run(a, 'status')['reserved'] == 3
    assert run(a, 'cancel', 'one')['state'] == 'CANCELLED'
    assert run(a, 'finish', 'one')['state'] == 'CANCELLED'
    assert run(a, *request) == receipts[0]
    assert run(a, 'status')['available'] == 3
    run(a, 'craft', 'two', '--epoch', '1')
    assert run(a, 'revoke', '--epoch', '1') == dict(epoch=2, released=3, changed=True)
    assert run(a, 'finish', 'two')['state'] == 'REVOKED'
    assert run(a, 'craft', 'late', '--epoch', '1', code=1)['decision'] == 'DENIED'
    receipt = run(a, 'craft', 'three', '--epoch', '2')
    assert run(a, 'revoke', '--epoch', '1') == dict(epoch=2, released=0, changed=False)
    assert run(a, 'craft', 'four', '--epoch', '2', code=1)['decision'] == 'INSUFFICIENT_QUANTITY'
    assert run(a, 'task', 'three')['state'] == 'RESERVED'
    final = run(a, 'finish', 'three')
    assert final['state'] == 'COMPLETED'
    assert run(a, 'craft', 'three', '--epoch', '2') == receipt
    assert run(a, 'cancel', 'three') == run(a, 'finish', 'three') == final
    run(a, 'revoke', '--epoch', '2')
    assert run(a, 'status') == dict(first, available=0, panels=['three'], epoch=3, position=8)
    events = run(a, 'history')
    assert [e['position'] for e in events] == list(range(1, 9))
    assert [e['state'] for e in events] == [
        'RESERVED', 'CANCELLED', 'RESERVED', 'REVOKED', 'DENIED', 'RESERVED',
        'INSUFFICIENT_QUANTITY', 'COMPLETED']
    assert run(b, 'status') == other
    run(b, *request)
    with ThreadPoolExecutor(2) as pool:
        states = list(pool.map(lambda cmd: run(b, cmd, 'one')['state'], ('finish', 'cancel')))
    assert states[0] == states[1] and states[0] in ('CANCELLED', 'COMPLETED')
    status = run(b, 'status')
    assert status['available'] + 3 * len(status['panels']) == 3
    assert status['position'] == 2 and not status['pending']


if __name__ == '__main__':
    with TemporaryDirectory() as temp:
        check(Path(temp))
    print('Workshop persistence, isolation, retries, revocation and races passed')
