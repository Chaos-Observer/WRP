"""Verify end-user projections against a fresh W1 group, including negative cases."""
from copy import deepcopy
from pathlib import Path
import sys
from tempfile import TemporaryDirectory

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from check_ingress import scenario
from check_live_votes import cbor, decode, rejects
sys.path.insert(0, str(Path(__file__).resolve().parents[2]/'tools'))
from project_ingress import project, operation


if __name__ == '__main__':
    if not __debug__:
        raise RuntimeError('requires assertions')
    with TemporaryDirectory() as tmp:
        source = scenario(Path(tmp))
    root = source['root']
    trace = project(source, root)['snapshots']
    assert [s['entries'] for s in trace] == [0,1,2,3,4,5,6,6,7,8]
    assert [s['budget'] for s in trace] == [2,2,2,1,1,1,0,0,0,0]
    assert all(r['status'] == 'ADMITTED' for r in trace[2]['operations'])
    assert trace[2]['owners'] == [-1,-1,-1] and trace[3]['owners'] == [0,-1,-1]
    assert trace[5]['revoked'] is False and trace[6]['revoked'] is True
    assert trace[6]['root'] == trace[7]['root'] and trace[6]['term'] != trace[7]['term']
    assert trace[9]['alive'] == [False, True, False]
    assert operation([0,2**63-1,1,'take',0], 'TAKEN')['id'] == '9223372036854775807'
    rejects('root pin', project, source, '0'*64)
    for reason in ['progress', 'reports', 'history changed', 'signature', 'final root']:
        data = deepcopy(source)
        commits = data['commits']
        if reason == 'progress':
            commits[7] = commits[6]
        elif reason == 'reports':
            data['reports'][2] = '00'
        elif reason == 'history changed':
            commits[2], commits[3] = commits[3], commits[2]
        elif reason == 'signature':
            term, history, votes = decode(bytes.fromhex(commits[4]))
            votes[0][2] = bytes(64)
            commits[4] = cbor([term, history, votes]).hex()
        else:
            commits.pop()
        rejects(reason, project, data, root)
    print('PASS: verified projection, takeover, 63-bit identifiers and 6 rejection cases')
