"""FS1-R8. Reconstruct a lost coordinator checkpoint in a clean process."""
from pathlib import Path
from tempfile import TemporaryDirectory
import subprocess
import sys

CONFORMANCE = Path(__file__).resolve().parent
sys.path.insert(0, str(CONFORMANCE))
sys.path.insert(0, str(CONFORMANCE / "python"))
from check_frame_control import scenario as control_scenario, worker
from check_live_votes import rejects, token_bytes
from core_wire import cbor, decode
from frame_discovery import DiscoveryMember, query, restore
from witness_wire import Group


def recover(fields, authority, owner, raw, acks, rpc):
    group = Group(fields)
    nonce = token_bytes(32)
    reports = [rpc(i, 'discover', query(owner, raw, acks, group.members[i], nonce))
               for i in (1, 2)]
    rejects('discovery quorum', restore, fields, authority, raw, nonce, reports[:1])
    rejects('report member', restore, fields, authority, raw, nonce, reports[:1]*2)
    rejects('report binding', restore, fields, authority, raw, token_bytes(32), reports)
    body, signature = decode(reports[1])
    broken = cbor([body, signature[:-1]+bytes([signature[-1]^1])])
    rejects('signature', restore, fields, authority, raw, nonce, [reports[0], broken])
    rejects('query binding', rpc, 1, 'discover', query(owner, raw, acks, group.members[2], nonce))
    with TemporaryDirectory() as empty:
        run = subprocess.run([sys.executable, '-I', '-B', str(Path(__file__).resolve()), 'restore'],
                             input=cbor([fields, authority, raw, nonce, reports]), cwd=empty,
                             stdout=subprocess.PIPE, timeout=25, check=True)
    print('PASS: R8 fresh process recovered checkpoint from signed reports 1 and 2')
    print('PASS: missing, duplicate, replayed, altered and wrong-target inputs refused')
    return run.stdout


def scenario(root, remote=None):
    control_scenario(root, remote, recover=recover, member_type=DiscoveryMember)


if __name__ == '__main__':
    if not __debug__:
        raise RuntimeError('requires assertions')
    if sys.argv[1:2] == ['worker']:
        sys.stdout.buffer.write(worker(Path(sys.argv[2]), sys.stdin.buffer.read(65537),
                                       DiscoveryMember))
    elif sys.argv[1:2] == ['restore']:
        assert not list(Path.cwd().iterdir())
        sys.stdout.buffer.write(restore(*decode(sys.stdin.buffer.read(65537))))
    else:
        with TemporaryDirectory() as folder:
            scenario(Path(folder))
