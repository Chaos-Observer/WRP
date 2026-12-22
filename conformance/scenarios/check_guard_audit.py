"""Independent offline G1 comparison of two quiescent database files."""
from hashlib import sha256
import json
from pathlib import Path
import shutil
import subprocess
from tempfile import TemporaryDirectory

import sys
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from check_control_capacity import origin, members
from check_identity import public
from core_wire import decode
from wrp.active_guard import ActiveGuard
from wrp.witness import head


def inspect(log,pin,member,*,error=None):
    tool = Path(__file__).resolve().parents[1] / 'node' / 'audit_active.mjs'
    config = origin.config.hex()
    before = [sha256(p.read_bytes()).digest() for p in (log,pin)]
    run = subprocess.run(['node',tool,log,pin,config,member.hex(),config,'0'],
                         capture_output=True,text=True,timeout=20)
    assert before==[sha256(p.read_bytes()).digest() for p in (log,pin)]
    if error:
        assert run.returncode==1 and json.loads(run.stderr.splitlines()[-1])==dict(match=False,error=error),run
    else:
        assert run.returncode==0,run.stderr
        return json.loads(run.stdout)


def check(root):
    log,pin = root/'active.db',root/'guard.db'
    member = public(members[0])
    guard = ActiveGuard(pin,origin,member,create=True)
    voter = guard.witness(log,origin,create=True)
    assert inspect(log,pin,member)['count']==0
    source = Path(__file__).resolve().parents[2]/'specs/v0.6/control-capacity-1.json'
    vector = json.loads(source.read_text(encoding='utf8'))
    term,history,_ = decode(bytes.fromhex(vector['certificate']))
    voter.prepare(term)
    voter.accept(term,history,adoption=True)
    shutil.copyfile(log,root/'old.db')
    higher = 2**63-1
    assert voter.prepare(higher)==(term,history)
    assert inspect(log,pin,member)==dict(match=True,position='0',promised=str(higher),
        accepted=str(term),count=len(history),bytes=sum(map(len,history)),
        root=head(origin.config,history).hex())
    inspect(root/'old.db',pin,member,error='guard mismatch')
    inspect(log,pin,public(members[1]),error='guard binding')
    # A different valid history at the same terms and length must fail the comparison.
    alt = ActiveGuard(root/'other.db',origin,member,create=True)
    other = alt.witness(root/'different.db',origin,create=True)
    other.prepare(term)
    other.accept(term,history[:-1]+[b'other'],adoption=True)
    other.prepare(higher)
    inspect(root/'different.db',pin,member,error='guard mismatch')
    print('PASS: G1 Node.js read-only audit, exact int64, stale copy, wrong member, divergent history')


if __name__=='__main__':
    with TemporaryDirectory() as folder:
        check(Path(folder))
