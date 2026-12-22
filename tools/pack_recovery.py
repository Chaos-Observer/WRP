"""Reproducible, source-only A1/E1/W1/W2/W3 review kit. Never include runtime databases or keys."""
import argparse
from io import BytesIO
from hashlib import sha256
from pathlib import Path
import re
import zipfile

ROOT = Path(__file__).resolve().parents[1]
FILES = {
    'wrp': '__init__.py workshop.py storage.py replay.py decisions.py budget.py escrow.py witness.py segments.py chunks.py retention.py capacity.py active_guard.py ordered.py receipts.py continuity.py liveness.py membership.py frames.py ingress.py subscription.py frame_stream.py identity.py retention_gate.py seal_journal.py coordinator_fence.py',
    'conformance': ('check_core_vector.py node/check_core_vector.mjs core_wire.py node/check_wire.mjs '
                    'identity_log.py check_identity.py agent_wire.py check_budget.py node/check_budget.mjs '
                    'escrow_wire.py check_escrow.py node/check_escrow.mjs node/escrow_oracle.mjs '
                    'witness_wire.py check_witness.py node/check_witness.mjs models/check_witness_model.py '
                    'segment_wire.py check_segments.py node/check_segments.mjs recovery/check_segment_safety.py '
                    'chunk_wire.py recovery/check_chunks.py node/check_chunks.mjs retention_wire.py check_retention.py capacity_wire.py check_control_capacity.py active_guard_wire.py recovery/check_active_guard.py node/audit_active.mjs scenarios/check_guard_audit.py ordered_wire.py check_ordered.py node/check_ordered.mjs receipt_wire.py recovery/check_receipts.py node/check_receipts.mjs continuity_wire.py check_archive_sync.py archive_worker.py ssh_archive.py ssh_live_votes.py check_live_votes.py standby_node.py check_standby.py node/audit_standby.mjs ssh_standby.py direct_node.py check_direct.py scenarios/check_liveness.py scenarios/check_rotation.py membership_wire.py check_membership.py node/audit_membership.mjs ssh_membership.py frame_wire.py check_frames.py node/audit_frames.mjs ssh_frames.py ingress_wire.py check_ingress.py recovery/check_ingress_recovery.py node/audit_ingress.mjs ssh_ingress.py subscription_wire.py scenarios/check_subscription.py node/audit_subscription.mjs frame_stream_wire.py frame_cursor.py check_frame_stream.py node/audit_frame_stream.mjs frame_archive.py recovery/check_frame_archive.py node/audit_frame_archive.mjs frame_retention.py recovery/check_frame_retention.py frame_coordination.py check_frame_coordination.py frame_rejoin.py check_frame_rejoin.py recovery/check_frame_takeover.py frame_fence.py check_frame_fence.py frame_control.py check_frame_control.py ssh_frame_control.py frame_discovery.py check_frame_discovery.py ssh_frame_discovery.py frame_lineage.py check_frame_lineage.py ssh_frame_lineage.py frame_catchup.py check_frame_catchup.py ssh_frame_catchup.py frame_retire.py check_frame_retire.py ssh_frame_retire.py frame_cost.py recovery/check_frame_cost.py ssh_direct.py node/audit_direct.mjs quic_continuity.py peer_tls.py check_orbit_peer.py orbit_generation.py'),
    'specs/v0.6': ('core-command-1.json core-decoding.json craft-exchange-1.json identity-1.json '
                   'agent-budget-1.json escrow-1.json witness-1.json segments-1.json chunks-1.json control-capacity-1.json ordered-1.json receipts-1.json'),
    'docs/v0.6': 'agent-budget.md escrow.md witness.md segments.md segment-safety.md chunks.md retention.md control-capacity.md active-guard.md ordered.md receipts.md archive-sync.md standby.md liveness.md rotation.md membership.md frames.md ingress.md subscription.md frame-stream.md frame-archive.md frame-retention.md frame-coordination.md frame-rejoin.md frame-takeover.md frame-fence.md frame-control.md frame-discovery.md frame-lineage.md frame-catchup.md frame-retire.md frame-cost.md',
}

README = """# WRP v0.6 恢复能力离线复核包

本包包含固定成员组的状态恢复、分段、归档与双归档安装门槛实验。
准备 Python 3.14、cryptography 50.0.2 和 Node.js 24 后，解压到新目录执行
`python verify.py`。可选 `python verify.py --jobs 3` 并行运行。
验证器先逐项检查 SHA256SUMS，再运行离线检查，包括 recovery/check_frame_retention.py 和 check_frame_coordination.py。

[FS1-R2 规约](docs/v0.6/frame-retention.md)定义启用双归档门槛的安装入口。
[FS1-R3 规约](docs/v0.6/frame-coordination.md)定义可恢复的分段切换。
[FS1-R4 规约](docs/v0.6/frame-rejoin.md)定义少一个见证时的安装和重新加入流程。
[FS1-R5 规约](docs/v0.6/frame-takeover.md)定义本机协调者接管。
[FS1-R6 规约](docs/v0.6/frame-fence.md)定义见证端协调者任期。
[FS1-R7 规约](docs/v0.6/frame-control.md)定义归档、安装及清理的分阶段回执。
[FS1-R8 规约](docs/v0.6/frame-discovery.md)定义双见证恢复检查点。
[FS1-R9 规约](docs/v0.6/frame-lineage.md)定义不同进度下的检查点选择。
[FS1-R10 规约](docs/v0.6/frame-catchup.md)定义多段追赶与重启。
[FS1-R11 规约](docs/v0.6/frame-retire.md)定义见证日志区间回收。
[FS1-R12 规约](docs/v0.6/frame-cost.md)定义归档复核与对照测量。
测试使用本机文件、临时密钥与进程退出，不证明跨机故障域或公网可用性。
源码和运行环境还需结合独立可信渠道检查，摘要清单本身不提供发布者认证。
本包没有数据库、运行密钥、生产凭据或平台产品实现。代码许可见 LICENSE。
"""

RUN = """from hashlib import sha256
from pathlib import Path
import os
import subprocess
import sys
import argparse
from concurrent.futures import ThreadPoolExecutor

parser = argparse.ArgumentParser()
parser.add_argument('--jobs', type=int, default=1)
args = parser.parse_args()
if not 1 <= args.jobs <= 8:
    parser.error('--jobs must be between 1 and 8')
root = Path(__file__).resolve().parent
for line in (root/'SHA256SUMS').read_text(encoding='ascii').splitlines():
    digest, name = line.split('  ', 1)
    if sha256((root/name).read_bytes()).hexdigest() != digest:
        raise SystemExit('checksum mismatch: ' + name)
env = dict(os.environ, PYTHONDONTWRITEBYTECODE='1', PYTHONUTF8='1')
env.pop('PYTHONOPTIMIZE', None)
env.pop('PYTHONPATH', None)
checks = ('check_budget.py','check_escrow.py','check_witness.py','models/check_witness_model.py','check_segments.py','recovery/check_segment_safety.py',
             'recovery/check_chunks.py','check_retention.py','check_control_capacity.py','recovery/check_active_guard.py','scenarios/check_guard_audit.py','check_ordered.py','node/check_ordered.mjs','recovery/check_receipts.py','node/check_receipts.mjs','check_archive_sync.py','check_live_votes.py','check_standby.py','check_direct.py','scenarios/check_liveness.py','scenarios/check_rotation.py','check_membership.py','check_frames.py','check_ingress.py','recovery/check_ingress_recovery.py','scenarios/check_subscription.py','check_frame_stream.py','recovery/check_frame_archive.py','recovery/check_frame_retention.py','check_frame_coordination.py','check_frame_rejoin.py','recovery/check_frame_takeover.py','check_frame_fence.py','check_frame_control.py','check_frame_discovery.py','check_frame_lineage.py','check_frame_catchup.py','check_frame_retire.py','recovery/check_frame_cost.py','node/check_budget.mjs','node/check_escrow.mjs','node/check_witness.mjs','node/check_segments.mjs','node/check_chunks.mjs')
def execute(file):
    executable = sys.executable if file.endswith('.py') else 'node'
    run = subprocess.run([executable, str(root/'conformance'/file)], cwd=root, env=env, timeout=300, capture_output=True, text=True, encoding='utf8', errors='replace')
    return file, run.returncode, run.stdout + run.stderr
failures = []
with ThreadPoolExecutor(args.jobs) as pool:
    for name, code, output in pool.map(execute, checks):
        print(name, 'exit_code', code, flush=True)
        print(output, flush=True)
        if code:
            failures.append(name)
if failures:
    raise SystemExit('FAIL: ' + ', '.join(failures))
print(f'PASS: manifest and {len(checks)} offline recovery checks')
"""


def build(output=None):
    files = {'README.md':README.encode(), 'verify.py':RUN.encode(), 'LICENSE':(ROOT/'LICENSE').read_bytes()}
    for folder,names in FILES.items():
        for name in names.split():
            path = folder+'/'+name
            data = (ROOT/path).read_text(encoding='utf8')
            if name.endswith('.md'):
                def link(m):
                    target = (ROOT/folder/m[2]).resolve()
                    return m[0] if target.is_relative_to(ROOT) and target.relative_to(ROOT).as_posix() in allowed else m[1]
                allowed = {d+'/'+f for d,entries in FILES.items() for f in entries.split()}
                data = re.sub(r'\[([^\]]+)\]\(([^)]+)\)',link,data)
            files[path] = data.encode('utf8')
    files['SHA256SUMS'] = ''.join(f'{sha256(data).hexdigest()}  {name}\n'
                                  for name,data in sorted(files.items())).encode('ascii')
    out = Path(output) if output else ROOT/'artifacts'/'frame-cost'/'wrp-recovery-v0.6-lab-fs1-r12.zip'
    out.parent.mkdir(parents=True,exist_ok=True)
    buffer = BytesIO()
    with zipfile.ZipFile(buffer,'w') as archive:
        for name,data in sorted(files.items()):
            entry = zipfile.ZipInfo(name)
            entry.create_system = 3
            entry.external_attr = 0o100644 << 16
            archive.writestr(entry,data,compress_type=zipfile.ZIP_DEFLATED)
    data = buffer.getvalue()
    if out.exists() and out.read_bytes() != data:
        raise FileExistsError('refusing to replace different review kit: ' + str(out))
    if not out.exists():
        with out.open('xb') as stream:
            stream.write(data)
    print(out.name,len(files),'files',sha256(data).hexdigest())


if __name__=='__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path)
    build(parser.parse_args().output)
