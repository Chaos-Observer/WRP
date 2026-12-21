"""Run the local WRP evidence suite. No remote hosts, persistent services or credentials."""
import argparse
from concurrent.futures import ThreadPoolExecutor
import importlib.util
import os
from pathlib import Path
import shutil
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--quick', action='store_true', help='check the core wire fixtures only')
    parser.add_argument('--jobs', type=int, default=1, help='parallel local checks, 1 to 8')
    args = parser.parse_args()
    if not 1 <= args.jobs <= 8:
        parser.error('--jobs must be between 1 and 8')
    node = shutil.which('node')
    if not node:
        parser.error('Node.js 24 required')
    python = sys.executable
    if not args.quick:
        required_modules = {'cbor2': 'cbor2', 'cryptography': 'cryptography', 'jsonschema': 'jsonschema'}
        missing = [package for module, package in required_modules.items()
                   if importlib.util.find_spec(module) is None]
        if missing:
            parser.error('full suite dependencies are missing: ' + ', '.join(missing) +
                         '. Install them with `python -m pip install ".[test]"`')
    suite = ROOT / 'conformance'
    scripts = ['check_core_vector.py'] if args.quick else sorted(p.name for p in suite.glob('check_*.py'))
    jobs = [[python, str(suite / name)] for name in scripts]
    if args.quick:
        jobs.append([python, str(suite / "check_handshake.py"), "--vectors"])
    jobs.extend([node, str(suite / name)] for name in ('check_core_vector.mjs', 'check_wire.mjs', 'check_budget.mjs',
                                                     'check_escrow.mjs', 'check_witness.mjs', 'check_segments.mjs'))
    if not args.quick:
        jobs.extend([[node, str(suite / 'check_chunks.mjs')], [node, str(suite / 'check_ordered.mjs')], [node, str(suite / 'check_receipts.mjs')],
                     [python, str(suite / 'peer_recovery.py')], [python, '-m', 'wrp_lab.test_lab']])
    env = dict(os.environ, PYTHONUTF8='1', PYTHONDONTWRITEBYTECODE='1')
    env.pop('PYTHONOPTIMIZE', None)
    if args.jobs == 1:
        for job in jobs:
            print('Running', Path(job[1]).name if job[-1] == "--vectors" else Path(job[-1]).name, flush=True)
            subprocess.run(job, cwd=ROOT, env=env, timeout=180, check=True)
    else:
        def execute(job):
            try:
                result = subprocess.run(job, cwd=ROOT, env=env, timeout=240,
                                        capture_output=True, text=True, encoding='utf8', errors='replace')
                return job, result.returncode, result.stdout + result.stderr
            except subprocess.TimeoutExpired as exc:
                return job, 124, 'TIMEOUT after 240 seconds\n' + str(exc)
        failed = []
        with ThreadPoolExecutor(args.jobs) as workers:
            for job, code, output in workers.map(execute, jobs):
                name = Path(job[-1]).name
                print('Running', name, flush=True)
                print(output, end='' if output.endswith('\n') else '\n', flush=True)
                print('exit_code', code, flush=True)
                if code:
                    failed.append(name)
        if failed:
            raise SystemExit('FAIL: ' + ', '.join(failed))
    print(f'PASS: {len(jobs)} local checks')


if __name__ == '__main__':
    main()
