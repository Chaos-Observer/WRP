"""Record one local verification run with byte-exact logs and input fingerprints.

Runs with the current interpreter and never installs dependencies or publishes files.
An output directory must be new. Reports retain failures and source changes.
"""
import argparse
from datetime import datetime, timezone
import hashlib
import importlib.metadata
import json
from pathlib import Path
import platform
import re
import subprocess
import sys
import os

ROOT = Path(__file__).resolve().parents[1]


def digest(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def inventory(root):
    root = Path(root)
    files = {root / name for name in ('pyproject.toml', 'LICENSE', 'AGENTS.md', 'README.md', 'Cargo.toml', 'Cargo.lock')}
    for folder in ('wrp', 'wrp_runtime', 'wrp_lab', 'conformance', 'tools', 'specs', 'docs', 'crates'):
        files.update(p for p in (root / folder).rglob('*') if p.is_file()
                     and '__pycache__' not in p.parts and p.suffix not in ('.pyc', '.pyo'))
    portal = root.parent / 'WRP-Platform'
    if portal.is_dir():
        files.update(portal / name for name in ('AGENTS.md', 'README.md', 'package.json', 'pnpm-lock.yaml', 'pnpm-workspace.yaml', 'tsconfig.json', 'tsconfig.node.json', 'vite.config.ts', 'vitest.config.ts', 'playwright.config.ts', 'index.html', '.gitignore'))
        for folder in ('src', 'browser-tests'):
            files.update(p for p in (portal / folder).rglob('*') if p.is_file() and p.suffix not in ('.tsbuildinfo', '.map'))
    inventory = {}
    for path in sorted(files):
        if not path.is_file():
            continue
        name = path.relative_to(root).as_posix() if root in path.parents or path == root else f'../WRP-Platform/{path.relative_to(portal).as_posix()}'
        inventory[name] = digest(path)
    return inventory


def summarize(output, returncode):
    """Require a single complete, successful suite footer and every paired check result."""
    checks = []
    pending = None
    errors = []
    footers = []
    for line in output.decode('utf-8', errors='replace').splitlines():
        match = re.fullmatch(r'Running (.+)', line)
        if match:
            if pending is not None:
                errors.append('check has no exit code')
            pending = match.group(1)
        match = re.fullmatch(r'exit_code (-?\d+)', line)
        if match:
            if pending is None:
                errors.append('exit code has no check')
            else:
                checks.append(dict(name=pending, exit_code=int(match.group(1))))
                pending = None
        match = re.fullmatch(r'PASS: (\d+) local checks', line)
        if match:
            footers.append(int(match.group(1)))
    if pending is not None:
        errors.append('unfinished check')
    if len(footers) != 1 or (footers and footers[0] != len(checks)):
        errors.append('missing or inconsistent suite footer')
    if len({row['name'] for row in checks}) != len(checks):
        errors.append('duplicate check names')
    passed = returncode == 0 and not errors and bool(checks) and all(row['exit_code'] == 0 for row in checks)
    return dict(passed=passed, check_count=len(checks), passed_count=sum(row['exit_code'] == 0 for row in checks),
                failed_checks=[row for row in checks if row['exit_code']], checks=checks, parse_errors=errors)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--jobs', type=int, default=4, choices=range(1, 9))
    parser.add_argument('--quick', action='store_true')
    args = parser.parse_args()
    # Even jobs=1 uses the verifier's paired-result output format via a worker pool.
    # The ordinary verifier currently prints paired exit codes only with jobs>1.
    if args.jobs == 1:
        parser.error('evidence capture requires --jobs 2 through 8')
    output = args.output.resolve()
    if output == ROOT or ROOT in output.parents and not (ROOT / 'artifacts') in output.parents:
        parser.error('in-checkout reports must be placed under artifacts')
    output.mkdir(parents=True, exist_ok=False)
    before = inventory(ROOT)
    command = [sys.executable, str(ROOT / 'tools/verify.py'), '--jobs', str(args.jobs)]
    if args.quick:
        command.append('--quick')
    env = dict(os.environ, PYTHONUTF8='1', PYTHONDONTWRITEBYTECODE='1')
    env.pop('PYTHONOPTIMIZE', None)
    started = datetime.now(timezone.utc).isoformat()
    with (output / 'verify.log').open('xb') as log:
        try:
            result = subprocess.run(command, cwd=ROOT, env=env, stdout=log, stderr=subprocess.STDOUT, timeout=1800)
            code = result.returncode
        except subprocess.TimeoutExpired:
            code = 124
    raw = (output / 'verify.log').read_bytes()
    after = inventory(ROOT)
    changed = sorted(name for name in set(before) | set(after) if before.get(name) != after.get(name))
    report = summarize(raw, code)
    report['passed'] = report['passed'] and not changed
    packages = {}
    for name in ('cryptography', 'cbor2', 'jsonschema', 'pip'):
        try:
            packages[name] = importlib.metadata.version(name)
        except importlib.metadata.PackageNotFoundError:
            packages[name] = None
    report.update(schema='wrp-verification-evidence/1', started_utc=started,
                  finished_utc=datetime.now(timezone.utc).isoformat(), exit_code=code,
                  mode='quick' if args.quick else 'full', jobs=args.jobs,
                  command=['python', 'tools/verify.py', '--jobs', str(args.jobs)] + (['--quick'] if args.quick else []),
                  python=platform.python_version(), platform=platform.platform(), dependencies=packages,
                  source_before=before, source_after=after, changed_inputs=changed,
                  log_file='verify.log', log_sha256=digest(output / 'verify.log'),
                  hash_representation='exact file bytes, no newline translation',
                  scope='Local repository checks only. No new physical multi-host, public network, independent-operator or production acceptance.')
    with (output / 'verification.json').open('x', encoding='utf-8', newline='\n') as stream:
        json.dump(report, stream, ensure_ascii=False, indent=2)
        stream.write('\n')
    print(json.dumps({k: report[k] for k in ('passed', 'check_count', 'passed_count', 'failed_checks', 'changed_inputs', 'log_sha256')}, indent=2))
    return 0 if report['passed'] else 1


if __name__ == '__main__':
    raise SystemExit(main())
