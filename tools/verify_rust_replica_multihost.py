"""Three trusted voters with retained databases and controlled failure.

By default, one voter per physical host. The explicit two-host workshop
exercise shares a Linux host and must not be used as three-host evidence.

Uses authorized hosts and prior SSH pins. Credentials are process-environment
input only. Synthetic identities are temporary. No system packages, firewall
rules or service configuration are changed. Does not establish WAN acceptance.
"""
import argparse
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
import json
import io
import traceback
import os
from pathlib import Path
import shlex
import socket
import subprocess
import tempfile
import time

from verify_rust_multihost import ROOT, Remote, bundle, digest, identity


class LocalProcess:
    def __init__(self, binary, config, initialize=False):
        self.child = subprocess.Popen([str(binary), str(config)] + (["--initialize"] if initialize else []),
                                      stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        self.stdout = self.child.stdout

    def stop(self):
        if self.child.poll() is None:
            self.child.kill()
        self.child.communicate(timeout=15)


class RemoteProcess:
    def __init__(self, remote, initialize=False, service="world"):
        self.remote = remote
        q = shlex.quote
        # A timeout guardian bounds the process even if this controller dies.
        script = 'echo $$ > ' + q(remote.directory + '/replica.pid') + '; exec ' + q(remote.directory + f'/target/debug/wrp-{service}-replica') + ' ' + q(remote.directory + '/replica.json') + (' --initialize' if initialize else '')
        _, self.stdout, self.stderr = remote.client.exec_command('timeout -k 5 600 sh -c ' + q(script), timeout=20)
        self.stopped = False

    def stop(self):
        if self.stopped:
            return
        # Only the exact generated test PID is terminated.
        code, raw = self.remote.command('test ! -f ' + shlex.quote(self.remote.directory + '/replica.pid') + ' || kill -KILL $(cat ' + shlex.quote(self.remote.directory + '/replica.pid') + ')')
        self.stdout.channel.settimeout(20)
        self.stdout.read()
        self.stderr.read()
        self.stdout.channel.recv_exit_status()
        self.stopped = True


def free_port():
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.bind(('0.0.0.0', 0))
        return s.getsockname()[1]


def remote_port(remote):
    code, raw = remote.command("python3 -c 'import socket;s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM);s.bind((\"0.0.0.0\",0));print(s.getsockname()[1])'")
    if code:
        raise RuntimeError('remote UDP allocation probe failed')
    return int(raw.strip())


def binary_hashes(binaries):
    return {path.name: digest(path.read_bytes()) for pair in binaries.values() for path in pair}


def install_replicas(remote, root, binaries):
    """Install only selected Linux voters in the existing per-run private directory."""
    arch = remote.record['architecture']
    if arch not in ('aarch64', 'x86_64'):
        raise RuntimeError('unsupported remote architecture')
    target = arch + '-unknown-linux-musl'
    source = root / target / 'debug'
    destination = remote.directory + '/target/debug'
    code, _ = remote.command('mkdir -p ' + shlex.quote(destination))
    if code:
        raise RuntimeError('cannot create remote binary directory')
    hashes = {}
    for service in binaries:
        name = f'wrp-{service}-replica'
        data = (source / name).read_bytes()
        machine = 183 if arch == 'aarch64' else 62
        if len(data) < 64 or data[:6] != b'\x7fELF\x02\x01' or int.from_bytes(data[18:20], 'little') != machine:
            raise RuntimeError('wrong ELF architecture: ' + name)
        path = destination + '/' + name
        # Pipelined transfer inside the run's private mktemp directory.
        remote.sftp.putfo(io.BytesIO(data), path, file_size=len(data), confirm=True)
        remote.sftp.chmod(path, 0o600)
        expected = digest(data)
        code, raw = remote.command('sha256sum -- ' + shlex.quote(path))
        if code or raw.split(maxsplit=1)[:1] != [expected.encode('ascii')]:
            raise RuntimeError('replica upload mismatch: ' + name)
        remote.sftp.chmod(path, 0o700)
        hashes[name] = expected
    return {'target': target, 'verified_sha256': hashes, 'ssh_pin_matches_prior_evidence': True,
            'trust_limit': 'Original first-use SSH pins were not independently confirmed out of band.'}


def workshop_checks(leader, routed, request, check, processes, start, routes, client_binary, local):
    """Single-domain shared grant trial. The native clients never depend on a portal."""
    account, device = [40]*32, [6]*32
    denied = {'Refused': 'Unauthorized'}

    def submit(operation, action, **fields):
        return {'Submit': {'domain': [11]*32, 'account': account, 'operation': [operation]*16,
                           'action': {action: fields}}}

    def enroll(key):
        return submit(key, 'Enroll', device=device, epoch=0, key=[2]*32, expires=4000000000)

    def delegate(key, enrollment):
        return submit(key, 'Delegate', device=device, epoch=0, enrollment=[enrollment]*16,
                      agents=[[3]*32, [4]*32], uses=1, expires=3999999999)

    def craft(key, grant, material):
        return submit(key, 'Craft', grant=[grant]*16, material=[material]*32)

    def lookup(actor, message):
        return {'Lookup': {'original_actor': [actor]*32, 'intent': message['Submit']}}

    def events(after):
        return {'Events': {'account': account, 'after': after}}

    def recorded(command, actor=1, *, offline=False):
        result = subprocess.run([str(client_binary.resolve()), str(local / f'routed-{actor}.json'),
                                 '--journal', str(local / f'journal-{actor}.sqlite')],
                                input=json.dumps(command).encode(), stdout=subprocess.PIPE,
                                stderr=subprocess.PIPE, timeout=20)
        if offline:
            return (result.returncode == 1 and
                    json.loads(result.stderr).get('error') == 'no enrolled workshop replica provided a matching quorum read')
        if result.returncode:
            raise RuntimeError('recorded client failed ' + result.stderr.decode(errors='replace'))
        return json.loads(result.stdout)

    def sync():
        return recorded({'Sync': {'account': account}})['Synced']

    def by_key(command, key):
        return {command: {'account': account, 'operation': [key]*16}}

    first, _ = leader()
    check('stranger-enrollment-refused', routed(enroll(1), 5) == denied)
    check('controller-enrolled-device', routed(enroll(1))['Decision']['outcome'] == 'Enrolled')
    check('nondevice-delegation-refused', routed(delegate(2, 1), 3) == denied)
    check('one-shared-grant', routed(delegate(2, 1), 2)['Decision']['outcome'] == 'Delegated')
    choices = [(3, craft(3, 2, 7)), (4, craft(4, 2, 8))]
    with ThreadPoolExecutor(max_workers=2) as pool:
        results = list(pool.map(lambda pair: recorded(pair[1], pair[0])['Online']['Decision'], choices))
    won = [i for i, d in enumerate(results) if isinstance(d['outcome'], dict) and 'Crafted' in d['outcome']]
    check('concurrent-agents-one-winner', len(won) == 1 and
          sum(d['outcome'] == 'Exhausted' for d in results) == 1)
    winner, other = won[0], 1-won[0]
    actor, original = choices[winner]
    item = 7+winner
    check('one-material-one-event', results[winner]['outcome'] == {'Crafted': {'item': [item]*32, 'event': 1}}
          and len(routed(events(0))['Events']['events']) == 1)
    synced = sync()
    check('journal-first-event-installed', synced['after'] == 0 and synced['through'] == 1
          and synced['added'] == 1 and [e['item'] for e in synced['observed']] == [[item]*32])
    check('event-page-private', routed(events(0), actor) == denied and routed(events(0), 5) == denied)
    check('nonparticipant-receipt-private', routed(lookup(actor, original), 5) == denied)
    changed = craft(actor, 2, 15-item)
    check('same-key-other-input-conflict', routed(changed, actor) == {'Refused': 'Conflict'})
    check('no-misattributed-receipt', routed(lookup(actor, changed)) == 'Unconfirmed')
    processes.pop(first).stop()
    replacement, _ = leader()
    check('replacement-has-quorum', first != replacement)
    expected = dict(results[winner], replayed=True)
    check('receipt-after-leader-loss', routed(lookup(actor, original), actor) == {'Decision': expected})
    check('journal-key-only-after-leader-loss', recorded(by_key('Recover', actor), actor)['Online'] ==
          {'Decision': expected})
    check('journal-repeated-event-not-added', sync()['added'] == 0)
    check('original-key-replay', routed(original, actor) == {'Decision': expected})
    check('ordered-failure-retained', routed(lookup(*choices[other])) ==
          {'Decision': dict(results[other], replayed=True)})
    revoke = submit(5, 'RevokeDevice', device=device, epoch=0)
    check('device-revoked', routed(revoke)['Decision']['outcome'] == 'DeviceRevoked')
    check('revoked-agent-cannot-replay', routed(original, actor) == denied)
    check('revoked-agent-receipt-hidden', routed(lookup(actor, original), actor) == denied and
          routed(lookup(actor, craft(99, 2, item)), actor) == denied)
    check('journal-cached-result-cannot-bypass-revocation',
          recorded(by_key('Recover', actor), actor)['Online'] == denied)
    check('controller-can-reconcile', routed(lookup(actor, original)) == {'Decision': expected})
    check('same-device-new-enrollment', routed(enroll(6))['Decision']['outcome'] == 'Enrolled')
    check('old-grant-stays-revoked', routed(craft(7, 2, 15-item), actor) == denied)
    check('new-grant', routed(delegate(8, 6), 2)['Decision']['outcome'] == 'Delegated')
    check('used-blank-not-reissued', routed(craft(9, 8, item), actor)['Decision']['outcome'] == 'NoMaterial')

    # Deliberately discard the response at the calling process. This tests
    # caller recovery, not a transport-level packet loss injection.
    last = craft(10, 8, 15-item)
    dropped = subprocess.run([str(client_binary.resolve()), str(local / f'routed-{actor}.json'),
                              '--journal', str(local / f'journal-{actor}.sqlite')],
                             input=json.dumps(last).encode(), stdout=subprocess.DEVNULL,
                             stderr=subprocess.PIPE, timeout=20)
    check('response-discarded-by-caller', dropped.returncode == 0)
    processes.pop(next(i for i in processes if i != replacement)).stop()
    check('minority-read-fenced', request(replacement, events(0)) == 'Unavailable')
    check('minority-write-fenced', request(replacement, craft(11, 8, item), actor) == 'Unavailable')
    check('minority-route-fenced', routed(lookup(actor, last), expect_unavailable=True))
    pending = craft(11, 8, item)
    check('journal-prepared-while-quorum-unavailable', recorded(pending, actor, offline=True))
    for process in processes.values():
        process.stop()
    processes.clear()
    for i in (1, 2, 3):
        start(i)
    routes()
    restored, _ = leader()
    recovered = routed(lookup(actor, last), actor)['Decision']
    check('discarded-receipt-recovered-after-restart', recovered['replayed'] is True and
          recovered['outcome'] == {'Crafted': {'item': [15-item]*32, 'event': 2}})
    check('journal-key-only-after-restart', recorded(by_key('Recover', 10), actor)['Online'] ==
          {'Decision': recovered})
    check('journal-repeat-submission-queries-only', recorded(pending, actor)['Online'] == 'Unconfirmed')
    check('journal-explicit-resend-of-unconfirmed-original',
          recorded(by_key('Resend', 11), actor)['Online']['Decision']['replayed'] is False)
    check('retained-shared-grant-exhaustion',
          routed(craft(11, 8, item), actor)['Decision']['outcome'] == 'Exhausted')
    synced = sync()
    check('journal-cursor-and-items-after-restart', synced['after'] == 1 and synced['through'] == 2 and
          synced['added'] == 1 and [e['item'] for e in synced['observed']] == [[item]*32, [15-item]*32])
    check('journal-repeated-sync-does-not-duplicate', sync()['added'] == 0)
    check('retained-original-revocation', routed(original, actor) == denied)
    check('retained-controller-receipt', routed(lookup(actor, original)) == {'Decision': expected})
    check('event-cursor-recovery', [e['sequence'] for e in routed(events(1))['Events']['events']] == [2]
          and routed(events(2))['Events']['events'] == [])
    check('replay-never-reissues-item', routed(last, actor) == {'Decision': recovered} and
          [e['item'] for e in routed(events(0))['Events']['events']] == [[item]*32, [15-item]*32])
    return first, replacement, restored


def workshop_placement(records, cohost=None):
    """Use two private directories on one host only if explicitly requested."""
    if len(records) != 2 or any(len({r[field] for r in records}) != 2
                                for field in ('address', 'ssh_host_key_sha256')):
        raise ValueError('expected two distinct prior host records')
    if cohost is None:
        return records
    selected = [r for r in records if r['architecture'] == cohost]
    if len(selected) != 1:
        raise ValueError('expected a unique matching workshop host')
    return selected * 2


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', required=True, type=Path)
    parser.add_argument('--prior-evidence', required=True, type=Path)
    parser.add_argument('--replica-binary', required=True, type=Path)
    parser.add_argument('--client-binary', required=True, type=Path)
    parser.add_argument('--include-social', action='store_true', help='Also run an independent social cluster with sibling binaries')
    parser.add_argument('--include-alpine', action='store_true', help='Exercise the cooperative survey group')
    parser.add_argument('--include-assets', action='store_true', help='Exercise authenticated asset ownership and retained balances')
    parser.add_argument('--primary-service', choices=('world','workshop'), default='world',
                        help='Profile of --replica-binary and --client-binary (default: world)')
    parser.add_argument('--cohost-workshop-on', choices=('x86_64', 'aarch64'),
                        help='Two-host fallback. Run voters 2 and 3 on one Linux host. Requires prebuilt workshop only.')
    parser.add_argument('--prebuilt-root', type=Path,
                        help='Use local <arch>-unknown-linux-musl/debug voters. Skips all remote builds and workspace tests.')
    args = parser.parse_args()
    suffix = args.replica_binary.suffix
    binaries = {args.primary_service: (args.replica_binary, args.client_binary)}
    if args.include_social:
        binaries['social'] = tuple(args.replica_binary.with_name('wrp-social-' + name + suffix) for name in ('replica', 'client'))
    if args.include_alpine:
        binaries['alpine'] = tuple(args.replica_binary.with_name('wrp-alpine-' + name + suffix) for name in ('replica', 'client'))
    if args.include_assets:
        binaries['asset'] = tuple(args.replica_binary.with_name('wrp-asset-' + name + suffix) for name in ('replica', 'client'))
    if args.cohost_workshop_on and (set(binaries) != {'workshop'} or not args.prebuilt_root):
        parser.error('cohosting requires a standalone prebuilt workshop trial')
    for pair in binaries.values():
        if not all(path.is_file() for path in pair):
            parser.error('build all requested binaries first')
    out = args.output.resolve()
    if (ROOT / 'artifacts').resolve() not in out.parents:
        parser.error('output must be under artifacts')
    if not args.replica_binary.is_file() or not args.client_binary.is_file():
        parser.error('build local node binaries first')
    out.mkdir(parents=True, exist_ok=False)
    credentials = json.loads(os.environ.pop('WRP_VERIFY_SSH_CREDENTIALS'))
    records = workshop_placement(json.loads(args.prior_evidence.read_text(encoding='utf-8'))['remote_hosts'],
                                 args.cohost_workshop_on)
    archive, before = bundle()
    before["tools/verify_rust_replica_multihost.py"] = digest(Path(__file__).read_bytes())
    report = {'schema': 'wrp-rust-physical-replication/1', 'started_utc': datetime.now(timezone.utc).isoformat(),
              'source_before': before, 'archive_sha256': digest(archive), 'passed': False,
              'scope': 'Three trusted physical voters across Windows, Linux ARM64 and Linux x86_64. Private IPv4 QUIC with mutual TLS and certificate pins. No public IPv6, independent operator, malicious voter, browser or release acceptance.',
              'checks': [], 'remote_builds': [], 'cleanup': [],
              'execution_mode': 'prebuilt-no-remote-tests' if args.prebuilt_root else 'remote-workspace',
              'local_binaries': binary_hashes(binaries)}
    report['physical_hosts'] = 2 if args.cohost_workshop_on else 3
    report['voter_hosts'] = [1, 2, 2] if args.cohost_workshop_on else [1, 2, 3]
    if args.cohost_workshop_on:
        report['schema'] = 'wrp-rust-two-host-workshop/1'
        report['scope'] = ('Three processes on TWO physical hosts. Voter 1 on Windows, voters 2 and 3 on '
                           'one Linux host in separate directories. Private IPv4 QUIC, mutual TLS and pins. '
                           'Loss of the Linux host removes quorum. No three-host, public IPv6, WAN, '
                           'independent operator, malicious voter, browser or release acceptance.')
    remotes, processes = [], {}
    policy_ids = {}
    local_temp = None
    unavailable_ipv6 = None
    try:
        if len(records) != 2:
            raise RuntimeError('expected exactly two authorized remote hosts')
        for record in records:
            remote = Remote(record, credentials[record['address']])
            remotes.append(remote)
            remote.setup(archive)
        credentials.clear()
        if args.prebuilt_root:
            report['remote_prebuilt'] = [
                install_replicas(remote, args.prebuilt_root, binaries) for remote in remotes
            ]
        else:
            with ThreadPoolExecutor(max_workers=2) as pool:
                results = [pool.submit(remote.check) for remote in remotes]
                for remote, future in zip(remotes, results):
                    code, raw = future.result()
                    name = 'rust-' + remote.record['architecture'] + '.log'
                    (out / name).write_bytes(raw)
                    report['remote_builds'].append({'architecture': remote.record['architecture'], 'exit_code': code,
                        'log_file': name, 'log_sha256': digest(raw), 'ssh_pin_matches_prior_evidence': True,
                        'trust_limit': 'Original first-use SSH pins were not independently confirmed out of band.'})
            if any(item['exit_code'] for item in report['remote_builds']):
                raise RuntimeError('remote workspace test failed')
            # Reuse executable artifacts produced by integration tests. Building
            # a second profile can exhaust a small voter's disk unnecessarily.
            names = ['wrp-' + service + '-replica' for service in binaries]
            ready = ' && '.join('test -x target/debug/' + name for name in names)
            flags = ' '.join('--bin ' + name for name in names)
            for remote in remotes:
                command = (
                    'cd ' + shlex.quote(remote.directory)
                    + ' && export PATH="$HOME/.cargo/bin:$PATH" CARGO_BUILD_JOBS=1 CARGO_PROFILE_DEV_DEBUG=0'
                    + ' && { ' + ready + ' || timeout 600 cargo build -p wrp-node --locked ' + flags + '; }'
                    + ' && sha256sum ' + ' '.join('target/debug/' + name for name in names)
                )
                code, raw = remote.command(command, deadline=650)
                name = 'bins-' + remote.record['architecture'] + '.log'
                (out / name).write_bytes(raw)
                report['remote_builds'].append({'architecture': remote.record['architecture'], 'exit_code': code, 'log_file': name, 'log_sha256': digest(raw)})
                if code:
                    raise RuntimeError('remote operator binaries failed')
        if binary_hashes(binaries) != report['local_binaries']:
            raise RuntimeError('local binaries changed during preparation')
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe:
            probe.connect((records[0]['address'], 22))
            local_address = probe.getsockname()[0]
        addresses = {1: local_address, 2: records[0]['address'], 3: records[1]['address']}
        # A held local UDP socket has no QUIC server. It models an IPv6 path
        # failure without relying on public routes or an unrelated service.
        unavailable_ipv6 = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
        unavailable_ipv6.bind(('::1', 0))
        unavailable_ipv6_address = f'[::1]:{unavailable_ipv6.getsockname()[1]}'
        local_temp = tempfile.TemporaryDirectory(prefix='wrp-physical-replicas-')
        for service, (replica_binary, client_binary) in binaries.items():
            social = service == 'social'
            alpine = service == 'alpine'
            asset = service == 'asset'
            workshop = service == 'workshop'
            actors = (1, 2, 3, 4, 5) if workshop else (1, 2)
            quorum_error = ('no enrolled asset replica provided a matching quorum read' if asset else 'no enrolled survey replica provided a matching quorum read' if alpine else 'no enrolled social replica provided a matching quorum read' if social else 'no enrolled replica provided a matching quorum read')
            evidence = report.setdefault(service, {}) if service != 'world' else report
            policy_ids = {}
            profile = 'wrp-social-raft-quic-alpha/1' if social else 'wrp-raft-quic-alpha/2'

            if alpine:
                profile = 'wrp-alpine-raft-quic-alpha/1'

            if asset:
                profile = 'wrp-assets-raft-quic-alpha/1'

            if workshop:
                profile = 'wrp-workshop-raft-quic-alpha/1'
                quorum_error = 'no enrolled workshop replica provided a matching quorum read'

            def decode(raw):
                value = json.loads(raw)
                if not social:
                    return value
                if value['profile'] != 'social-raft-host/1':
                    raise RuntimeError('unexpected social profile')
                return value['reply']

            ports = {1: free_port(), 2: remote_port(remotes[0]), 3: remote_port(remotes[1])}
            if args.cohost_workshop_on and ports[2] == ports[3]:
                raise RuntimeError('cohosted voter port allocation collided')
            certs = {name: identity(name) for name in ['voter-1', 'voter-2', 'voter-3', *(f'user-{a}' for a in actors)]}
            members = [{'id': i, 'certificate': f'voter-{i}.cert.der', 'address': f'{addresses[i]}:{ports[i]}', 'server_name': 'localhost'} for i in range(1,4)]
            local = Path(local_temp.name) / service
            local.mkdir()
            for name, (cert, key) in certs.items():
                (local / (name + '.cert.der')).write_bytes(cert)
                if name == 'voter-1' or name.startswith('user-'):
                    (local / (name + '.key.der')).write_bytes(key)
                for i, remote in enumerate(remotes, 2):
                    remote.put(name + '.cert.der', cert)
                    if name == f'voter-{i}':
                        remote.put(name + '.key.der', key, private=True)
            configs = {}
            for i in range(1,4):
                c = {'member': i, ('domain' if social else 'world'): [11]*32, 'replica_bind': f'0.0.0.0:{ports[i]}', 'client_bind': '0.0.0.0:0',
                     'database': service + '-replica.sqlite', 'certificate': f'voter-{i}.cert.der', 'private_key': f'voter-{i}.key.der',
                     'members': members, 'clients': [{'certificate': f'user-{a}.cert.der', 'actor': [a]*32} for a in actors]}
                if alpine:
                    c['host_profile'] = 'alpine-raft-host/1'
                if asset:
                    c['host_profile'] = 'assets-raft-host/1'
                    c['asset_issuers'] = [[1]*32]
                if workshop:
                    c['host_profile'] = 'workshop-raft-host/1'
                    c['workshop_genesis'] = {
                        'domain': [11]*32, 'recipe_digest': [12]*32,
                        'accounts': [{'account': [40]*32, 'controller': [1]*32, 'recovery': [10]*32}],
                        'materials': [[7]*32, [8]*32],
                    }
                if i == 1:
                    configs[i] = local / 'replica.json'
                    configs[i].write_text(json.dumps(c), encoding='utf-8')
                else:
                    remotes[i-2].put('replica.json', json.dumps(c).encode(), private=True)

            def start(i, initialize=False):
                process = LocalProcess(replica_binary.resolve(), configs[i], initialize) if i == 1 else RemoteProcess(remotes[i-2], initialize, service)
                processes[i] = process  # Register cleanup before reading readiness.
                with ThreadPoolExecutor(max_workers=1) as pool:
                    # Remote channels have their own timeout. Local process gets
                    # an independent OS kill guardian if startup stalls.
                    future = pool.submit(process.stdout.readline)
                    try:
                        line = future.result(timeout=20)
                    except TimeoutError:
                        process.stop()
                        raise RuntimeError('replica listener readiness timed out')
                ready = json.loads(line)
                if ready.get('readiness') != 'listeners_bound':
                    raise RuntimeError('replica failed to bind listeners')
                policy = ready.get('enrollment_policy')
                if ready.get('replica_profile') != profile or not isinstance(policy, list) or len(policy) != 32 or any(type(b) is not int or not 0 <= b <= 255 for b in policy):
                    raise RuntimeError('missing static authorization policy binding')
                if i in policy_ids and policy_ids[i] != policy:
                    raise RuntimeError('policy changed across retained database restart')
                policy_ids[i] = policy

                port = int(ready['client_address'].rsplit(':',1)[1])
                for actor in actors:
                    c = {'actor':[actor]*32, 'bind':'0.0.0.0:0', 'world':[11]*32, 'server_address':f'{addresses[i]}:{port}', 'server_name':'localhost',
                         'certificate':f'user-{actor}.cert.der', 'private_key':f'user-{actor}.key.der', 'server_certificate':f'voter-{i}.cert.der'}
                    if alpine:
                        c['replica_group'] = {'host_profile':'alpine-raft-host/1','enrollment_policy':policy,'alternates':[]}
                    if asset:
                        c['replica_group'] = {'host_profile':'assets-raft-host/1','enrollment_policy':policy,'alternates':[]}
                    if workshop:
                        c['replica_group'] = {'host_profile':'workshop-raft-host/1','enrollment_policy':policy,'alternates':[]}
                    (local / f'client-{i}-{actor}.json').write_text(json.dumps(c),encoding='utf-8')

            def request(i, value, actor=1):
                r = subprocess.run([str(client_binary.resolve()),str(local / f'client-{i}-{actor}.json')],
                                   input=json.dumps(value).encode(),stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=15)
                if (alpine or asset or workshop) and r.returncode == 1 and json.loads(r.stderr).get('error') == quorum_error:
                    return 'Unavailable'
                if r.returncode:
                    raise RuntimeError('cross-host user request failed ' + r.stderr.decode(errors='replace'))
                return decode(r.stdout)

            def configure_routes():
                for actor in actors:
                    config = json.loads((local / f'client-1-{actor}.json').read_text(encoding='utf-8'))
                    alternates = []
                    for member in (2,3):
                        candidate = json.loads((local / f'client-{member}-{actor}.json').read_text(encoding='utf-8'))
                        alternates.append({key:candidate[key] for key in ('server_address','server_name','server_certificate')})
                    config['replica_group'] = {'enrollment_policy':policy_ids[1], 'alternates':alternates}
                    if alpine:
                        config['replica_group']['host_profile'] = 'alpine-raft-host/1'
                    if social:
                        config['replica_group']['host_profile'] = 'social-raft-host/1'
                    if asset:
                        config['replica_group']['host_profile'] = 'assets-raft-host/1'
                    if workshop:
                        config['replica_group']['host_profile'] = 'workshop-raft-host/1'
                    if actor == 1:
                        primary_ipv4 = {key:config[key] for key in ('server_address','server_name','server_certificate')}
                        config['bind'] = '[::1]:0'
                        config['alternate_bind'] = '0.0.0.0:0'
                        config['server_address'] = unavailable_ipv6_address
                        config['replica_group']['alternates'].insert(0, primary_ipv4)
                    (local / f'routed-{actor}.json').write_text(json.dumps(config), encoding='utf-8')

            def routed_request(value, actor=1, expect_unavailable=False):
                result = subprocess.run([str(client_binary.resolve()),str(local / f'routed-{actor}.json')],
                                        input=json.dumps(value).encode(), stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=20)
                if expect_unavailable:
                    error = json.loads(result.stderr)
                    return result.returncode == 1 and error.get('outcome') == 'unknown_if_sent' and error.get('error') == quorum_error
                if result.returncode:
                    raise RuntimeError('enrolled replica client failed ' + result.stderr.decode(errors='replace'))
                return decode(result.stdout)

            def snapshot(i):
                if workshop:
                    return request(i, 'Probe')
                if asset:
                    return request(i, {'operation':[200]*16,'request':{'Balance':{'item':'alloy'}}})
                if social:
                    return request(i, lookup)
                return request(i, {'operation':[200]*16,'request':'Snapshot'})

            def leader():
                deadline = time.monotonic()+45
                while time.monotonic()<deadline:
                    for i in list(processes):
                        value = snapshot(i)
                        if workshop and isinstance(value, dict) and 'Leader' in value:
                            return i, value['Leader']
                        if social and isinstance(value, dict) and 'Found' in value:
                            return i, value
                        if asset and isinstance(value, dict) and 'Balance' in value:
                            return i, value['Balance']
                        if 'Snapshot' in value:
                            return i, value['Snapshot']
                    time.sleep(.1)
                raise RuntimeError('no quorum-readable physical leader before deadline')

            def admit(key, command):
                return {'operation':[key]*16,'request':{'Admit':{'operation':[key]*16,'command':command}}}

            def check(name, value):
                if not value:
                    raise RuntimeError('failed physical replication check ' + name)
                report['checks'].append({'service':service, 'name':name,'passed':True})

            for i in (2,3,1):
                start(i, i == 1)
            check('cohosted-voters-share-static-authorization-policy' if args.cohost_workshop_on else
                  'physical-voters-share-static-authorization-policy', len({tuple(p) for p in policy_ids.values()}) == 1)
            evidence['enrollment_policy'] = policy_ids[1]
            evidence['replica_profile'] = profile
            configure_routes()
            if social:
                lookup = {'operation':[200]*16,'request':{'Lookup':{'profile':'social-raft-host/1','operation':[1]*16}}}
            leader()
            if social:
                routing_probe = {'operation':[201]*16,'request':{'Describe':{'profile':'social-raft-host/1'}}}
                description = routed_request(routing_probe)['ReplicaDescription']
            elif workshop:
                description = routed_request('Probe')['Leader']
            else:
                description = routed_request({'operation':[201]*16,'request':'Describe'})['Description']
            check('ipv6-unavailable-falls-back-to-pinned-physical-ipv4-route',description['actor']==[1]*32)
            evidence['client_routing'] = {
                'preferred_ipv6': 'held local IPv6 UDP socket with no QUIC service',
                'fallback': f"explicitly pinned private IPv4 endpoints on {report['physical_hosts']} physical devices",
                'same_voter_multiple_addresses': True,
                'public_ipv6_acceptance': False,
            }

            if workshop:
                first, replacement, restored = workshop_checks(
                    leader, routed_request, request, check, processes, start, configure_routes,
                    client_binary, local)
            elif asset:
                first, state = leader()
                check('empty-asset-balance', state['revision']=='0' and state['available']=='0')
                def query(kind, **fields):
                    return {'operation':[200]*16,'request':{kind:fields}}
                def submit(key, revision, action):
                    return {'operation':[key]*16,'request':{'Submit':{'operation':[key]*16,'expected_revision':str(revision),'action':action}}}
                original = submit(1,0,{'Issue':{'item':'alloy','to':[2]*32,'quantity':'10'}})
                check('nonissuer-refused',routed_request(original,2)=={'Rejected':'Forbidden'})
                check('issuer-quorum-confirmed',routed_request(original)['Applied']['revision']=='1')
                check('cross-actor-operation-hidden',routed_request(query('Lookup',operation=[1]*16),2)=={'Found':None})
                choices=[submit(k,1,{'Transfer':{'item':'alloy','to':[1]*32,'quantity':'7'}}) for k in (2,3)]
                with ThreadPoolExecutor(max_workers=2) as pool:
                    results=list(pool.map(lambda command:routed_request(command,2),choices))
                check('concurrent-transfer-single-winner',sum(isinstance(r,dict) and 'Applied' in r for r in results)==1 and sum(isinstance(r,dict) and 'Rejected' in r for r in results)==1)
                winner=next(cmd for cmd,result in zip(choices,results) if 'Applied' in result)
                check('supply-conserved-after-contention',routed_request(query('Balance',item='alloy'))['Balance']['available']=='7' and routed_request(query('Balance',item='alloy'),2)['Balance']['available']=='3')
                reserve=submit(4,2,{'Reserve':{'item':'alloy','quantity':'2'}})
                check('reservation-confirmed',routed_request(reserve,2)['Applied']['revision']=='3')
                processes.pop(first).stop()
                replacement,_=leader()
                check('original-issuer-key-recovered-after-leader-loss',routed_request(original)['Applied']['replayed'] is True)
                check('winning-transfer-key-recovered',routed_request(winner,2)['Applied']['replayed'] is True)
                expected=[routed_request(query('Balance',item='alloy'),actor)['Balance'] for actor in (1,2)]
                check('reserved-balance-preserved',expected[1]['available']=='1' and expected[1]['reserved']=='2')
                processes.pop(next(i for i in processes if i!=replacement)).stop()
                check('minority-balance-read-fenced',snapshot(replacement)=='Unavailable')
                check('minority-original-write-fenced',request(replacement,reserve,2)=='Unavailable')
                check('minority-route-fenced',routed_request(query('Lookup',operation=[4]*16),2,expect_unavailable=True))
                for process in processes.values():
                    process.stop()
                processes.clear()
                for i in (1,2,3):
                    start(i)
                configure_routes()
                restored,_=leader()
                check('all-balances-retained-after-full-restart',[routed_request(query('Balance',item='alloy'),actor)['Balance'] for actor in (1,2)]==expected)
                check('reservation-key-retained',routed_request(reserve,2)['Applied']['replayed'] is True)
                release=submit(5,3,{'Release':{'item':'alloy','quantity':'2'}})
                check('release-after-full-restart',routed_request(release,2)['Applied']['revision']=='4')
                final=routed_request(query('Balance',item='alloy'),2)['Balance']
                check('final-supply-and-reservation',final['available']=='3' and final['reserved']=='0' and routed_request(query('Balance',item='alloy'))['Balance']['available']=='7')
            elif alpine:
                first, state = leader()
                check('empty-survey',state['revision']==0 and state['players']==[])
                def step(revision,action):
                    return {'operation':[revision+1]*16,'request':{'Submit':{'operation':[revision+1]*16,'expected_revision':revision,'action':action}}}
                def advance(revision,action,actor=1,move_voter=None):
                    cmd = step(revision,action)
                    for _ in range(8):
                        # Exercise route fallback on all control actions. Reuse the
                        # pinned live voter for each movement instead of waiting on
                        # the deliberately dead IPv6 route for all 64 steps.
                        if move_voter is not None:
                            reply = request(move_voter, cmd, actor)
                        else:
                            reply = routed_request(cmd, actor)
                        if reply == 'Unavailable':
                            # The write may have reached quorum. Query the original
                            # key only. Never manufacture a second movement.
                            lookup = {'operation':[99]*16,
                                      'request':{'Lookup':{'operation':cmd['operation']}}}
                            found = routed_request(lookup, actor)
                            if not isinstance(found, dict) or not found.get('Found'):
                                raise RuntimeError(f'survey write unconfirmed at revision {revision}')
                            reply = {'Applied':found['Found']}
                            evidence.setdefault('resolved_by_lookup', []).append(revision + 1)
                        if reply != {'Rejected':'AlreadyMoved'}:
                            break
                        time.sleep(.15)
                    if not isinstance(reply, dict) or reply.get('Applied',{}).get('revision') != str(revision+1):
                        raise RuntimeError('survey step failed at revision ' + str(revision))
                    return revision+1

                rev = advance(0,'Join')
                rev = advance(rev,'Join',2)
                check('premature-upload-refused',routed_request(step(rev,'Upload'),2)=={'Rejected':'Sequence'})
                for index,(x,z,count) in enumerate([(-1,0,16),(0,-1,18),(1,0,30)]):
                    for _ in range(count):
                        rev = advance(rev,{'Move':{'x':x,'z':z}},move_voter=first if index==0 else replacement)
                    action = {'Calibrate':{'station':index}}
                    original = step(rev,action)
                    rev = advance(rev,action)
                    check(f'calibrated-{index}',snapshot(first if index==0 else replacement)['Snapshot']['calibrated']==[[1]*32]*(index+1))
                    if index==0:
                        processes.pop(first).stop()
                        replacement,_ = leader()
                        check('same-config-replay-after-leader-loss',routed_request(original)['Applied']['replayed'] is True)
                check('field-upload-out-of-range',routed_request(step(rev,'Upload'))=={'Rejected':'OutOfRange'})
                rev = advance(rev,'Upload',2)
                expected = snapshot(replacement)['Snapshot']
                check('cooperative-upload',rev==70 and expected['revision']==70 and expected['uploaded_by']==[2]*32)
                lookup = {'operation':[99]*16,'request':{'Lookup':{'operation':[70]*16}}}
                processes.pop(next(i for i in processes if i!=replacement)).stop()
                check('survey-minority-fenced',routed_request(lookup,2,expect_unavailable=True))
                for process in processes.values():
                    process.stop()
                processes.clear()
                for i in (1,2,3):
                    start(i)
                configure_routes()
                restored, state = leader()
                expected.pop('tick')
                state.pop('tick')
                check('survey-retained-after-full-restart',state==expected)
                check('survey-original-upload-recovered',routed_request(lookup,2)['Found']['revision']=='70')
            elif social:
                def command(kind, key=200, **fields):
                    return {'operation':[key]*16, 'request':{kind:{'profile':'social-raft-host/1', **fields}}}

                def submit(key, payload):
                    return command('Submit', key, operation=[key]*16, command=payload)

                lookup = command('Lookup', operation=[1]*16)
                first, _ = leader()
                for actor in (1, 2):
                    desc = routed_request(command('Describe'), actor)['ReplicaDescription']
                    check(f'checked-social-description-{actor}', desc['domain']==[11]*32 and desc['actor']==[actor]*32 and desc['replicated']
                          and desc['enrollment_policy']==policy_ids[1] and not desc['end_to_end_encryption'])
                accepted = {'Accepted':{'replayed':False}}
                forbidden = {'Rejected':'Forbidden'}
                original = submit(1, {'Direct':{'to':[2]*32, 'envelope_base64':'V1JQIHN5bnRoZXRpYyBtYWlsYm94IHRlc3QgLyAx'}})
                check('direct-before-consent-refused',routed_request(original)==forbidden)
                check('consent-committed',routed_request(submit(1,{'Follow':[1]*32}),2)==accepted)
                unsafe = submit(99, {'Direct':{'to':[2]*32, 'envelope_base64':'cHJpdmF0ZSBwbGFpbnRleHQ='}})
                check('plaintext-payload-rejected-before-replicated-admission',routed_request(unsafe)=={'Rejected':'InvalidRequest'})
                check('rejected-plaintext-has-no-accepted-operation',routed_request(command('Lookup',operation=[99]*16))=={'Found':False})
                check('direct-accepted',routed_request(original)==accepted)
                room = [3]*16
                page = command('ReadMailbox', scope={'Room':room}, cursor=None)
                inbox = command('ReadMailbox', scope='Direct', cursor=None)
                check('room-created',routed_request(submit(2,{'CreateRoom':room}))==accepted)
                check('pre-admission-post',routed_request(submit(3,{'Post':{'room':room,'envelope_base64':'V1JQIHN5bnRoZXRpYyBtYWlsYm94IHRlc3QgLyAx'}}))==accepted)
                check('room-invite',routed_request(submit(4,{'Invite':{'room':room,'member':[2]*32}}))==accepted)
                check('room-accepted',routed_request(submit(2,{'AcceptInvite':room}),2)==accepted)
                check('pre-admission-history-hidden',routed_request(page,2)['Page']['messages']==[])
                processes.pop(first).stop()
                replacement, _ = leader()
                check('same-config-recovers-original-key',routed_request(lookup)=={'Found':True})
                check('replay-confirmed',routed_request(original)=={'Accepted':{'replayed':True}})
                messages = routed_request(inbox,2)['Page']['messages']
                check('one-direct-message', len(messages)==1 and messages[0]['envelope_base64']=='V1JQIHN5bnRoZXRpYyBtYWlsYm94IHRlc3QgLyAx')
                check('new-leader-post',routed_request(submit(5,{'Post':{'room':room,'envelope_base64':'V1JQIHN5bnRoZXRpYyBtYWlsYm94IHRlc3QgLyAxAA=='}}))==accepted)
                check('authorized-room-post',routed_request(page,2)['Page']['messages'][0]['envelope_base64']=='V1JQIHN5bnRoZXRpYyBtYWlsYm94IHRlc3QgLyAxAA==')
                check('remove-member',routed_request(submit(6,{'RemoveMember':{'room':room,'member':[2]*32}}))==accepted)
                check('room-revoked',routed_request(page,2)==forbidden)
                check('block-committed',routed_request(submit(3,{'Block':[1]*32}),2)==accepted)
                check('later-direct-refused',routed_request(submit(7,original['request']['Submit']['command']))==forbidden)
                processes.pop(next(i for i in processes if i!=replacement)).stop()
                check('minority-mailbox-unavailable', request(replacement,inbox,2)=='Unavailable')
                check('minority-write-unavailable', request(replacement,original)=='Unavailable')
                check('minority-route-refused', routed_request(lookup,expect_unavailable=True))
                for process in processes.values():
                    process.stop()
                processes.clear()
                for i in (1,2,3):
                    start(i)
                configure_routes()
                restored, _ = leader()
                check('retained-original-key',routed_request(lookup)=={'Found':True})
                check('retained-room-revocation',routed_request(page,2)==forbidden)
                check('retained-blocked-mailbox',routed_request(inbox,2)['Page']['messages']==[])
            else:
                for actor in (1,2):
                    check(f'authenticated-description-{actor}', request(1, {'operation':[90]*16, 'request':'Describe'}, actor).get('Description',{}).get('host_profile') == 'helios-raft-host/1')
                first, _ = leader()
                original = admit(1,'Join')
                check('physical-quorum-write',request(first,original).get('Applied',{}).get('revision') == '1')
                original_lookup = {'operation':[80]*16,'request':{'Lookup':{'operation':[1]*16}}}
                check('enrolled-client-selects-quorum-readable-replica',routed_request(original_lookup).get('Found',{}).get('revision') == '1')
                follower = next(i for i in processes if i != first)
                check('follower-authoritative-read-refused',snapshot(follower) == 'Unavailable')
                processes.pop(first).stop()
                replacement, _ = leader()
                check('enrolled-client-recovers-key-after-physical-leader-loss-with-unchanged-config',routed_request(original_lookup).get('Found',{}).get('revision') == '1')
                check('enrolled-client-explicit-original-command-replays-after-physical-leader-loss',routed_request(original).get('Applied',{}).get('replayed') is True)
                replay = request(replacement,original).get('Applied',{})
                check('leader-process-loss-original-key-replay', replay.get('revision') == '1' and replay.get('replayed') is True)
                check('majority-continues-with-second-actor', request(replacement,admit(2,'Join'),actor=2).get('Applied',{}).get('revision') == '2')
                for key in range(3,9):
                    check(f'ordered-world-move-{key}', 'Applied' in request(replacement,admit(key,{'Move':{'x':1,'z':0}})))
                for key in range(3,9):
                    check(f'second-actor-move-{key}', 'Applied' in request(replacement,admit(key,{'Move':{'x':1,'z':0}}),actor=2))
                gather = admit(20,{'Gather':{'resource':0}})
                with ThreadPoolExecutor(max_workers=2) as pool:
                    a=pool.submit(request,replacement,gather,1)
                    b=pool.submit(request,replacement,gather,2)
                    results=[a.result(),b.result()]
                check('concurrent-actors-have-one-replicated-scarce-resource-winner',sum('Applied' in r for r in results)==1 and sum(r=={'Rejected':'ResourceGone'} for r in results)==1)
                expected = snapshot(replacement)['Snapshot']
                check('conserved-resource', expected['harvested']==[0] and sum(p['materials'] for p in expected['players'])==1)
                other=next(i for i in processes if i!=replacement)
                processes.pop(other).stop()
                check('minority-read-refused',snapshot(replacement)=='Unavailable')
                check('minority-cannot-confirm-even-original-key',request(replacement,original)=='Unavailable')
                check('enrolled-client-refuses-physical-minority',routed_request(original_lookup,expect_unavailable=True))
                for p in processes.values(): p.stop()
                processes.clear()
                for i in (1,2,3): start(i)
                check('all-physical-voters-retain-static-policy-after-restart',len({tuple(p) for p in policy_ids.values()}) == 1)
                configure_routes()  # Listener ports are newly advertised after full process restart.
                restored, state=leader()
                # Exclude the intentionally advancing clock from durable content.
                state.pop('tick'); expected.pop('tick')
                check('all-physical-hosts-restart-retained-databases',state==expected)
                found=request(restored,{'operation':[30]*16,'request':{'Lookup':{'operation':[1]*16}}})
                check('retained-original-key-lookup',found.get('Found',{}).get('revision')=='1')
                check('enrolled-client-resolves-retained-original-key-after-path-refresh',routed_request(original_lookup).get('Found',{}).get('revision')=='1')
                check('retained-original-key-replay',request(restored,original).get('Applied',{}).get('replayed') is True)
            evidence['initial_leader']=first
            evidence['replacement_leader']=replacement
            evidence['restored_leader']=restored
            platforms = ['Windows x86_64', records[0]['architecture'], records[1]['architecture']]
            evidence['physical_voters'] = [{'member': i + 1, 'platform': platform, 'host': report['voter_hosts'][i]}
                                           for i, platform in enumerate(platforms)]

            for p in processes.values(): p.stop()
            processes.clear()
        if binary_hashes(binaries) != report['local_binaries']:
            raise RuntimeError('local binaries changed during verification')
        report['passed']=True
    except Exception as error:
        report['error']=type(error).__name__+' '+str(error)
        report['failure_lines']=[frame.lineno for frame in traceback.extract_tb(error.__traceback__) if frame.filename == __file__]
    finally:
        for i,p in processes.items():
            try: p.stop()
            except Exception as error: report['cleanup'].append({'member':i,'stopped':False,'error':type(error).__name__})
        for remote in remotes:
            try: report['cleanup'].append({'architecture':remote.record['architecture'],'removed_temporary_directory':remote.cleanup()})
            except Exception as error: report['cleanup'].append({'architecture':remote.record['architecture'],'removed_temporary_directory':False,'error':type(error).__name__})
            remote.close()
        if unavailable_ipv6 is not None:
            unavailable_ipv6.close()
        if local_temp is not None:
            try:
                local_temp.cleanup()
                report["cleanup"].append({"member":1,"removed_temporary_directory":True})
            except Exception as error:
                report["cleanup"].append({"member":1,"removed_temporary_directory":False,"error":type(error).__name__})
        _,after=bundle()
        after["tools/verify_rust_replica_multihost.py"] = digest(Path(__file__).read_bytes())
        report['source_after']=after
        report['changed_inputs']=sorted(p for p in set(before)|set(after) if before.get(p)!=after.get(p))
        report['finished_utc']=datetime.now(timezone.utc).isoformat()
        report['passed']=report['passed'] and not report['changed_inputs'] and all(x.get('removed_temporary_directory',x.get('stopped',False)) for x in report['cleanup'])
        (out/'verification.json').write_text(json.dumps(report,ensure_ascii=False,indent=2)+'\n',encoding='utf-8')
    print(json.dumps({k:report.get(k) for k in ('passed','checks','remote_builds','cleanup','changed_inputs','error')},ensure_ascii=False,indent=2))
    return 0 if report['passed'] else 1


if __name__=='__main__':
    raise SystemExit(main())
