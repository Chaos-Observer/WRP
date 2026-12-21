"""Validate a recorded WRP multi-host run without opening network connections."""
from datetime import datetime
from hashlib import sha256
import json
from pathlib import Path
import re
import sys
from copy import deepcopy
from tempfile import TemporaryDirectory

ROOT = Path(__file__).resolve().parents[1]
HEX = re.compile(r'^[0-9a-f]{64}$')


def digest(path):
    return sha256(path.read_bytes()).hexdigest()


def validate(folder, *, root=ROOT):
    folder = Path(folder).resolve()
    root = Path(root).resolve()
    record_path = folder / 'evidence.json'
    record = json.loads(record_path.read_text(encoding='utf8'))
    assert record['schema'] == 'wrp-multihost-verification/1'
    assert record['result'] == 'passed'
    datetime.fromisoformat(record['created_utc'].replace('Z', '+00:00'))
    scope = record['scope']
    assert (scope['hosts'], scope['domains'], scope['logical_seats'], scope['decisions']) == (3, 12, 36, 36)
    assert scope['scenario'] and 'recovery' in scope['scenario']
    transport = record['transport']
    assert transport['type'] == 'direct mutual TLS 1.3'
    assert transport['global_ipv6_observed'] is False
    assert transport['global_ipv6_claim'] is False
    assert transport['quic_claim'] is False
    hosts = record['remote_hosts']
    assert len(hosts) == 2 and {h['architecture'] for h in hosts} == {'aarch64', 'x86_64'}
    assert len({h['address'] for h in hosts}) == 2
    assert all(h['global_ipv6_address_observed'] is False for h in hosts)
    assert all(h['host_key_trust'].startswith('first-use fingerprint pinned') for h in hosts)
    for host in hosts:
        assert host['ssh_host_key_sha256'].startswith('SHA256:')
    reports = record['reports']
    for key in ('mesh', 'stdout'):
        path = (folder / reports[key]).resolve()
        assert path.is_relative_to(folder)
        assert digest(path) == reports[key + '_sha256']
    mesh = json.loads((folder / reports['mesh']).read_text(encoding='utf8'))
    assert mesh['profile'] == 'WRP-MESH-2S'
    assert (mesh['hosts'], mesh['domains'], mesh['logical_seats'], mesh['decisions']) == (3, 12, 36, 36)
    assert mesh['transport'] == 'LAN IPv4 direct mutual TLS 1.3, 4 links per remote host'
    assert len(mesh['groups']) == 12
    assert len({g['world'] for g in mesh['groups']}) == 12
    for group in mesh['groups']:
        assert group['agreeing_seats'] == 3
        assert group['height'] == 3
        assert group['omitted'] in (0, 1, 2)
        assert HEX.fullmatch(group['digest'])
    source = reports['source_sha256']
    assert source and all(HEX.fullmatch(value) for value in source.values())
    for relative, expected in source.items():
        path = (root / relative).resolve()
        assert path.is_relative_to(root)
        assert digest(path) == expected, relative
    full = reports['prior_full_local_verification']
    assert full['passed'] == full['total'] == 115
    assert HEX.fullmatch(full['log_sha256'])
    latest = reports['latest_full_local_verification']
    latest_report = (folder / latest['report']).resolve()
    latest_log = (folder / latest['log']).resolve()
    assert latest_report.is_relative_to(folder) and latest_log.is_relative_to(folder)
    latest_json = json.loads(latest_report.read_text(encoding='utf8'))
    assert latest_json['passed'] is True and latest_json['passed_count'] == latest_json['check_count'] == 116
    assert latest_json['changed_inputs'] == []
    assert digest(latest_report) == reports['artifact_sha256'][latest['report']]
    assert digest(latest_log) == latest['log_sha256'] == reports['artifact_sha256'][latest['log']]
    remote = (folder / reports['remote_response_checks']['report']).resolve()
    assert remote.is_relative_to(folder)
    remote_json = json.loads(remote.read_text(encoding='utf8'))
    assert remote_json['passed'] is True and len(remote_json['results']) == 2
    assert all(item['exit_code'] == 0 for item in remote_json['results'])
    assert digest(remote) == reports['remote_response_checks']['sha256']
    sbom = (folder / reports['current_sbom']['report']).resolve()
    assert sbom.is_relative_to(folder)
    sbom_json = json.loads(sbom.read_text(encoding='utf8'))
    assert sbom_json['spdxVersion'] == 'SPDX-2.3'
    assert sbom_json['documentNamespace'].startswith('urn:uuid:')
    assert len(sbom_json['files']) == reports['current_sbom']['files'] == 487
    assert digest(sbom) == reports['current_sbom']['sha256']
    architecture = (folder / reports['architecture_release']['report']).resolve()
    assert architecture.is_relative_to(folder)
    architecture_json = json.loads(architecture.read_text(encoding='utf8'))
    assert architecture_json['result'] == 'pass'
    assert architecture_json['counts']['requirements'] == reports['architecture_release']['requirements'] == 40
    assert architecture_json['counts']['scenarios'] == reports['architecture_release']['scenarios'] == 24
    assert digest(architecture) == reports['architecture_release']['sha256']
    manifest = reports['artifact_sha256']
    for relative, expected in manifest.items():
        path = (folder / relative).resolve()
        assert path.is_relative_to(folder)
        assert HEX.fullmatch(expected) and digest(path) == expected
    for relative in (latest['report'], latest['log'], reports['current_sbom']['report'],
                     reports['remote_response_checks']['report'], reports['architecture_release']['report']):
        assert relative in manifest
    assert latest_json['source_before'] == latest_json['source_after']
    for relative, expected in latest_json['source_after'].items():
        path = (root / relative).resolve()
        assert path.is_relative_to(root) and digest(path) == expected
    for item in record['limitations']:
        assert isinstance(item, str) and item
    return record


def self_test():
    with TemporaryDirectory() as directory:
        root = Path(directory)
        folder = root / 'evidence'
        folder.mkdir()
        (root / 'source.py').write_bytes(b'# fixture source\n')
        mesh = dict(profile='WRP-MESH-2S', hosts=3, domains=12, logical_seats=36, decisions=36,
                    transport='LAN IPv4 direct mutual TLS 1.3, 4 links per remote host',
                    groups=[dict(world='Region' + str(i), agreeing_seats=3, height=3,
                                 omitted=i % 3, digest='a' * 64) for i in range(12)])
        (folder / 'mesh.json').write_text(json.dumps(mesh), encoding='utf8')
        (folder / 'stdout.log').write_bytes(b'PASS 36 cleanup complete\n')
        fixture = dict(schema='wrp-multihost-verification/1', result='passed',
                       created_utc='2026-12-20T14:52:48Z',
                       scope=dict(hosts=3, domains=12, logical_seats=36, decisions=36,
                                  scenario='fixture recovery'),
                       transport=dict(type='direct mutual TLS 1.3', global_ipv6_observed=False,
                                      global_ipv6_claim=False, quic_claim=False),
                       remote_hosts=[dict(address=str(i), architecture=arch,
                                          global_ipv6_address_observed=False,
                                          host_key_trust='first-use fingerprint pinned in fixture',
                                          ssh_host_key_sha256='SHA256:fixture' + str(i))
                                     for i, arch in enumerate(('aarch64', 'x86_64'))],
                       reports=dict(mesh='mesh.json', mesh_sha256=digest(folder / 'mesh.json'),
                                    stdout='stdout.log', stdout_sha256=digest(folder / 'stdout.log'),
                                    source_sha256={'source.py': digest(root / 'source.py')},
                                    prior_full_local_verification=dict(passed=115, total=115,
                                                                      log_sha256='b' * 64)),
                       limitations=['Synthetic fixture, no network operations.'])

        latest = dict(passed=True, passed_count=116, check_count=116, changed_inputs=[],
                      source_before={'source.py': digest(root / 'source.py')},
                      source_after={'source.py': digest(root / 'source.py')})
        (folder / 'latest.json').write_text(json.dumps(latest), encoding='utf8')
        (folder / 'latest.log').write_bytes(b'fixture full local log\n')
        (folder / 'remote.json').write_text(json.dumps(dict(passed=True, results=[
            dict(exit_code=0), dict(exit_code=0)])), encoding='utf8')
        (folder / 'sbom.json').write_text(json.dumps(dict(spdxVersion='SPDX-2.3',
            documentNamespace='urn:uuid:fixture', files=[{}] * 487)), encoding='utf8')
        (folder / 'architecture.json').write_text(json.dumps(dict(result='pass',
            counts=dict(requirements=40, scenarios=24))), encoding='utf8')
        fixture['reports'].update(
            latest_full_local_verification=dict(report='latest.json', log='latest.log',
                                               log_sha256=digest(folder / 'latest.log')),
            remote_response_checks=dict(report='remote.json', sha256=digest(folder / 'remote.json')),
            current_sbom=dict(report='sbom.json', sha256=digest(folder / 'sbom.json'), files=487),
            architecture_release=dict(report='architecture.json', sha256=digest(folder / 'architecture.json'),
                                      requirements=40, scenarios=24),
            artifact_sha256={name: digest(folder / name) for name in
                             ('latest.json', 'latest.log', 'remote.json', 'sbom.json', 'architecture.json')})

        def check(record):
            (folder / 'evidence.json').write_text(json.dumps(record), encoding='utf8')
            return validate(folder, root=root)

        check(fixture)
        mutations = [
            lambda r: r.update(result='failed'),
            lambda r: r.update(created_utc='invalid'),
            lambda r: r['scope'].update(hosts=36),
            lambda r: r['transport'].update(global_ipv6_claim=True),
            lambda r: r['transport'].update(quic_claim=True),
            lambda r: r['remote_hosts'][1].update(address=r['remote_hosts'][0]['address']),
            lambda r: r['remote_hosts'][0].update(global_ipv6_address_observed=True),
            lambda r: r['remote_hosts'][0].update(host_key_trust='independently verified'),
            lambda r: r['reports'].update(stdout_sha256='0' * 64),
            lambda r: r['reports'].update(mesh='../source.py'),
            lambda r: r['reports'].update(source_sha256={'../outside.py': 'a' * 64}),
            lambda r: r['reports'].update(source_sha256={'source.py': '0' * 64}),
            lambda r: r['reports']['prior_full_local_verification'].update(passed=114),
            lambda r: r['reports']['latest_full_local_verification'].update(report='absent.json'),
            lambda r: r['reports']['current_sbom'].update(report='absent.json'),
            lambda r: r['reports']['remote_response_checks'].update(report='absent.json'),
            lambda r: r['reports']['architecture_release'].update(report='absent.json'),
            lambda r: r['reports'].update(artifact_sha256={'absent.json': 'a' * 64}),
        ]
        for mutate in mutations:
            invalid = deepcopy(fixture)
            mutate(invalid)
            try:
                check(invalid)
            except (AssertionError, KeyError, ValueError, OSError):
                pass
            else:
                raise AssertionError('invalid evidence accepted')
        (root / 'source.py').write_bytes(b'# changed source\n')
        try:
            check(fixture)
        except AssertionError:
            pass
        else:
            raise AssertionError('changed source accepted')


if __name__ == '__main__':
    if len(sys.argv) == 1:
        self_test()
        print('PASS multi-host evidence valid fixture, 18 rejected mutations and changed-source refusal')
    elif len(sys.argv) == 2:
        result = validate(sys.argv[1])
        print('PASS multi-host evidence', result['scope']['domains'], 'domains',
              result['scope']['decisions'], 'decisions')
    else:
        raise SystemExit('usage: check_multihost_evidence.py [evidence-directory]')
