"""Isolated verifier on one authorized SSH host, no inbound WRP ports."""
from contextlib import closing
from getpass import getpass
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import sys
from uuid import uuid4

import paramiko
from check_identity import scenario


def run(address, pin, *, device=False, checkpoint=False, budget=False, escrow=False, witness=False, segments=False):
    witness = witness or segments
    escrow = escrow or witness
    budget = budget or escrow
    device = device or checkpoint
    user, host = address.rsplit('@', 1)
    source = Path(__file__).resolve().parent
    files = [source / name for name in ('check_identity.py', 'identity_log.py',
                                        'core_wire.py', 'check_core_vector.py')]
    files.append(source.parent / 'wrp' / 'identity.py')
    if device:
        files.extend(source / name for name in ('check_device_session.py','device_session.py','device_race.py',
                     'handshake.py','craft_session.py','craft_domain.py'))
        files.extend(source.parent / 'wrp' / name for name in ('storage.py','replay.py','negotiation.py'))
    if checkpoint:
        files.extend(source / name for name in ('identity_checkpoint.py','check_checkpoint.py'))
    modules = {'storage.py','replay.py','negotiation.py'}
    if budget:
        modules = {'budget.py','decisions.py','replay.py'}
        if escrow:
            modules.add('escrow.py')
            if witness:
                modules.add('witness.py')
                if segments:
                    modules.add('segments.py')
                    files.extend(source / name for name in ('check_segments.py','segment_wire.py'))
                files.extend(source / name for name in ('check_witness.py','witness_wire.py'))
            files.extend(source / name for name in ('check_escrow.py','escrow_wire.py'))
        files.extend(source / name for name in ('check_budget.py','agent_wire.py'))
        files.extend(source.parent / 'wrp' / name for name in modules)
    folder = '/tmp/wrp-i1-' + uuid4().hex
    with closing(paramiko.Transport((host.strip('[]'), 22))) as session:
        session.get_security_options().key_types = ('ssh-ed25519',)
        session.start_client(timeout=8)
        if session.get_remote_server_key().fingerprint != pin:
            raise ValueError('SSH host key mismatch')
        session.auth_password(user, getpass('SSH password: '), fallback=False)
        with closing(paramiko.SFTPClient.from_transport(session)) as fs:
            fs.mkdir(folder, mode=0o700)
            try:
                if device or budget:
                    fs.mkdir(folder+'/wrp',mode=0o700)
                for path in files:
                    name = path.name
                    if name in modules:
                        name = 'wrp/' + name
                    with fs.open(folder+'/'+name, 'wb') as out:
                        out.write(path.read_text(encoding='utf8').encode('utf8'))

                def call(request):
                    with closing(session.open_session(timeout=8)) as ch:
                        ch.settimeout(12)
                        ch.exec_command('cd '+folder+' && timeout 10 python3 -B check_identity.py --worker')
                        ch.sendall((json.dumps(request)+'\n').encode())
                        ch.shutdown_write()
                        data = ch.makefile('rb').read(4096)
                        if ch.recv_exit_status():
                            raise RuntimeError(ch.recv_stderr(2048).decode())
                        return json.loads(data)

                if budget:
                    if segments:
                        from check_segments import scenario as exercise, CRASH
                        script = 'check_segments.py'
                    elif witness:
                        from check_witness import scenario as exercise, CRASH
                        script = 'check_witness.py'
                    elif escrow:
                        from check_escrow import scenario as exercise, CRASH
                        script = 'check_escrow.py'
                    else:
                        from check_budget import scenario as exercise
                        script = 'check_budget.py'

                    # A fresh interpreter for every request, including after the contenders exit.
                    def budget_call(request):
                        with closing(session.open_session(timeout=10)) as ch:
                            ch.settimeout(35)
                            ch.exec_command('cd '+folder+' && timeout 30 python3 -B '+script+' --worker')
                            ch.sendall((json.dumps(request)+'\n').encode())
                            ch.shutdown_write()
                            data = ch.makefile('rb').read(65536)
                            status = ch.recv_exit_status()
                            if witness and status == CRASH and request[0]=='crash':
                                return 'exited'
                            if escrow and status == CRASH and request[0] in ('send-exit','accept-exit'):
                                return 'exited'
                            if status:
                                raise RuntimeError(ch.recv_stderr(2048).decode())
                            return json.loads(data)

                    if segments:
                        with TemporaryDirectory() as root:
                            trace = exercise(Path(root),remote=budget_call)
                            print('PASS: remote W2, witness crash, operations',trace['position'],trace['summary'])
                    elif witness:
                        with TemporaryDirectory() as root:
                            trace = exercise(Path(root),remote=budget_call)
                            print('PASS: remote W1, four terms, witness crash, recovered root',trace['final_root'])
                    elif escrow:
                        with TemporaryDirectory() as root:
                            trace = exercise(Path(root),remote=budget_call)
                            print('PASS: remote E1',len(trace),'steps, 2 remote hard exits, reserved',
                                  [item[2]['used'] for item in trace[-3:]])
                    else:
                        trace = exercise(budget_call)
                        print('PASS: remote A1',len(trace),'steps, 3 lost replies, final audit',trace[-1][1])
                elif device:
                    if checkpoint:
                        from check_checkpoint import scenario as exercise
                        script = 'check_checkpoint.py'
                    else:
                        from check_device_session import scenario as exercise
                        script = 'check_device_session.py'
                    with closing(session.open_session(timeout=8)) as ch:
                        ch.settimeout(12)
                        ch.exec_command('cd '+folder+' && timeout 60 python3 -B '+script+' --worker')
                        replies = ch.makefile('rb')

                        def exchange(request):
                            ch.sendall((json.dumps(request)+'\n').encode())
                            line = replies.readline(16384)
                            if not line:
                                raise RuntimeError(ch.recv_stderr(2048).decode())
                            return json.loads(line)

                        if checkpoint:
                            with TemporaryDirectory() as root:
                                trace = exercise(exchange, Path(root)/'authority.db', delayed=True)
                        else:
                            trace = exercise(exchange)
                        ch.shutdown_write()
                        if ch.recv_exit_status():
                            raise RuntimeError(ch.recv_stderr(2048).decode())
                        print('PASS: remote', 'IC1' if checkpoint else 'I1/H1', len(trace),
                              'steps, final inventory audit', trace[-1][1])
                    with closing(session.open_session(timeout=8)) as race:
                        race.settimeout(45)
                        race.exec_command('cd '+folder+' && timeout 40 python3 -B device_race.py')
                        report = race.makefile('rb').read(4096)
                        if race.recv_exit_status():
                            raise RuntimeError(race.recv_stderr(2048).decode())
                        print(report.decode().strip())
                else:
                    scenario(call)
            finally:
                for name in fs.listdir(folder):
                    if name == 'wrp' and (device or budget):
                        for nested in fs.listdir(folder+'/wrp'):
                            fs.remove(folder+'/wrp/'+nested)
                        fs.rmdir(folder+'/wrp')
                    else:
                        fs.remove(folder + '/' + name)
                fs.rmdir(folder)
            print('Remote staging directory removed')


if __name__ == '__main__':
    if sys.flags.optimize:
        raise RuntimeError('requires assertions')
    if sys.argv[1:2] == ['--segments']:
        run(*sys.argv[2:], segments=True)
    elif sys.argv[1:2] == ['--witness']:
        run(*sys.argv[2:], witness=True)
    elif sys.argv[1:2] == ['--escrow']:
        run(*sys.argv[2:], escrow=True)
    elif sys.argv[1:2] == ['--budget']:
        run(*sys.argv[2:], budget=True)
    elif sys.argv[1:2] == ['--checkpoint']:
        run(*sys.argv[2:], checkpoint=True)
    elif sys.argv[1:2] == ['--device']:
        run(*sys.argv[2:], device=True)
    else:
        run(*sys.argv[1:])
