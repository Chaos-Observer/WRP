"""Three-host R7 control test. Use an explicit reviewed kit and two pinned hosts."""
from contextlib import ExitStack
from pathlib import Path
from tempfile import TemporaryDirectory
from zipfile import ZipFile
from hashlib import sha256
import sys
from ssh_archive import connect, deploy, execute
from check_frame_control import scenario


def main(scenario_fn=scenario, worker_script="check_frame_control.py"):
    bundle = Path(sys.argv[1])
    root = Path(__file__).resolve().parents[1]
    with ZipFile(bundle) as kit:
        names = set()
        for line in kit.read('SHA256SUMS').decode('ascii').splitlines():
            digest, name = line.split('  ', 1)
            data = kit.read(name)
            if sha256(data).hexdigest() != digest:
                raise ValueError('kit checksum')
            if name.endswith('.py') and name.startswith(('conformance/', 'wrp/')):
                if (root/name).read_text('utf8') != data.decode('utf8'):
                    raise ValueError('source mismatch '+name)
            names.add(name)
        assert names | {'SHA256SUMS'} == set(kit.namelist()) and len(names)+1 == len(kit.namelist())
    with ExitStack() as stack:
        peers = [connect(stack, *sys.argv[i:i+2]) for i in (2, 4)]
        endpoints = [deploy(stack, peer, bundle.read_bytes(), standby=True) for peer in peers]
        calls = [0, 0]

        def remote(i, payload, cut):
            t, base = endpoints[i-1]
            calls[i-1] += 1
            return execute(t, 'cd '+base+' && python3 -B conformance/'+worker_script+' worker member',
                           payload, allow_cut=cut, cut_status=97)

        with TemporaryDirectory() as tmp:
            scenario_fn(Path(tmp), remote)
        print('SSH calls', calls)
    print('PASS: hosts 3, temporary directories cleaned')


if __name__ == '__main__':
    if not __debug__ or len(sys.argv) != 6:
        raise SystemExit('kit.zip user@hostA pinA user@hostB pinB')
    main()
