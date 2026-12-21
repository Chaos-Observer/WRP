"""Run FS1-R6 with member 1 on a pinned SSH host, and optionally member 2 on another."""
from contextlib import ExitStack
from pathlib import Path
from tempfile import TemporaryDirectory
import sys
from check_frame_fence import scenario
from core_wire import cbor, decode


def worker():
    from check_live_votes import key
    from frame_stream_wire import FrameReplica
    from frame_fence import FencedVoter
    folder = Path('member')
    plan, fields, seed, authority, create, verb, raw = decode(sys.stdin.buffer.read())
    folder.mkdir(exist_ok=True)
    replica = FrameReplica(folder, plan, fields, key(seed), create=create)
    voter = FencedVoter(replica, authority, create=create)
    try:
        if verb == 'grant':
            result = voter.accept(raw)
        elif verb == 'vote':
            result = voter.vote(raw)
        else:
            raise ValueError('operation')
    except ValueError as exc:
        sys.stdout.buffer.write(cbor([False, str(exc)]))
    else:
        sys.stdout.buffer.write(cbor([True, result]))


def main():
    from ssh_archive import connect, deploy, execute
    from io import BytesIO
    from zipfile import ZipFile
    from hashlib import sha256
    bundle = BytesIO()
    with ZipFile(sys.argv[1]) as kit, ZipFile(bundle, 'w') as output:
        for line in kit.read('SHA256SUMS').decode('ascii').splitlines():
            digest, name = line.split('  ', 1)
            data = kit.read(name)
            if sha256(data).hexdigest() != digest:
                raise ValueError('kit mismatch')
            if name.endswith('.py') and name.startswith(('wrp/', 'conformance/')):
                output.writestr(name, data)
        for name in ['ssh_frame_fence.py', 'check_frame_fence.py']:
            path = 'conformance/'+name
            if path not in output.namelist():
                output.writestr(path, Path(__file__).with_name(name).read_bytes())
    with TemporaryDirectory() as tmp, ExitStack() as stack:
        endpoints = {}
        for i in range(2, len(sys.argv), 2):
            t = connect(stack, *sys.argv[i:i+2])
            print('Remote', i//2, execute(t, "python3 -c 'import sys,cryptography;print(sys.version.split()[0],cryptography.__version__)'").decode().strip(), flush=True)
            endpoints[i//2] = deploy(stack, t, bundle.getvalue(), standby=True)
        counts = {i: 0 for i in endpoints}

        def remote(i, data):
            transport, path = endpoints[i]
            counts[i] += 1
            return decode(execute(transport, 'cd '+path+' && python3 -B conformance/ssh_frame_fence.py worker', data))

        scenario(Path(tmp), stack, remote=remote, remote_slots=set(endpoints))
        print('SSH member process launches', counts)
    print('PASS: SSH temporary folders cleaned, hosts', len(endpoints)+1)


if __name__ == '__main__':
    if not __debug__:
        raise RuntimeError('requires assertions')
    if sys.argv[1:] == ['worker']:
        worker()
    elif len(sys.argv) in (4, 6):
        main()
    else:
        raise SystemExit('kit.zip user@host pin [user@host pin]')
