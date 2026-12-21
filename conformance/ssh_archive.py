"""Run the public C2 fixture on two previously pinned Linux hosts via SSH."""
from contextlib import ExitStack
from getpass import getpass
from hashlib import sha256
from io import BytesIO
from pathlib import Path
from tempfile import TemporaryDirectory
from zipfile import ZipFile
import base64,json,sys
import paramiko

from archive_worker import summary,source,cbor,decode


def execute(t,command,data=b'',*,allow_cut=False,cut_status=74):
    with t.open_session(timeout=12) as c:
        c.settimeout(125)
        c.exec_command(command)
        c.sendall(data)
        c.shutdown_write()
        result = c.makefile('rb').read(65537)
        error = c.makefile_stderr('rb').read(4096)
        status = c.recv_exit_status()
        if allow_cut and status==cut_status and not result and not error:
            return None
        if status or len(result)>65536:
            raise RuntimeError(error[-950:])
        return result


def connect(stack,target,pin):
    user,host = target.split('@')
    t = stack.enter_context(paramiko.Transport((host.strip('[]'),22)))
    t.get_security_options().key_types = ('ssh-ed25519',)
    t.start_client(timeout=12)
    got = base64.b64encode(sha256(t.get_remote_server_key().asbytes()).digest()).decode().rstrip('=')
    if pin!='SHA256:'+got:
        raise ValueError('unexpected host')
    t.auth_password(user,getpass('WRP lab password: '))
    t.set_keepalive(15)
    return t


def deploy(stack,t,bundle,*,live=False,standby=False):
    sftp = stack.enter_context(paramiko.SFTPClient.from_transport(t))
    import uuid
    base = '/tmp/wrp-c2-'+uuid.uuid4().hex
    sftp.mkdir(base,mode=0o700)

    def cleanup(folder):
        for name in sftp.listdir(folder):
            path = folder+'/'+name
            import stat
            if stat.S_ISDIR(sftp.lstat(path).st_mode):
                cleanup(path)
            else:
                sftp.remove(path)
        sftp.rmdir(folder)
    stack.callback(cleanup,base)
    sftp.putfo(BytesIO(bundle),base+'/kit.zip')
    prefix = 'cd '+base+' && '
    execute(t,prefix+"python3 -m zipfile -e kit.zip .")
    if standby:
        return t,base
    if live:
        def vote(data):
            return execute(t,prefix+'python3 -B conformance/check_live_votes.py worker',
                           data,allow_cut=True)
        return vote
    def call(mode,data=b''):
        return execute(t,prefix+'python3 -B conformance/archive_worker.py '+mode,data)
    return call


def main(bundle,args):
    with ExitStack() as stack:
        left = connect(stack,*args[:2])
        right = connect(stack,*args[2:])
        data = bundle.read_bytes()
        a,b = [deploy(stack,t,data) for t in (left,right)]
        ranges = decode(a('export'))
        assert b('first',cbor(ranges[0]))==b'258'
        assert b('resume',cbor(ranges[1]))==b'complete'
        print('Restored two ranges after a process restart',flush=True)
        results = [json.loads(a('origin')),json.loads(b('audit'))]
        with TemporaryDirectory() as tmp:
            results.append(summary(source(Path(tmp))))
        assert results[0]==results[1]==results[2]
    print(json.dumps(dict(transport='SSH relay',hosts=3,first_missing=258,
                          cleanup=True,checks=results),indent=2))


if __name__=='__main__':
    if len(sys.argv)!=6 or not __debug__:
        raise SystemExit('kit.zip user@hostA pinA user@hostB pinB')
    main(Path(sys.argv[1]),sys.argv[2:])
