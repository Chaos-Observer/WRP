"""Opt-in WRP three-host lab. Run with two user@host SHA256:fingerprint pairs."""
import base64
from contextlib import ExitStack
from getpass import getpass
from hashlib import sha256
import json
import os
from pathlib import Path
import sys
from tempfile import TemporaryDirectory
from uuid import uuid4

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from check_quorum import Cluster, scenario, worker
from ipv6_transport import connect6, login, validate_targets

FILES = ('ipv6_transport.py', 'ssh_quorum.py', 'check_quorum.py', 'check_replicas.py', 'check_craft.py',
         'check_core_vector.py', 'craft_domain.py', 'core_wire.py')
LIMIT = 524288


def encode(value):
    return (json.dumps(value, default=lambda b: {'$bytes': b.hex()}) + '\n').encode()


def decode(line):
    if not line or len(line)>LIMIT or not line.endswith(b'\n'):
        raise ValueError('missing or oversized lab message')
    return json.loads(line, object_hook=lambda v: bytes.fromhex(v['$bytes'])
                      if set(v)=={'$bytes'} else v)


class Stdio:
    def __enter__(self):
        return self

    def __exit__(self, *exc):
        pass

    def send(self, value):
        sys.stdout.buffer.write(encode(value))
        sys.stdout.buffer.flush()

    def recv(self):
        line=sys.stdin.buffer.readline(LIMIT+1)
        if not line:
            raise SystemExit(0)
        req=decode(line)
        if isinstance(req,list) and req and req[0]=='exit-now':
            os._exit(79)
        return req


def remote():
    pipe=Stdio()
    keyfile=Path('vote.key')
    if not keyfile.exists():
        with keyfile.open('xb') as f:
            f.write(os.urandom(32))
    seed=keyfile.read_bytes()
    pub=Ed25519PrivateKey.from_private_bytes(seed).public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    pipe.send(pub)
    members=pipe.recv()
    if pub not in members.values() or len(set(members.values()))!=3:
        raise ValueError('unexpected membership')
    worker(Path.cwd(),pipe,seed,members)


class Host:
    def __init__(self, resources, address, pin, password):
        import paramiko

        class Pinned(paramiko.MissingHostKeyPolicy):
            def missing_host_key(self, client, hostname, key):
                actual=base64.b64encode(sha256(key.asbytes()).digest()).decode().rstrip('=')
                if key.get_name()!='ssh-ed25519' or actual!=pin.removeprefix('SHA256:').rstrip('='):
                    raise ValueError('SSH host key mismatch')

        user,host=login(address)
        self.client=resources.enter_context(paramiko.SSHClient())
        self.client.set_missing_host_key_policy(Pinned())
        transport=resources.enter_context(connect6(host,22))
        self.client.connect(host,username=user,password=password,sock=transport,look_for_keys=False,
                            allow_agent=False,timeout=10,auth_timeout=10)
        self.sftp=resources.enter_context(self.client.open_sftp())
        self.sftp.get_channel().settimeout(20)
        self.folder='/tmp/wrp-lab-'+uuid4().hex
        self.sftp.mkdir(self.folder,mode=0o700)
        resources.callback(self.clean)
        for file in FILES:
            self.sftp.put(str(Path(__file__).with_name(file)),self.folder+'/'+file)
        module = Path(__file__).resolve().parents[1] / 'wrp' / 'storage.py'
        self.sftp.put(str(module), self.folder + '/wrp_storage_lab.py')
        self.sftp.put(str(module.with_name('replay.py')), self.folder + '/wrp_replay_lab.py')
        self.channel=None

    def clean(self):
        if getattr(self,'channel',None):
            self.channel.close()
        for name in self.sftp.listdir(self.folder):
            if '/' in name or name in ('.','..'):
                raise ValueError('invalid path')
            self.sftp.remove(self.folder+'/'+name)
        self.sftp.rmdir(self.folder)
        print('Remote temporary directory removed',flush=True)

    def launch(self):
        self.writer,self.reader,self.errors=self.client.exec_command(
            'cd '+self.folder+' && umask 077 && exec python3 -Bu ssh_quorum.py --worker',timeout=20)
        self.channel=self.reader.channel
        return self.receive()

    def receive(self):
        line=self.reader.readline(LIMIT+1)
        if not line:
            raise RuntimeError(self.errors.read(1500).decode(errors='replace'))
        return decode(line.encode() if isinstance(line,str) else line)

    def send(self,value):
        self.writer.write(encode(value))
        self.writer.flush()

    def stop(self,hard):
        self.send(['exit-now' if hard else 'stop',0,0,None])
        self.writer.close()
        self.reader.read(1)
        status=self.channel.recv_exit_status()
        self.channel.close()
        self.channel=None
        if status!=(79 if hard else 0):
            raise RuntimeError(('worker exit',status))


class Network(Cluster):
    def __init__(self,root,hosts):
        super().__init__(root)
        self.hosts=hosts
        self.seeds={'A':self.seeds['A']}
        for name,host in hosts.items():
            self.members[name]=host.launch()
        self.calls={n:0 for n in 'ABC'}
        self.cuts={n:0 for n in 'ABC'}

    def start(self,name):
        if name=='A':
            return super().start(name)
        host=self.hosts[name]
        if host.channel is None and host.launch()!=self.members[name]:
            raise ValueError('member key changed')
        host.send(self.members)
        assert host.receive()=='READY'
        self.nodes[name]=host

    def call(self,node,action,slot=0,ballot=0,entry=None):
        self.calls[node]+=1
        if node=='A':
            return super().call(node,action,slot,ballot,entry)
        host=self.hosts[node]
        host.send([action,slot,ballot,entry])
        result=host.receive()
        return tuple(result) if isinstance(result,list) else result

    def stop(self,node,hard=False):
        self.cuts[node]+=int(hard)
        if node=='A':
            return super().stop(node,hard)
        self.nodes.pop(node).stop(hard)


def run():
    if len(sys.argv)!=5 or not __debug__:
        raise SystemExit('Use python ssh_quorum.py user@host1 SHA256:pin1 user@host2 SHA256:pin2 with assertions')
    validate_targets(sys.argv[1:5:2])
    passwords=[getpass('Password %d -> '%i) for i in (1,2)]
    with ExitStack() as stack:
        hosts={n:Host(stack,addr,pin,pw) for n,addr,pin,pw in
               zip('BC',sys.argv[1::2],sys.argv[2::2],passwords)}
        del passwords
        cluster=Network(Path(stack.enter_context(TemporaryDirectory())),hosts)
        try:
            scenario(cluster)
            digests={n:sha256(encode(cluster.call(n,'inspect'))).hexdigest() for n in 'ABC'}
            assert len(set(digests.values()))==1
            print('Verified snapshot',digests['A'])
            print('RPC calls',cluster.calls,'abrupt stops',cluster.cuts)
        finally:
            for node in list(cluster.nodes):
                cluster.stop(node)
    print('PASS three hosts, cleanup complete')


if __name__=='__main__':
    if sys.argv[1:]==['--worker']:
        remote()
    else:
        run()
