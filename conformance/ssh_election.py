"""Opt-in three-host election lab with temporary TCP listeners and pinned SSH."""
from contextlib import ExitStack
from getpass import getpass
from pathlib import Path
import sys
from tempfile import TemporaryDirectory

from check_election import Local, scenario
from ipv6_transport import login, validate_targets
from path_policy import nearby, family
from ssh_quorum import Host


class Remote(Host):
    def __init__(self, resources, name, addr, pin, password):
        self.name = name
        self.host = login(addr)[1]
        super().__init__(resources,addr,pin,password)
        for file in ('peer_recovery.py','election_node.py','path_policy.py','history_sync.py'):
            self.sftp.put(str(Path(__file__).with_name(file)),self.folder+'/'+file)
        resources.callback(self.close)

    def start(self, port=0):
        extra=f' {self.near} {int(self.near_port)}' if hasattr(self,'near') else ''
        self.writer,self.reader,self.errors=self.client.exec_command(
            f'cd {self.folder} && umask 077 && exec timeout 100s python3 -Bu election_node.py '
            f'{self.name} {self.host} {int(port)}{extra}',timeout=25)
        self.channel=self.reader.channel
        return self.recv()

    def recv(self):
        return self.receive()

    def close(self, crashed=False):
        if self.channel is None:
            return
        if not crashed and not self.channel.exit_status_ready():
            self.send(['stop',None])
        self.writer.close()
        self.reader.read(1)
        status=self.channel.recv_exit_status()
        self.channel.close()
        self.channel=None
        if status != (79 if crashed else 0):
            raise RuntimeError((self.name,status,self.errors.read(1400)))


def run():
    if len(sys.argv) not in (5,9) or not __debug__ or (len(sys.argv)==9 and sys.argv[5]!='--near'):
        raise SystemExit('use two user@[global-IPv6] SHA256:pin pairs, optional --near A B C')
    near=[nearby(value) for value in sys.argv[6:]]
    if near and (len(set(near))!=3 or len({family(h) for h in near})!=1):
        raise SystemExit('three distinct nearby addresses of the same family required')
    source=validate_targets(sys.argv[1:5:2])
    passwords=[getpass('Password %d -> '%i) for i in (1,2)]
    with TemporaryDirectory() as work, ExitStack() as stack:
        nodes=[Remote(stack,n,addr,pin,pw) for n,addr,pin,pw in
               zip('BC',sys.argv[1::2],sys.argv[2::2],passwords)]
        del passwords
        local=Local(Path(work)/'A','A')
        local.host=source
        stack.callback(local.close)
        for node,host in zip([local,*nodes],near):
            node.near=host
        scenario([local,*nodes],adaptive=bool(near))


if __name__=='__main__':
    run()
