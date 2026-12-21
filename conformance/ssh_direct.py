"""Bootstrap remote W1 nodes via pinned SSH. Votes flow over separate mutual TLS."""
from contextlib import ExitStack
from ipaddress import ip_address
from pathlib import Path
from tempfile import TemporaryDirectory
import sys,paramiko

from ssh_archive import connect,deploy
from check_direct import check,exercise


class Remote:
    def __init__(self,target,stack):
        self.t,self.path = target
        self.sftp = stack.enter_context(paramiko.SFTPClient.from_transport(self.t))
        self.p = None

    def put(self,name,data):
        with self.sftp.open(self.path+'/'+name,'wb') as f:
            f.write(data)

    def start(self,mode,slot,*args):
        self.p = self.t.open_session(timeout=8)
        self.p.settimeout(40)
        cmd = 'cd '+self.path+' && timeout 48 python3 -Bu conformance/direct_node.py '
        self.p.exec_command(cmd+mode+' '+str(slot)+' '+' '.join(args))
        self.p.shutdown_write()
        self.out = self.p.makefile('rb')
        return self

    def line(self):
        result = self.out.readline(262145)
        if not result:
            raise RuntimeError(self.p.makefile_stderr('rb').read(1400))
        return result.decode().strip()

    def done(self,expected=0):
        if self.p.recv_exit_status()!=expected:
            raise RuntimeError(self.p.makefile_stderr('rb').read(1400))
        self.close()

    def close(self):
        if self.p is not None:
            self.p.close()
            self.p = None


if __name__=='__main__':
    if len(sys.argv) not in (7,8) or not __debug__:
        raise SystemExit('kit.zip user@hostA SHA256:pinA user@hostB SHA256:pinB output.json [exit|silent|partial|rotate]')
    addr = ip_address(sys.argv[2].split('@')[1].strip('[]'))
    if addr.is_unspecified or addr.is_multicast or addr.is_loopback or '%' in str(addr):
        raise ValueError('direct address')
    with TemporaryDirectory() as tmp,ExitStack() as stack:
        hosts = [connect(stack,*sys.argv[i:i+2]) for i in (2,4)]
        kit = Path(sys.argv[1]).read_bytes()
        peers = [Remote(deploy(stack,t,kit,standby=True),stack) for t in hosts]
        data = exercise(Path(tmp),stack,str(addr),peers,sys.argv[7] if len(sys.argv)==8 else 'exit')
        data['network'] = 'IPv'+str(addr.version)+' direct mutual TLS'
    check(data,Path(sys.argv[6]))
