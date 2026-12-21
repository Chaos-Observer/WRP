"""Run M1 in three physical fault domains. The retiring seat and its replacement share host B."""
from contextlib import ExitStack
from pathlib import Path
from tempfile import TemporaryDirectory
import sys
from ssh_archive import connect,deploy,execute
from check_membership import scenario,audit


def endpoint(target):
    transport,path = target
    def call(packet):
        return execute(transport,'cd '+path+' && python3 -B conformance/check_membership.py worker',
                       packet,allow_cut=True,cut_status=78)
    return call


if __name__=='__main__':
    if len(sys.argv)!=7 or not __debug__:
        raise SystemExit('kit.zip user@hostA pinA user@hostB pinB output.json')
    with TemporaryDirectory() as tmp,ExitStack() as stack:
        hosts = [connect(stack,*sys.argv[i:i+2]) for i in (2,4)]
        kit = Path(sys.argv[1]).read_bytes()
        peers = [endpoint(deploy(stack,t,kit,standby=True)) for t in hosts]
        data = scenario(Path(tmp),peers)
    audit(data,Path(sys.argv[6]))
