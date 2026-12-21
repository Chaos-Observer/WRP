"""Run one standby writer and one witness on separate pinned SSH hosts."""
from contextlib import ExitStack
from pathlib import Path
import sys
from ssh_archive import connect,deploy
from check_standby import scenario,check

if __name__=='__main__':
    if len(sys.argv)!=7 or not __debug__:
        raise SystemExit('kit.zip user@hostA pinA user@hostB pinB output.json')
    with ExitStack() as stack:
        hosts = [connect(stack,*sys.argv[i:i+2]) for i in (2,4)]
        bundle = Path(sys.argv[1]).read_bytes()
        targets = [deploy(stack,t,bundle,standby=True) for t in hosts]
        data = scenario(targets)
    check(data,Path(sys.argv[6]))
