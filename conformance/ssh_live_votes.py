"""Ephemeral three-host O1/W1 validation, one new interpreter per exchange."""
from contextlib import ExitStack
import json,sys
from pathlib import Path
from tempfile import TemporaryDirectory
from ssh_archive import connect,deploy
from check_live_votes import scenario,worker


def main(bundle,args,destination):
    with ExitStack() as stack:
        hosts = [connect(stack,*args[i:i+2]) for i in (0,2)]
        calls = [deploy(stack,t,bundle.read_bytes(),live=True) for t in hosts]
        root = Path(stack.enter_context(TemporaryDirectory()))
        result = scenario(root,[lambda data:worker(root,data),*calls])
    with destination.open('x',encoding='utf8') as f:
        json.dump(result,f,indent=2)
    print('PASS: three live voters, temporary directories cleaned',result['verified'])


if __name__=='__main__':
    if len(sys.argv)!=7 or not __debug__:
        raise SystemExit('kit.zip user@hostA pinA user@hostB pinB output.json')
    main(Path(sys.argv[1]),sys.argv[2:6],Path(sys.argv[6]))
