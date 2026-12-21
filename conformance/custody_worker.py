"""Temporary lab RPC. Key material stays in its domain directory."""
from pathlib import Path
import os
import sys
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from wrp_runtime.custody import Domain,encode,decode,pub


def call(folder,packet):
    name,pins,op,args=decode(packet)
    path=folder/'issuer.key'
    if op=='init':
        with path.open('xb') as f:
            f.write(os.urandom(32))
        return encode(pub(Ed25519PrivateKey.from_private_bytes(path.read_bytes())))
    key=Ed25519PrivateKey.from_private_bytes(path.read_bytes())
    domain=Domain(folder/'ledger.db',name,key,pins)
    if op=='lock':
        return domain.lock(*args)
    if op=='decide':
        return domain.decide(encode(args[0]),args[1])
    if op=='finish':
        return encode(domain.finish(encode(args[0]),encode(args[1])))
    if op=='issue':
        return encode(domain.issue(*args))
    if op=='state':
        return encode(domain.state(*args))
    if op=='evidence':
        return domain.evidence(*args)
    raise ValueError('operation')


if __name__=='__main__':
    sys.stdout.buffer.write(call(Path.cwd(),sys.stdin.buffer.read(65537)))
