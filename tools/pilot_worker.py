"""12 isolated witness stores per SSH pipe. Only public keys leave the worker."""
from pathlib import Path
import sys
from secrets import token_bytes
from check_live_votes import key, public
from frame_catchup import CatchupMember
from core_wire import cbor,decode


def send(value):
    raw=cbor(value)
    sys.stdout.buffer.write(len(raw).to_bytes(4,'big')+raw)
    sys.stdout.buffer.flush()


keys=[key(token_bytes(32)) for _ in range(12)]
nodes={}
send(list(map(public,keys)))
while True:
    data=sys.stdin.buffer.read(4)
    if not data:
        break
    length=int.from_bytes(data,'big')
    if not 0<length<=65536:
        raise ValueError('length')
    i,op,raw=decode(sys.stdin.buffer.read(length))
    if op=='open':
        folder=Path('store'+str(i))
        folder.mkdir()
        plan,fields,authority=raw
        nodes[i]=CatchupMember(folder,plan,fields,keys[i],authority,create=True)
        send(True)
    elif op=='status':
        r=nodes[i].replica
        r.reload()
        send([r.cursor.start,0,r.base])
    else:
        node=nodes[i]
        send({'grant':node.accept,'discover':node.discover,'control':node.control,'vote':node.vote}[op](raw))
