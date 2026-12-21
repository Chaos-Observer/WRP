"""Temporary mTLS replica. Stops on control channel EOF."""
import os
import sys
from pathlib import Path
import socket,threading,json
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from wrp_runtime.mesh import Seat,pub
from wrp_runtime.mesh_transport import serve,context,identity_pin


if __name__=='__main__':
    count=int(sys.argv[2]) if len(sys.argv)>2 else 2
    if count not in (2,12):
        raise ValueError('test size')
    keys=[Ed25519PrivateKey.generate() for _ in range(count)]
    print(json.dumps(list(map(pub,keys))),flush=True)
    bootstrap=json.loads(sys.stdin.buffer.readline(8192))
    plans=bootstrap['plans']
    allowed_clients=[identity_pin(Path.cwd()/'reader.test.pem')]
    if len(plans)!=count:
        raise ValueError('plan count')
    seats=[Seat(Path(str(i)+'.db'),keys[i],plan) for i,plan in enumerate(plans)]
    stop=threading.Event()
    def handle(op,payload,pin,bootstrap):
        i,data=payload
        return seats[i].handle(op,data,pin,bootstrap)
    with socket.socket(socket.AF_INET) as listener:
        listener.bind((sys.argv[1],0))
        listener.listen(2)
        worker=threading.Thread(target=serve,args=(listener,context(Path.cwd(),True,[Path.cwd()/'reader.test.pem']),handle,stop,allowed_clients,lambda pin:any(seat.transport_allowed(pin,allowed_clients) for seat in seats),True))
        worker.start()
        print(listener.getsockname()[1],flush=True)
        sys.stdin.buffer.read(1)
        stop.set()
        worker.join()
