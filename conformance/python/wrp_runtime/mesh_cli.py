"""Source-only node utilities for a private mesh. TLS credentials are external."""
import argparse
from contextlib import ExitStack
import getpass,json,os,socket,ssl,sys,threading
from pathlib import Path
from cryptography.hazmat.primitives.serialization import (load_pem_private_key,
    Encoding,PrivateFormat,BestAvailableEncryption)
from .mesh import Seat,TRANSPORT_PROFILE,Ed25519PrivateKey,pub,check,wire,genesis,root
from .mesh_sdk import CachedClient,Client,intent
from .mesh_journal import JournalClient
from .mesh_transport import Link,HealthPeer,QuorumFreshness,context,serve,client_key_pins


def keyfile(path,create=False):
    password=getpass.getpass('Local key passphrase: ').encode()
    check(12<=len(password)<=128,'passphrase must be 12 to 128 bytes')
    if create:
        check(password==getpass.getpass('Confirm passphrase: ').encode(),'confirmation')
        key=Ed25519PrivateKey.generate()
        with os.fdopen(os.open(path,os.O_CREAT|os.O_EXCL|os.O_WRONLY,0o600),'wb') as f:
            f.write(key.private_bytes(Encoding.PEM,PrivateFormat.PKCS8,BestAvailableEncryption(password)))
        return key
    key=load_pem_private_key(path.read_bytes(),password=password)
    check(isinstance(key,Ed25519PrivateKey),'identity')
    return key


def serve_seat(plan,key,path,tls,host,port,standby,allowed_clients,client_certs,
               peer_client_keys=(),freshness=None):
    check(standby or pub(key) in plan[4],'unregistered seat')
    service=Seat(path,key,plan)
    listener,ctx,stop=_listen(service,tls,host,port,client_certs)
    try:
        serve(listener,ctx,service.handle,stop,allowed_clients,
              lambda peer:service.transport_allowed(peer,allowed_clients),True,
              peer_client_keys,freshness)
    except KeyboardInterrupt:
        stop.set()
    finally:
        listener.close()


def _listen(service,tls,host,port,client_certs):
    stop=threading.Event()
    listener=socket.socket(socket.AF_INET6 if ':' in host else socket.AF_INET)
    trusted=[Path(cert) for cert in client_certs]
    check(type(client_certs) is list and all(cert.is_file() for cert in trusted),'client certificates')
    ctx=context(tls,True,trusted)
    listener.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1)
    listener.bind((host,port))
    listener.listen(8)
    print('WRP replica',listener.getsockname()[1],pub(service.key),flush=True)
    return listener,ctx,stop


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    sub=parser.add_subparsers(dest='action',required=True)
    k=sub.add_parser('identity')
    k.add_argument('key',type=Path)
    for name in ('inspect','serve','sign','sync','submit','repair','resume','reconcile','journal-status'):
        cmd=sub.add_parser(name)
        cmd.add_argument('plan',type=Path)
        if name=='inspect':
            continue
        cmd.add_argument('--pin',required=True)
        if name=='journal-status':
            cmd.add_argument('--journal',type=Path,required=True)
            continue
        if name in ('serve','sign'):
            cmd.add_argument('--key',type=Path,required=True)
        if name=='sign':
            cmd.add_argument('--request',type=Path,required=True)
            cmd.add_argument('--output',type=Path,required=True)
        else:
            cmd.add_argument('--tls',type=Path,required=True)
        if name=='serve':
            cmd.add_argument('--store',type=Path,required=True)
            cmd.add_argument('--standby',action='store_true',help='replicate as a prospective replacement seat, including WRP-MESH-2T')
            cmd.add_argument('--client-keys',type=Path,required=True,
                             help='independently verified JSON array of SHA-256 SPKI public-key pins')
            cmd.add_argument('--client-certs',type=Path,required=True,help='JSON array of explicitly trusted self-signed peer certificate paths')
            cmd.add_argument('--fresh-peers',type=Path,help='WRP-MESH-2T only. JSON rows [seat-id, host, port, server-SPKI-pin, server-cert-path, client-SPKI-pin] for active peers and explicitly pinned successors')
            cmd.add_argument('--bind',default='::1')
            cmd.add_argument('--port',type=int,default=0)
        if name in ('sync','submit','repair','resume','reconcile'):
            cmd.add_argument('--peers',type=Path,required=True,help='endpoint rows [host, port, SPKI SHA-256, self-signed certificate path]')
            cmd.add_argument('--page-size',type=int,default=1,help='1 for legacy peers, 2 to 64 for paged replication')
            storage=cmd.add_mutually_exclusive_group()
            storage.add_argument('--cache',type=Path,help='local verified history database, one writer per file')
            if name!='repair':
                storage.add_argument('--journal',type=Path,help='durable signed request and verified history, keep its sibling writer file')
        if name=='submit':
            cmd.add_argument('--packet',type=Path,required=True)
    a=parser.parse_args()
    if a.action=='identity':
        print(pub(keyfile(a.key,True)))
        return
    plan=json.loads(a.plan.read_bytes())
    genesis(plan)
    if a.action=='inspect':
        print(root(plan))
        return
    check(root(plan)==a.pin,'untrusted configuration')
    if a.action=='serve':
        if plan[0]==TRANSPORT_PROFILE:
            check(a.fresh_peers is not None,'WRP-MESH-2T requires --fresh-peers')
        allowed=client_key_pins(json.loads(a.client_keys.read_bytes()))
        key=keyfile(a.key)
        if plan[0]==TRANSPORT_PROFILE:
            rows=json.loads(a.fresh_peers.read_bytes())
            check(type(rows) is list and 2<=len(rows)<=4,'two to four freshness peers required')
            fresh=[]
            for row in rows:
                check(type(row) is list and len(row)==6,'fresh peer row')
                seat_id,host,port,pin,cert,client_pin=row
                cert_path=(a.fresh_peers.parent / Path(cert)).resolve()
                check(type(seat_id) is str and type(host) is str and type(port) is int and
                      0<port<65536 and type(pin) is str and type(client_pin) is str and
                      cert_path.is_file(),'fresh peer endpoint and certificates')
                fresh.append((seat_id,host,port,pin,cert_path,client_pin))
            ids={row[0] for row in fresh}
            check(len(ids)==len(fresh) and pub(key) not in ids and
                  set(plan[4]).issubset(ids|{pub(key)}) and
                  (a.standby or pub(key) in plan[4]),'fresh peer trust roster mismatch')
            peer_client_keys=[row[5] for row in fresh]
            client_key_pins(peer_client_keys)
            check(len(set(peer_client_keys))==len(peer_client_keys),'distinct replica client certificates required')
            service=Seat(a.store,key,plan)
            client_certs=[a.client_certs.parent / Path(cert) for cert in json.loads(a.client_certs.read_bytes())]
            listener,server_ctx,stop=_listen(service,a.tls,a.bind,a.port,client_certs)
            links=[]
            try:
                outbound=context(a.tls,False,[row[4] for row in fresh])
                links=[(seat_id,HealthPeer(outbound,(host,port),pin))
                       for seat_id,host,port,pin,cert_path,client_pin in fresh]
                freshness=QuorumFreshness(service,links,set(plan[4])|ids|{pub(key)})
                serve(listener,server_ctx,service.handle,stop,allowed,
                      lambda peer:service.transport_allowed(peer,allowed),True,
                      peer_client_keys,freshness)
            except KeyboardInterrupt:
                stop.set()
            finally:
                listener.close()
            return
        serve_seat(plan,key,a.store,a.tls,a.bind,a.port,a.standby,allowed,
                   [a.client_certs.parent / Path(cert) for cert in json.loads(a.client_certs.read_bytes())])
        return
    if a.action=='sign':
        data=json.loads(a.request.read_bytes())
        record=intent(plan,keyfile(a.key),**data)
        with a.output.open('xb') as f:
            f.write(wire(record))
        return
    if a.action=='journal-status':
        print(json.dumps(JournalClient(plan,a.journal).status()))
        return
    if a.action in ('resume','reconcile'):
        check(a.journal is not None,a.action+' requires --journal')
    if getattr(a,'journal',None) is not None:
        journal_command(a,plan)
        return
    addresses=json.loads(a.peers.read_bytes())
    check(isinstance(addresses,list) and 1<=len(addresses)<=4,'endpoints')
    client=(CachedClient(plan,a.cache,page_size=a.page_size) if a.cache else
            Client(plan,page_size=a.page_size))
    with ExitStack() as stack:
        if a.cache:
            stack.callback(client.flush)
        peers=[]
        heads=[]
        ctx=context(a.tls,False,[Path(endpoint[3]) for endpoint in addresses if type(endpoint) is list and len(endpoint)==4])
        for endpoint in addresses:
            check(type(endpoint) is list and len(endpoint)==4,'endpoint pin and explicit certificate required')
            host,port,pin,cert_path=endpoint
            try:
                link=Link(ctx,(host,port),pin)
                stack.callback(link.close)
                head=link('head',None)
            except ssl.SSLError:
                raise
            except OSError:
                print('replica unavailable',file=sys.stderr)
                continue
            peers.append(link)
            heads.append(head)
        check(peers,'unreachable')
        check(len(set(h[0] for h in heads))==len(peers),'duplicate peer')
        client.follow(peers[max(range(len(peers)),key=lambda i:heads[i][1])])
        seats=[h[0] for h in heads]
        active=set(seats).intersection(client.state['members'])
        if a.action!='sync':
            check(len(active)>=2,'no quorum')
        if a.action=='submit':
            for link in peers:
                client.catch_up(link)
            packet=json.loads(a.packet.read_bytes())
            decision=client.submit(packet,[link for seat,link in zip(seats,peers)
                                           if seat in active or packet[0][6]=='rotate'])
            print(wire(decision).decode())
        else:
            if a.action=='repair':
                client.recover(peers)
            print(json.dumps(dict(height=client.state['height'],digest=root(client.state),
                                  seats=seats,epoch=client.state['epoch'],
                                  quorum=len(set(seats).intersection(client.state['members']))>=2)))


def journal_command(a,plan):
    """Durable resume deliberately avoids head-first discovery."""
    rows=json.loads(a.peers.read_bytes())
    check(type(rows) is list and 2<=len(rows)<=4,'journal endpoints')
    for row in rows:
        check(type(row) is list and len(row)==5 and type(row[0]) is str and
              type(row[1]) is str and type(row[2]) is int and 0<row[2]<65536 and
              type(row[3]) is str and type(row[4]) is str,'journal endpoint row')
    check(len({row[0] for row in rows})==len(rows),'duplicate journal endpoint')
    client=JournalClient(plan,a.journal,page_size=a.page_size)
    with ExitStack() as stack:
        ctx=context(a.tls,False,[(a.peers.parent/Path(row[4])).resolve() for row in rows])
        peers=[]
        for seat,host,port,pin,cert in rows:
            try:
                link=Link(ctx,(host,port),pin)
            except ssl.SSLError:
                raise
            except OSError:
                print('replica unavailable',file=sys.stderr)
                continue
            stack.callback(link.close)
            peers.append((seat,link))
        minimum=1 if a.action=='reconcile' else 2
        check(len(peers)>=minimum,'insufficient reachable journal peers')
        if a.action=='sync':
            heads=[]
            for seat,peer in peers:
                head=peer('head',None)
                check(type(head) is list and len(head)==4 and head[0]==seat and
                      type(head[1]) is int and head[1]>=0,'journal sync identity')
                heads.append(head)
            client.follow(peers[max(range(len(peers)),key=lambda i:heads[i][1])][1])
            for _,peer in peers: client.catch_up(peer)
            print(json.dumps(client.status()))
        elif a.action=='reconcile':
            # A single installed record still carries independently checked
            # majority proof. Try each configured authenticated source.
            for seat,peer in peers:
                try:
                    decision=client.reconcile(seat,peer)
                except (OSError,ValueError):
                    print('recovery source unavailable or incompatible',file=sys.stderr)
                    continue
                print(wire(decision).decode())
                print(json.dumps(client.status()),file=sys.stderr)
                break
            else:
                raise ValueError('no verified recovery history')
        elif a.action=='resume':
            print(wire(client.resume(peers)).decode())
            print(json.dumps(client.status()),file=sys.stderr)
        else:
            packet=json.loads(a.packet.read_bytes())
            print(wire(client.submit(packet,peers)).decode())
            print(json.dumps(client.status()),file=sys.stderr)


if __name__=='__main__':
    main()
