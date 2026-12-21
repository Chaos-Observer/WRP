"""C2 recovery, migration and I1 revocation on IPv6."""
import asyncio,json
from pathlib import Path
from tempfile import TemporaryDirectory
from dataclasses import replace
from check_ordered import ORIGIN,PLAN,FIELDS,BINDING,verify_chain,consume,rejects
from check_control_capacity import key,seed,owner
from check_identity import Account,apply,event,public
from check_orbit_peer import credentials
from continuity_wire import ALPN,Service,query,exchange,serve
from peer_tls import authorize
from core_wire import cbor,decode
from receipt_wire import certificate,verify_receipt
from wrp.chunks import content_id
from wrp.continuity import Portfolio,Restore
from wrp.ordered import Stream
from wrp.receipts import ReceiptStore
from wrp.witness import require

spec = Path(__file__).resolve().parents[1]/'specs/v0.6'
segments = json.loads((spec/'ordered-1.json').read_text(encoding='utf8'))['segments']
samples = json.loads((spec/'receipts-1.json').read_text(encoding='utf8'))['samples']
origin = ORIGIN.config
recovery,device,second,replica = [key(seed(i)) for i in range(40,44)]
anchor = Account.anchor('wrp:principal:alice',PLAN[3],public(recovery))
pins = {}
cursor = ORIGIN
for seg in segments:
    cursor,root = verify_chain(FIELDS)(cursor,bytes.fromhex(seg['header']))
    pins[cursor.start] = cursor.config,root
    require(content_id(bytes.fromhex(seg['snapshot']))==root,'snapshot')
state = Stream.restore(bytes.fromhex(seg['snapshot']),BINDING,PLAN[4])


def verify(cert):
    return certificate(cert,FIELDS,pins.get)


def validate(account,group,seq,request,proof):
    require(account==anchor.head and group==origin,'untrusted stream')
    return verify_receipt(proof,PLAN,FIELDS,pins.get,request,seq)


def source(folder):
    store = ReceiptStore(folder/'source.db',origin,create=True)
    snapshot = bytes.fromhex(segments[8]['snapshot'])
    for s in (samples[0],samples[-1]):
        cert = decode(bytes.fromhex(s['receipt']))[0]
        first,last,_ = verify(cert)
        store.append(cert,snapshot[116+49*(first-1):116+49*last],verify)
    return store


def restore(folder,create=False):
    return Restore(ReceiptStore(folder/'stage.db',origin,create=create),verify,state)


def entry(seq,proof):
    return [origin,seq,consume(((seq-1)//16)*16+1,16),proof]


def actor(account,key):
    return [anchor.head,public(key),account.epoch,account.head]


async def exercise(folder,quic=None):
    account = apply(anchor,event(anchor,owner,'add',device))
    who = public(replica)
    allowed = {who}
    svc = Service(source(folder),verify,origin,state.floor,anchor,lambda:account,lambda:allowed)
    (server,pin),(client,client_pin),_ = credentials(folder,protocol=ALPN,keep_server_key=bool(quic))

    async def handle(r,w):
        authorize(w,client_pin,ALPN)
        await serve(r,w,svc)

    async with await asyncio.start_server(handle,'::1',0,ssl=server) as listener:
        port = listener.sockets[0].getsockname()[1]
        async def call(key,identity,cmd):
            r,w = await asyncio.open_connection('::1',port,ssl=client,server_hostname='writer.test')
            authorize(w,pin,ALPN)
            return await exchange(r,w,lambda n,c:query(key,n,origin,identity,c),cmd)

        async def denied(key,identity,cmd):
            try:
                await call(key,identity,cmd)
            except ValueError as exc:
                assert str(exc)=='unavailable'
            else:
                raise AssertionError('access granted')

        old = actor(account,device)
        replay = query(device,seed(60),origin,old,['proof',1])
        rejects('challenge',svc.respond,seed(61),replay)
        await denied(device,old,['range',1])
        await denied(replica,who,['proof',1])
        await denied(device,old,['proof',1009])
        stage = restore(folder,True)
        cert,payload = await call(replica,who,['range',1])
        assert stage.accept(1,cert,payload)
        assert not stage.accept(1,cert,payload)
        rejects('HISTORY_REQUIRED',stage.finish,state)
        stage = restore(folder)
        assert stage.missing()==258
        allowed.clear()
        await denied(replica,who,['range',258])
        allowed.add(who)
        if quic:
            cert,payload = await quic(folder,svc,replica,who,['range',258])
        else:
            cert,payload = await call(replica,who,['range',258])
        rejects('range digest',stage.accept,258,cert,payload[:-1]+bytes([payload[-1]^1]))
        rejects('range boundary',stage.accept,1,cert,payload)
        assert stage.missing()==258 and stage.accept(258,cert,payload)
        assert stage.missing() is None
        rejects('checkpoint changed',stage.finish,replace(state,last=1026))
        wrong = Restore(stage.store,verify,replace(state,prefix=seed(88)))
        rejects('closed history',wrong.finish,wrong.expected)
        svc.store = restore(folder).finish(state)
        saved = Portfolio(folder/'first.db',anchor.head,validate,create=True)
        entries = []
        for s in samples:
            index = s['seq']
            proof, = await call(device,old,['proof',index])
            assert proof.hex()==s['receipt']
            entries.append(entry(index,proof))
        assert saved.merge(entries)==6
        account = apply(account,event(account,owner,'remove',device))
        await denied(device,old,['proof',1])
        await denied(device,actor(account,device),['proof',1])
        account = apply(account,event(account,owner,'add',second))
        new = actor(account,second)
        assert await call(second,new,['proof',64])==[entries[1][3]]
        await denied(device,new,['proof',64])
        migrated = Portfolio(folder/'new.db',anchor.head,validate,create=True)
        rows = [saved.get(origin,row[1])[1] for row in entries]
        rejects('untrusted stream',migrated.merge,[rows[0],[seed(19),*rows[1][1:]]])
        rejects('HISTORY_REQUIRED',migrated.get,origin,1)
        assert migrated.merge(rows)==6 and migrated.merge(rows)==0
        rejects('account',Portfolio,folder/'new.db',seed(0),validate)
        account = apply(account,event(account,recovery,'recover',key(seed(44))))
        await denied(second,new,['proof',64])
        await denied(second,actor(account,second),['proof',64])
        cold = Portfolio(folder/'new.db',anchor.head,validate)
        assert [cold.get(origin,s['seq'])[0] for s in samples]==[s['status'] for s in samples]
        assert state.balance==991
    print('PASS: C2 IPv6 TLS 1.3', '+ QUIC' if quic else '',
          '1008 rows, resume at 258, 6 migrated receipts, role checks, removal and account recovery')


if __name__=='__main__':
    if not __debug__:
        raise RuntimeError('requires assertions')
    with TemporaryDirectory() as tmp:
        asyncio.run(asyncio.wait_for(exercise(Path(tmp)),45))
