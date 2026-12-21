"""Opt-in IPv6 QUIC trial with a pre-authorized command signer."""
from check_mesh import *
import asyncio
from aioquic.asyncio import connect,serve as listen
from aioquic.quic.configuration import QuicConfiguration
from wrp_runtime.mesh import wire,verify,sign
from secrets import token_hex
ALPN='wrp-mesh-quic/1'


async def read(reader):
    n=int.from_bytes(await reader.readexactly(4),'big')
    if not 0<n<=131072:
        raise ValueError('size')
    b=await reader.readexactly(n)
    value=json.loads(b)
    if b!=wire(value):
        raise ValueError('encoding')
    return value


def send(writer,data):
    b=wire(data)
    writer.write(len(b).to_bytes(4,'big')+b)
    writer.write_eof()


async def exercise(tmp):
    keys=[key() for _ in range(5)]
    plan=[PROFILE,'Quic',pub(keys[0]),pub(keys[1]),list(map(pub,keys[2:])),{}]
    nodes=[Seat(tmp/(str(i)+'.db'),k,plan) for i,k in enumerate(keys[2:])]
    request=intent(plan,keys[0],'move',[5,10,15])
    credentials(tmp,protocol=ALPN,keep_server_key=True)
    server=QuicConfiguration(is_client=False,alpn_protocols=[ALPN])
    server.load_cert_chain(str(tmp/'writer.test.pem'),str(tmp/'writer.test.key'))
    client=QuicConfiguration(is_client=True,alpn_protocols=[ALPN],server_name='writer.test')
    client.load_verify_locations(cafile=str(tmp/'ca.pem'))
    tasks=set()
    async def stream(reader,writer):
        if await asyncio.wait_for(reader.readexactly(1),4)!=b'M':
            writer.close()
            return
        nonce=token_hex(16)
        writer.write(bytes.fromhex(nonce))
        try:
            record=await asyncio.wait_for(read(reader),4)
            tag,challenge,op,data=verify(plan[2],record)
            if tag!=ALPN or challenge!=nonce or op not in ('vote','install','head'):
                raise ValueError('challenge')
            send(writer,[True,nodes[2].handle(op,data)])
        except (ValueError,TypeError,EOFError,TimeoutError):
            send(writer,[False,None])
        finally:
            writer.close()
    def accept(reader,writer):
        task=asyncio.create_task(stream(reader,writer))
        tasks.add(task)
        task.add_done_callback(tasks.discard)
    listener=await listen('::1',0,configuration=server,stream_handler=accept)
    try:
        port=listener._transport.get_extra_info('sockname')[1]
        async def call(op,data,key,stale=False):
            async with connect('::1',port,configuration=client) as conn:
                reader,writer=await conn.create_stream()
                writer.write(b'M')
                nonce=(await reader.readexactly(16)).hex()
                send(writer,sign(key,[ALPN,'old' if stale else nonce,op,data]))
                return await read(reader)
        assert not (await call('head',None,keys[1]))[0]
        assert not (await call('vote',request,keys[0],True))[0]
        ok,(body,vote)=await call('vote',request,keys[0])
        assert ok
        head,local=nodes[0].handle('vote',request)
        assert head==body
        record=[request,[head,[local,vote]]]
        expected=nodes[0].handle('install',record)
        assert await call('install',record,keys[0])==[True,expected]
        assert (await call('head',None,keys[0]))[1][2]==expected
        print('PASS IPv6 QUIC, 5 new connections, signed challenge, remote vote and installation')
    finally:
        listener.close()
        if tasks:
            await asyncio.gather(*tasks)


if __name__=='__main__':
    if not __debug__:
        raise RuntimeError('requires assertions')
    with TemporaryDirectory() as folder:
        asyncio.run(asyncio.wait_for(exercise(Path(folder)),30))
