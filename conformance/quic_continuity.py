"""Opt-in aioquic transport. Authenticated server and signed C2 request."""
import asyncio
from pathlib import Path
from tempfile import TemporaryDirectory
from aioquic.asyncio import connect,serve as listen
from aioquic.quic.configuration import QuicConfiguration
from check_archive_sync import exercise,origin
from continuity_wire import ALPN,exchange,query,serve


async def transfer(folder,svc,key,identity,cmd):
    server = QuicConfiguration(is_client=False,alpn_protocols=[ALPN])
    server.load_cert_chain(str(folder/'writer.test.pem'),str(folder/'writer.test.key'))
    client = QuicConfiguration(is_client=True,alpn_protocols=[ALPN],server_name='writer.test')
    client.load_verify_locations(cafile=str(folder/'ca.pem'))
    tasks = set()

    async def stream(reader,writer):
        try:
            if await asyncio.wait_for(reader.readexactly(2),5)==b'C2':
                await serve(reader,writer,svc)
        finally:
            writer.close()

    def accept(reader,writer):
        task = asyncio.create_task(stream(reader,writer))
        tasks.add(task)
        task.add_done_callback(tasks.discard)

    listener = await listen('::1',0,configuration=server,stream_handler=accept)
    try:
        port = listener._transport.get_extra_info('sockname')[1]
        async with connect('::1',port,configuration=client) as connection:
            reader,writer = await connection.create_stream()
            writer.write(b'C2')
            return await exchange(reader,writer,lambda n,c:query(key,n,origin,identity,c),cmd)
    finally:
        listener.close()
        if tasks:
            await asyncio.gather(*tasks)


if __name__=='__main__':
    if not __debug__:
        raise RuntimeError('requires assertions')
    with TemporaryDirectory() as tmp:
        asyncio.run(asyncio.wait_for(exercise(Path(tmp),transfer),45))
