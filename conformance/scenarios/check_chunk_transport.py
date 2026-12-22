"""W3 pull/resume over IPv6 loopback mTLS. Test service, no public deployment."""
import asyncio
from contextlib import closing
import json
from pathlib import Path
from tempfile import TemporaryDirectory

import sys
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from check_orbit_peer import credentials
from core_wire import cbor, decode
from peer_tls import authorize, close
from chunk_wire import genesis, w3_verifier
from wrp.chunks import ChunkArchive, Manifest, BLOCK_SIZE
from wrp.witness import require

ALPN = 'wrp-w3-chunks-test/1'
MAX_FRAME = BLOCK_SIZE+64


async def send(writer,obj):
    raw = cbor(obj)
    require(0<len(raw)<=MAX_FRAME,'frame size')
    writer.write(len(raw).to_bytes(4,'big')+raw)
    await writer.drain()


async def receive(reader):
    length = int.from_bytes(await reader.readexactly(4),'big')
    require(0<length<=MAX_FRAME,'frame size')
    return decode(await reader.readexactly(length))


async def exercise(root):
    vector = json.loads((Path(__file__).resolve().parents[2]/'specs/v0.6/chunks-1.json').read_text(encoding='utf8'))
    fields = decode(bytes.fromhex(vector['group']))
    base = cursor = genesis(fields)
    verify = w3_verifier(fields)
    target = None
    for segment in vector['segments']:
        cursor,target = verify(cursor,bytes.fromhex(segment['header']))
    raw = bytes.fromhex(vector['segments'][-1]['snapshot'])
    item = Manifest.decode(bytes.fromhex(vector['segments'][-1]['manifest']))
    assert item.root==target and len(raw)>65536
    source = ChunkArchive(root/'source.db',base,create=True)
    assert source.stage(raw)==target
    destination = ChunkArchive(root/'destination.db',base,create=True)
    (server_tls,server_pin),(client_tls,client_pin),(guest_tls,_) = credentials(root,protocol=ALPN)
    requests,frames,errors,tasks = [],[],[],set()

    async def session(reader,writer):
        try:
            authorize(writer,client_pin,ALPN)
            for _ in range(130):
                command = await asyncio.wait_for(receive(reader),5)
                require(type(command) is list and len(command) in (2,3) and command[1]==target,'request scope')
                if command[0]=='manifest' and len(command)==2:
                    await send(writer,item.encode())
                    frames.append(len(cbor(item.encode())))
                elif command[0]=='block' and len(command)==3:
                    value = source.block(target,command[2])
                    requests.append(command[2])
                    frames.append(len(cbor(value)))
                    await send(writer,value)
                else:
                    raise ValueError('request type')
        except (ValueError,OSError,EOFError,asyncio.TimeoutError) as exc:
            errors.append(type(exc).__name__)
        finally:
            await close(writer)

    def accept(reader,writer):
        task = asyncio.create_task(session(reader,writer))
        tasks.add(task)
        task.add_done_callback(tasks.discard)

    async with await asyncio.start_server(accept,'::1',0,ssl=server_tls,ssl_handshake_timeout=5) as server:
        host,port,*_ = server.sockets[0].getsockname()
        assert host=='::1'
        async def connect(tls=client_tls,pin=server_pin):
            reader,writer = await asyncio.open_connection('::1',port,ssl=tls,
                                server_hostname='writer.test',ssl_handshake_timeout=5)
            try:
                authorize(writer,pin,ALPN)
                assert writer.get_extra_info('socket').family.name=='AF_INET6'
            except BaseException:
                await close(writer)
                raise
            return reader,writer

        async def refuse(command=None,tls=client_tls,prefix=None):
            reader,writer = await connect(tls)
            try:
                if prefix is not None:
                    writer.write(prefix)
                    await writer.drain()
                else:
                    await send(writer,command)
                try:
                    await asyncio.wait_for(receive(reader),3)
                except (OSError,EOFError):
                    pass
                else:
                    raise AssertionError('unsafe request accepted')
            finally:
                await close(writer)

        await refuse(['manifest',target],guest_tls)
        await refuse(['manifest',bytes(32)])
        await refuse(['block',target,True])
        await refuse(['block',target,128])
        await refuse(prefix=(MAX_FRAME+1).to_bytes(4,'big'))
        assert requests==[]
        try:
            await connect(pin='00'*32)
        except ValueError:
            pass
        else:
            raise AssertionError('unrecognized server accepted')

        async def pull(limit=None):
            reader,writer = await connect()
            try:
                await send(writer,['manifest',target])
                encoded = await receive(reader)
                assert Manifest.decode(encoded).root==target
                destination.begin(encoded)
                missing = destination.missing(target)
                for i in missing[:limit] if limit is not None else missing:
                    await send(writer,['block',target,i])
                    value = await receive(reader)
                    destination.put(target,i,value)
            finally:
                await close(writer)
        await pull(2)
        assert requests==[0,1]
        destination = ChunkArchive(root/'destination.db',base)
        assert destination.missing(target)==list(range(2,len(item.blocks)))
        await pull()
        assert requests==list(range(len(item.blocks)))
        assert destination.read(target)==raw
        await pull()
        assert requests==list(range(len(item.blocks)))
        # A declared body which disconnects early must never allocate storage.
        reader,writer = await connect()
        writer.write((128).to_bytes(4,'big')+b'x')
        await writer.drain()
        await close(writer)
    if tasks:
        await asyncio.wait_for(asyncio.gather(*list(tasks)),8)
    assert max(frames)<=MAX_FRAME and len(errors)>=5
    print(f'PASS: W3 IPv6 loopback TLS 1.3, {len(raw)} bytes, {len(requests)} block requests, '
          f'max frame {max(frames)}, reconnect requests missing blocks only')


if __name__=='__main__':
    import sys
    if sys.flags.optimize:
        raise RuntimeError('requires assertions')
    with TemporaryDirectory() as folder:
        asyncio.run(asyncio.wait_for(exercise(Path(folder)),25))
