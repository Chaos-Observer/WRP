"""C2 lab. A single authenticated request per fresh server challenge."""
import asyncio
from secrets import token_bytes

from core_wire import cbor,decode
from identity_log import verify
from receipt_wire import verify_receipt
from witness_wire import array
from wrp.ordered import digest,number
from wrp.witness import require

ALPN = 'wrp-continuity-test/1'
PURPOSE = b'WRP-C2-READ\0'
LIMIT = 53248


def query(key,nonce,origin,actor,command):
    body = [1,nonce,origin,actor,command]
    return cbor([body,key.sign(PURPOSE+cbor(body))])


class Service:
    def __init__(self,store,verify_range,origin,floor,anchor,current,replicas):
        self.store,self.verify_range,self.origin = store,verify_range,origin
        self.floor,self.anchor,self.current,self.replicas = floor,anchor,current,replicas

    def respond(self,nonce,raw):
        require(digest(nonce) and type(raw) is bytes and len(raw)<=2048,'query')
        body,sig = array(decode(raw),2)
        version,challenge,origin,actor,command = array(body,5)
        require(type(version) is int and version==1 and nonce==challenge and origin==self.origin,
                'challenge')
        op,index = array(command,2)
        require(number(index) and index>0,'index')
        if op=='range':
            require(digest(actor) and actor in self.replicas(),'DENIED')
            verify(actor,PURPOSE,body,sig)
            require(index<=self.floor,'HISTORY_REQUIRED')
            first,cert,rows = self.store.fetch(index,self.verify_range)
            require(first==index and first+len(rows)-1<=self.floor,'range boundary')
            return [op,index,cert,b''.join(rows)]
        require(op=='proof','command')
        anchor,device,epoch,head = array(actor,4)
        require(anchor==self.anchor.head,'DENIED')
        state = self.current()
        require(state.principal==self.anchor.principal,'DENIED')
        state.require_device(device,epoch,head)
        verify(device,PURPOSE,body,sig)
        require(index<=self.floor,'HISTORY_REQUIRED')
        return [op,index,cbor(list(self.store.proof(index,self.verify_range)))]


async def send(writer,raw):
    require(0<len(raw)<=LIMIT,'frame size')
    writer.write(len(raw).to_bytes(4,'big')+raw)
    await writer.drain()


async def receive(reader,limit=LIMIT):
    size = int.from_bytes(await reader.readexactly(4),'big')
    require(0<size<=limit,'frame size')
    return await reader.readexactly(size)


async def serve(reader,writer,service):
    async def handle():
        nonce = token_bytes(32)
        await send(writer,nonce)
        raw = await receive(reader,2048)
        try:
            response = service.respond(nonce,raw)
        except ValueError:
            response = ['unavailable']
        await send(writer,cbor(response))
    try:
        await asyncio.wait_for(handle(),8)
    except (OSError,ValueError,EOFError,asyncio.TimeoutError):
        pass
    finally:
        writer.close()


async def exchange(reader,writer,make,command):
    try:
        nonce = await receive(reader,32)
        require(digest(nonce),'challenge')
        await send(writer,make(nonce,command))
        response = decode(await receive(reader))
        if response==['unavailable']:
            raise ValueError('unavailable')
        array(response,4 if command[0]=='range' else 3)
        require(response[:2]==command and number(response[1]),'response')
        return response[2:]
    finally:
        writer.close()
