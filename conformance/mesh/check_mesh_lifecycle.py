"""Frame deadlines, broken-stream disposal, active TLS shutdown and journal retry."""
from contextlib import ExitStack
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import Event,Thread
from time import monotonic
from unittest.mock import patch
import socket,sys
ROOT=Path(__file__).resolve().parents[2]
sys.path.insert(0,str(ROOT))
from wrp_runtime import mesh_transport as transport
from wrp_runtime.mesh import Seat,pub,root,wire
from wrp_runtime.mesh_sdk import intent
from wrp_runtime.mesh_journal import JournalClient
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from check_mesh_journal import fixture
from check_orbit_peer import credentials


def raises(kind,call):
    try: call()
    except kind: return
    raise AssertionError('expected '+str(kind))


def frame(value):
    body=wire(value)
    return len(body).to_bytes(4,'big')+body


class ScriptedSocket:
    def __init__(self,pieces,timeout=None):
        self.pieces=list(pieces);self.timeout=timeout;self.now=0
    def gettimeout(self): return self.timeout
    def settimeout(self,value): self.timeout=value
    def recv(self,count):
        if not self.pieces: return b''
        delay,data=self.pieces.pop(0)
        assert len(data)<=count
        if self.timeout is not None and delay>self.timeout:
            self.now+=self.timeout
            raise TimeoutError('scripted read timeout')
        self.now+=delay
        return data


def deadlines():
    payload=wire(['head',None]);header=len(payload).to_bytes(4,'big')
    cases=[[(.2,header[:1]),(.2,header[1:2]),(.2,header[2:3]),(.2,header[3:]),(.3,payload)],
           [(.4,header),(.4,payload[:2]),(.4,payload[2:])]]
    for pieces in cases:
        sock=ScriptedSocket(pieces)
        with patch.object(transport,'monotonic',lambda:sock.now):
            raises(TimeoutError,lambda:transport.receive(sock,timeout=1))
        assert sock.now==1 and sock.gettimeout() is None
    sock=ScriptedSocket([(.1,header[:2]),(.1,header[2:]),(.1,payload)],timeout=5)
    with patch.object(transport,'monotonic',lambda:sock.now):
        assert transport.receive(sock,timeout=1)==['head',None]
    assert sock.gettimeout()==5
    for bad in (0,-1,True,float('inf'),float('nan')):
        raises(ValueError,lambda:transport.receive(ScriptedSocket([]),timeout=bad))
    for raw in (b'\x00\x00\x00\x00',(transport.LIMIT+1).to_bytes(4,'big'),frame('valid')[:-1]):
        sock=ScriptedSocket([(0,raw[:4])]+([(0,raw[4:])] if len(raw)>4 else []))
        raises((ValueError,EOFError),lambda:transport.receive(sock))
    raw=b'[ "head",null]'
    sock=ScriptedSocket([(0,len(raw).to_bytes(4,'big')),(0,raw)])
    raises(ValueError,lambda:transport.receive(sock))
    print('PASS shared absolute header/body deadline, finite positive validation, timeout restoration, fragmented valid frame, EOF, oversize and noncanonical refusal')


class Service:
    def __init__(self,tls,handler,*,frame_timeout=20):
        self.tls=tls;self.handler=handler;self.stop=Event();self.errors=[]
        self.listener=socket.socket(socket.AF_INET6)
        self.listener.bind(('::1',0));self.listener.listen(16)
        self.address=('::1',self.listener.getsockname()[1])
        server=transport.context(tls,True,[tls/'reader.test.pem'])
        self.handshake=Event()
        owner=self
        class ObservedContext:
            def wrap_socket(self,*args,**kwargs):
                sock=server.wrap_socket(*args,**kwargs)
                owner.handshake.set()
                return sock
        self.server=ObservedContext()
        self.client=transport.context(tls,False,[tls/'writer.test.pem'])
        self.pin=transport.identity_pin(tls/'writer.test.pem')
        def run():
            try:
                transport.serve(self.listener,self.server,self.handler,self.stop,
                                [transport.identity_pin(tls/'reader.test.pem')],frame_timeout=frame_timeout)
            except BaseException as exc: self.errors.append(exc)
        self.thread=Thread(target=run)
        self.thread.start()
    def link(self): return transport.Link(self.client,self.address,self.pin,timeout=2)
    def finish(self):
        self.stop.set();self.thread.join(4)
        self.listener.close()
        assert not self.thread.is_alive(),'service failed to stop'
        assert not self.errors,self.errors


def shutdown(tls):
    for listener_close in (False,True):
        calls=[]
        service=Service(tls,lambda op,data:calls.append(op) or 'ok')
        with ExitStack() as stack:
            stack.callback(service.finish)
            # Eight application sessions, including active and unclassified TLS,
            # plus a raw socket waiting inside the TLS handshake.
            for _ in range(6):
                link=service.link();stack.callback(link.close)
                assert link('head',None)=='ok'
            idle=service.link();stack.callback(idle.close)
            partial=service.link();stack.callback(partial.close)
            partial.sock.sendall(b'\x00\x00')
            service.handshake.clear()
            raw=socket.create_connection(service.address,timeout=2);stack.callback(raw.close)
            assert service.handshake.wait(2),'raw connection was never accepted'
            began=monotonic()
            if listener_close: service.listener.close()
            else: service.stop.set()
            service.thread.join(3)
            assert not service.thread.is_alive(),'idle/TLS receive blocked shutdown'
            assert monotonic()-began<3
            assert calls==['head']*6 and service.stop.is_set()
    # An invalid first request never reaches the business handler.
    invalid_calls=[]
    service=Service(tls,lambda op,data:invalid_calls.append(op) or 'unexpected')
    try:
        for request in (['head'],[3,None],{'head':None}):
            link=service.link()
            try:
                transport.send(link.sock,request)
                raises((EOFError,OSError),lambda:transport.receive(link.sock,timeout=2))
            finally: link.close()
    finally: service.finish()
    assert not invalid_calls,invalid_calls
    print('PASS active, idle, mid-header and raw TLS-handshake sockets stop promptly on event or listener closure; malformed RPC never reaches handler')


def real_deadlines(tls):
    for kind in ('header','body'):
        calls=[]
        service=Service(tls,lambda op,data:calls.append(op) or 'ok',frame_timeout=.4)
        link=service.link()
        try:
            raw=frame(['head',None])
            if kind=='header':
                link.sock.sendall(raw[:1])
                Event().wait(.25)
                link.sock.sendall(raw[1:2])
            else:
                link.sock.sendall(raw[:5])
                Event().wait(.25)
                link.sock.sendall(raw[5:6])
            Event().wait(.25)
            raises((EOFError,OSError),lambda:transport.receive(link.sock,timeout=1))
            assert not calls
            # Releasing the incomplete connection leaves capacity for fresh
            # authenticated traffic. Complete frames continue to work.
            fresh=service.link()
            try: assert fresh('head',None)=='ok'
            finally: fresh.close()
        finally:
            link.close();service.finish()
    # Client response timeout also disposes the stream. It does not attempt to
    # resend the request after a handler has already started.
    entered=Event();release=Event();calls=[]
    def handler(op,data):
        calls.append(op);entered.set()
        release.wait(3)
        return 'ok'
    service=Service(tls,handler)
    link=transport.Link(service.client,service.address,service.pin,timeout=.2)
    try:
        raises(TimeoutError,lambda:link('head',None))
        assert entered.is_set() and link.closed
        raises(ConnectionError,lambda:link('head',None))
        assert calls==['head']
    finally:
        release.set();link.close();service.finish()
    print('PASS real TLS slow header/body cannot renew deadline, fresh clients regain capacity, client reply timeout invalidates stream without replay')


def client_protocol(tls):
    # A minimal authenticated responder lets us test invalid wire responses,
    # without adding an invalid-response option to the production server.
    for response in ([1,'wrong boolean'],[True],{'ok':True}):
        listener=socket.socket(socket.AF_INET6);listener.bind(('::1',0));listener.listen(1)
        ctx=transport.context(tls,True,[tls/'reader.test.pem']);calls=[];errors=[]
        def responder():
            try:
                with listener.accept()[0] as raw:
                    raw.settimeout(2)
                    with ctx.wrap_socket(raw,server_side=True) as sock:
                        calls.append(transport.receive(sock))
                        transport.send(sock,response)
            except BaseException as exc: errors.append(exc)
        worker=Thread(target=responder);worker.start()
        link=transport.Link(transport.context(tls,False,[tls/'writer.test.pem']),
                            ('::1',listener.getsockname()[1]),transport.identity_pin(tls/'writer.test.pem'),timeout=2)
        try:
            raises(ValueError,lambda:link('head',None))
            assert link.closed
            raises(ConnectionError,lambda:link('head',None))
        finally:
            link.close();worker.join(3);listener.close()
        assert not worker.is_alive() and not errors and calls==[['head',None]],errors
    calls=[]
    def handler(op,data):
        calls.append(op)
        if op=='refuse': raise ValueError('business refusal')
        return 'ok'
    service=Service(tls,handler)
    try:
        link=service.link()
        try:
            raises(ValueError,lambda:link('refuse',None))
            assert not link.closed and link('head',None)=='ok'
        finally: link.close()
    finally: service.finish()
    assert calls==['refuse','head']
    print('PASS malformed response closes client stream with no replay; valid business refusal leaves stream usable')


def journal_recovery(folder,tls):
    plan,keys,seats,peers=fixture(folder)
    installed=Event();release=Event();calls=[]
    def handler(op,data):
        result=seats[0].handle(op,data)
        if op=='install':
            calls.append(op);installed.set()
            assert release.wait(5),'test release missed'
        return result
    service=Service(tls,handler)
    link=service.link();outcome=[]
    packet=intent(plan,keys[0],'issue',['alloy',pub(keys[0])])
    journal=JournalClient(plan,folder/'journal.db')
    def vote_only(peer):
        def call(op,data):
            if op!='vote': raise OSError('delivery path unavailable')
            return peer(op,data)
        return call
    def submit():
        try: outcome.append(journal.submit(packet,[(peers[0][0],link)]+[(seat,vote_only(peer)) for seat,peer in peers[1:3]]))
        except BaseException as exc: outcome.append(exc)
    worker=Thread(target=submit);worker.start()
    try:
        assert installed.wait(4)
        # The operation is already durable. Stop closes its socket before the
        # handler is allowed to return, ensuring the reply cannot be delivered.
        service.stop.set()
        worker.join(3)
        assert not worker.is_alive() and len(outcome)==1 and type(outcome[0]) is list,outcome
        assert link.closed and calls==['install']
        assert journal.status()['phase']=='certified'
        raises(ConnectionError,lambda:link('head',None))
    finally:
        release.set();worker.join(3);service.finish();link.close()
    assert seats[0].handle('head',None)[1]==1
    seats[0]=Seat(seats[0].path,keys[2],plan)
    restarted=Service(tls,seats[0].handle)
    try:
        replacement=restarted.link()
        try:
            journal=JournalClient(plan,folder/'journal.db')
            target=[(seats[0].id,replacement),*peers[1:3]]
            assert journal.resume(target)==outcome[0]
            assert journal.status()['phase']=='installed'
            assert journal.submit(packet,target)==outcome[0]
            assert len(journal.state['assets'])==1 and journal.state['height']==1
            assert all(s.handle('head',None)[2]==root(journal.state) for s in seats[:3])
        finally: replacement.close()
    finally: restarted.finish()
    print('PASS real TLS stop after durable install loses reply, old client cannot replay, reopened journal and new authenticated link recover one asset and one decision')


if __name__=='__main__':
    if not __debug__: raise RuntimeError('requires assertions')
    deadlines()
    with TemporaryDirectory() as tmp:
        tmp=Path(tmp);tls=tmp/'tls';tls.mkdir()
        credentials(tls,protocol='wrp-mesh/1',keep_server_key=True,keep_client_key=True,self_signed=True)
        (tls/'ca.pem').unlink()
        shutdown(tls);real_deadlines(tls);client_protocol(tls);journal_recovery(tmp/'journal',tls)
