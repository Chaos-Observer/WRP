"""Quorum-controlled transport identity enrollment and immediate revocation."""
from contextlib import ExitStack
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import Event,Thread
import sys,socket,json
sys.path.insert(0,str(Path(__file__).resolve().parents[2]))
from wrp_runtime.mesh import Seat,TRANSPORT_PROFILE,PROFILE,genesis,action,pub,Ed25519PrivateKey
from wrp_runtime.mesh_sdk import Client,intent
from wrp_runtime.mesh_transport import serve,context,Link,identity_pin
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from check_orbit_peer import credentials


def refused(call,*args):
    try:
        call(*args)
    except (ValueError,ConnectionError,OSError):
        return
    raise AssertionError('request unexpectedly authorized')


def test(folder):
    creds=folder/'tls';creds.mkdir()
    credentials(creds,protocol='wrp-mesh/1',keep_server_key=True,
                keep_client_key=True,keep_guest_key=True,self_signed=True)
    (creds/'ca.pem').unlink()
    owner,recovery,*members=[Ed25519PrivateKey.generate() for _ in range(5)]
    plan=[TRANSPORT_PROFILE,'Keys',pub(owner),pub(recovery),list(map(pub,members)),{}]
    seats=[Seat(folder/f'{i}.db',key,plan) for i,key in enumerate(members)]
    peers=[seat.handle for seat in seats]
    reader,guest=identity_pin(creds/'reader.test.pem'),identity_pin(creds/'guest.test.pem')
    listener=socket.socket();listener.bind(('127.0.0.1',0));listener.listen(8)
    stop=Event();server=seats[0]
    thread=Thread(target=serve,args=(listener,context(creds,True,[creds/'reader.test.pem',creds/'guest.test.pem']),
                                    server.handle,stop,[reader],lambda pin:server.transport_allowed(pin,[reader]),True))
    thread.start()
    with ExitStack() as stack:
        def shutdown():
            stop.set()
            thread.join(3)
            listener.close()
        stack.callback(shutdown)
        address=('127.0.0.1',listener.getsockname()[1])
        trusted=context(creds,False,[creds/'writer.test.pem'])
        authorized=Link(trusted,address,identity_pin(creds/'writer.test.pem'))
        stack.callback(authorized.close)
        assert authorized('head',None)[1]==0
        guest_link=Link(context(creds,False,[creds/'writer.test.pem'],'guest.test'),
                        address,identity_pin(creds/'writer.test.pem'))
        stack.callback(guest_link.close)
        refused(guest_link,'head',None)
        coordinator=Client(plan)
        packet=intent(plan,owner,'transport',[[guest]])
        coordinator.submit(packet,peers)
        assert server.transport_allowed(reader,[reader]) is False
        assert server.transport_allowed(guest,[reader]) is True
        refused(authorized,'head',None)
        refused(guest_link,'head',None)
        guest_link=Link(context(creds,False,[creds/'writer.test.pem'],'guest.test'),
                        address,identity_pin(creds/'writer.test.pem'))
        stack.callback(guest_link.close)
        assert guest_link('head',None)[1]==1
        revoke=intent(plan,owner,'transport',[[]])
        coordinator.submit(revoke,peers)
        assert not server.transport_allowed(reader,[reader]) and not server.transport_allowed(guest,[reader])
        refused(guest_link,'head',None)
        restarted=Seat(server.path,members[0],plan)
        assert not restarted.transport_allowed(reader,[reader])
        legacy=[PROFILE,'Legacy',pub(owner),pub(recovery),list(map(pub,members)),{}]
        try:
            action(legacy,genesis(legacy),intent(legacy,owner,'transport',[[reader]]))
        except ValueError:
            pass
        else:
            raise AssertionError('old profile accepted transport mutation')
    print('PASS quorum enrollment, active-session revocation, empty-list no-fallback, restart persistence, old-profile refusal, self-signed TLS without CA')


if __name__=='__main__':
    if not __debug__:
        raise RuntimeError('requires assertions')
    with TemporaryDirectory() as tmp:
        test(Path(tmp))
