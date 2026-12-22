"""WRP-MESH-2T quorum freshness and peer-health authorization checks."""
from contextlib import ExitStack
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import Event,Thread
import hashlib,socket,sys
sys.path.insert(0,str(Path(__file__).resolve().parents[2]))
from wrp_runtime.mesh import root
from wrp_runtime.mesh_transport import QuorumFreshness,serve,context,Link,identity_pin
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from check_orbit_peer import credentials


class Seat:
    def __init__(self,seat_id,height,digest,epoch=0,pending=None,members=None):
        self.id=seat_id;self.row=[seat_id,height,digest,epoch,pending]
        self.active=tuple(members or ('a','b','c'))
    def members(self): return self.active
    def prospective_members(self,packet): return tuple(packet[0][7][0])
    def handle(self,op,data):
        assert op=='health' and data is None
        return self.row


def digest(label):
    return hashlib.sha256(label.encode()).hexdigest()

def gate(local,others):
    peers=[(seat.id,seat.handle) for seat in others]
    return QuorumFreshness(local,peers,set([local.id,*[seat.id for seat in others],*local.active]))

def accepted(check,op='get',data=None):
    assert check(op,data,'client-pin') is True
def refused(check,op='get',data=None):
    assert check(op,data,'client-pin') is False

def test_freshness():
    a,b,c=[Seat(x,8,digest('eight')) for x in 'abc']
    accepted(gate(a,[b,c]))
    # A lagged local replica rejects all application operations when the other
    # two have advanced, including traffic from a credential revoked there.
    b.row[1]=c.row[1]=9;b.row[2]=c.row[2]=digest('nine')
    refused(gate(a,[b,c]))
    # A majority may continue when the third participant is unavailable.
    refused(gate(a,[b,Seat('c',8,digest('eight'))]))
    a.row[1]=9;a.row[2]=digest('nine')
    accepted(gate(a,[b,Seat('c',8,digest('eight'))]))
    # Equal-height divergent tips and epoch splits fail closed.
    b.row[2]=digest('fork-b');c=Seat('c',9,digest('fork-c'));refused(gate(a,[b,c]))
    b.row=[b.id,9,digest('nine'),1,None];c=Seat('c',9,digest('nine'),2);refused(gate(a,[b,c]))
    # Stale transport ballots permit only a vote for the matching ballot hash.
    packet=['proposal',1,{'k':'transport'}]
    ballot=['transport',root(packet)]
    a=Seat('a',9,digest('nine'),0,ballot);b=Seat('b',9,digest('nine'),0,ballot);c=Seat('c',8,digest('eight'))
    check=gate(a,[b,c])
    refused(check,'get',None)
    refused(check,'vote',['different'])
    accepted(check,'vote',packet)
    # Install is independently certificate-checked in Seat and must complete
    # convergence even while freshness observations are split.
    refused(check,'get',None)
    accepted(check,'install',[])
    # Once the laggard catches up, reads and votes recover.
    c.row=[c.id,9,digest('nine'),0,ballot]
    accepted(gate(a,[b,c]),'vote',packet)
    # Old pending ballots below the certified majority tip cannot permanently
    # fence a quorum that has already installed that transport operation.
    a=Seat('a',10,digest('ten'));b=Seat('b',10,digest('ten'))
    c=Seat('c',9,digest('nine'),0,ballot)
    accepted(gate(a,[b,c]))
    # Two current transport ballots must agree on the vote they permit.
    a.row[4]=ballot;b.row[4]=['transport',digest('different')]
    refused(gate(a,[b,c]),'vote',packet)
    # Missing, malformed and wrong-identity peer responses cannot supply a
    # missing second matching observation. One available matching peer suffices.
    a.row[4]=b.row[4]=None
    def offline(op,data): raise OSError('offline')
    accepted(QuorumFreshness(a,[(b.id,b.handle),('c',offline)],['a','b','c']))
    refused(QuorumFreshness(a,[('b',offline),('c',offline)],['a','b','c']))
    b.row[2]=digest('other')
    bad=Seat('x',10,digest('ten'))
    refused(QuorumFreshness(a,[(b.id,b.handle),('c',bad.handle)],['a','b','c']))
    malformed=Seat('c',10,'not-a-digest')
    refused(QuorumFreshness(a,[(b.id,b.handle),('c',malformed.handle)],['a','b','c']))
    for ids in (['b','b'],['a','c']):
        try: QuorumFreshness(a,[(ids[0],b.handle),(ids[1],c.handle)],['a','b','c'])
        except ValueError: pass
        else: raise AssertionError('duplicate or local peer accepted')
    print('PASS current majority, lagging-seat denial, offline peer, divergent tip/epoch, pending transport vote fence, install convergence, catch-up recovery, malformed/wrong peer fail-closed')


def test_dynamic_membership():
    a,b,c,d=[Seat(x,4,digest('four')) for x in 'abcd']
    a.active=b.active=c.active=('a','b','c')
    d.active=('a','b','c')
    # Each old seat has a pin for a prospective replacement in addition to
    # its active peers. Only active members are queried for ordinary service.
    gate_a=QuorumFreshness(a,[(b.id,b.handle),(c.id,c.handle),(d.id,d.handle)],'abcd')
    accepted(gate_a)
    packet=[['plan','scope','owner','device',0,'01'*16,'rotate',[['a','b','d']]],'signature']
    class DynamicSeat(Seat):
        def prospective_members(self,packet): return tuple(packet[0][7][0])
    dlocal=DynamicSeat('d',4,digest('four'),members=('a','b','c'))
    standby=QuorumFreshness(dlocal,[(a.id,a.handle),(b.id,b.handle),(c.id,c.handle)],'abcd')
    refused(standby,'get')
    accepted(standby,'vote',packet)
    refused(standby,'vote',['wrong'])
    # Install is the only transition path. After all successor members install
    # the certificate, active health queries switch to the new roster.
    for seat in (a,b,dlocal): seat.row=[seat.id,5,digest('five'),1,None]
    for seat in (a,b,dlocal): seat.active=('a','b','d')
    accepted(QuorumFreshness(a,[(b.id,b.handle),(c.id,c.handle),(d.id,d.handle)],'abcd'))
    accepted(QuorumFreshness(dlocal,[(a.id,a.handle),(b.id,b.handle),(c.id,c.handle)],'abcd'))
    retired=DynamicSeat('c',5,digest('five'),epoch=1,members=('a','b','d'))
    refused(QuorumFreshness(retired,[(a.id,a.handle),(b.id,b.handle),(dlocal.id,dlocal.handle)],'abcd'))
    # A still-old member cannot serve when its configured successor lacks the
    # decision. The install route remains available for convergence.
    c.active=('a','b','c'); c.row=[c.id,4,digest('four'),0,None]
    old=DynamicSeat('c',4,digest('four'),members=('a','b','c'))
    oldgate=QuorumFreshness(old,[(a.id,a.handle),(b.id,b.handle),(dlocal.id,dlocal.handle)],'abcd')
    refused(oldgate,'get')
    accepted(oldgate,'install',[])
    print('PASS dynamic 2T health roster follows installed membership, successor vote requires old-member majority, retired seat denied, install convergence retained')


def test_peer_health_tls(folder):
    creds=folder/'tls';creds.mkdir()
    credentials(creds,protocol='wrp-mesh/1',keep_server_key=True,keep_client_key=True,keep_guest_key=True,self_signed=True)
    reader=identity_pin(creds/'reader.test.pem');guest=identity_pin(creds/'guest.test.pem')
    listener=socket.socket();listener.bind(('127.0.0.1',0));listener.listen(8)
    stop=Event();calls=[]
    def handler(op,data):
        calls.append(op)
        return ['peer-seat',1,digest('one'),0,None] if op=='health' else 'unexpected'
    thread=Thread(target=serve,args=(listener,context(creds,True,[creds/'reader.test.pem',creds/'guest.test.pem']),handler,stop,[reader],lambda pin:pin==reader,False,[guest]))
    thread.start()
    with ExitStack() as stack:
        def shutdown():
            stop.set();thread.join(3);listener.close()
        stack.callback(shutdown)
        link=Link(context(creds,False,[creds/'writer.test.pem'],'guest.test'),('127.0.0.1',listener.getsockname()[1]),identity_pin(creds/'writer.test.pem'))
        stack.callback(link.close)
        assert link('health',None)[0]=='peer-seat'
        try:
            link('head',None)
        except (ValueError,ConnectionError,OSError):
            pass
        else:
            raise AssertionError('peer identity obtained application access')
        # Fill every application lane with long-lived authenticated clients.
        # The reserved peer-health lane must still admit a fresh observation.
        applications=[]
        for _ in range(8):
            app=Link(context(creds,False,[creds/'writer.test.pem']),
                     ('127.0.0.1',listener.getsockname()[1]),identity_pin(creds/'writer.test.pem'))
            applications.append(app)
            stack.callback(app.close)
            assert app('head',None)=='unexpected'
        for _ in range(3):
            excess=Link(context(creds,False,[creds/'writer.test.pem']),
                        ('127.0.0.1',listener.getsockname()[1]),identity_pin(creds/'writer.test.pem'))
            stack.callback(excess.close)
            try: excess('head',None)
            except (ValueError,ConnectionError,OSError): pass
            else: raise AssertionError('application capacity exceeded')
            excess.close()
        health=Link(context(creds,False,[creds/'writer.test.pem'],'guest.test'),
                    ('127.0.0.1',listener.getsockname()[1]),identity_pin(creds/'writer.test.pem'))
        applications.append(health)
        stack.callback(health.close)
        assert health('health',None)[0]=='peer-seat'
        for app in applications: app.close()
        assert calls.count('health')==2 and calls.count('head')==8
    print('PASS separately pinned replica health has reserved capacity and remains health-only over mTLS')

if __name__=='__main__':
    with TemporaryDirectory() as tmp:
        test_freshness();test_dynamic_membership();test_peer_health_tls(Path(tmp))
