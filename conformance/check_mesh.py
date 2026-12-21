"""Joint world exercise. Isolated application inputs are replayed on all seats."""
import sys,os,json,socket,threading,subprocess
from pathlib import Path
from tempfile import TemporaryDirectory
from contextlib import ExitStack
from cryptography.fernet import Fernet
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT))
from wrp_runtime.mesh import Seat,PROFILE,root,pub,inbox
from wrp_runtime.mesh_sdk import Client,intent,proposal,terrain,visible
from wrp_runtime.mesh_transport import context,serve,Link,identity_pin
from check_orbit_peer import credentials


def key():
    return Ed25519PrivateKey.generate()


def reject(fn,*args):
    try:
        fn(*args)
    except ValueError:
        return
    raise AssertionError('expected refusal')


def scenario(plan,peers,owner,recovery):
    c=Client(plan)
    who=pub(owner)
    guest,restore,agent=key(),key(),key()
    person=pub(guest)
    def run(k,verb,*args):
        return c.submit(intent(plan,k,verb,list(args)),peers)
    invitation=intent(plan,owner,'invite',[person,10])
    reject(c.submit,invitation,peers[:1])
    run_id=invitation[0][5]
    c.submit(invitation,peers)
    run(guest,'join',run_id,pub(restore))
    reject(run,guest,'join',run_id,pub(restore))
    run(owner,'follow',person)
    run(guest,'follow',who)
    cipher=Fernet(Fernet.generate_key())
    sealed=cipher.encrypt('launch'.encode()).decode()
    run(owner,'message',person,0,{person:[0,sealed]})
    pos,mail=inbox(c.state,person)
    assert cipher.decrypt(mail[0][-1].encode())==b'launch'
    assert inbox(c.state,person,pos)[1]==[]
    run(owner,'channel','dock',[who,person])
    run(owner,'message','dock',1,{person:[0,sealed]})
    run(owner,'channel','dock',[who])
    assert inbox(c.state,person,pos)[1]==[]
    reject(run,owner,'message','dock',1,{person:[0,sealed]})
    grant=intent(plan,owner,'grant',[pub(agent),2,'garden'])
    c.submit(grant,peers)
    task=grant[0][5]
    draft,cmd=proposal(plan,c.state,task,agent,lambda cell,n:'tree-'+str(n),'11'*16)
    first=c.submit(cmd,peers)
    assert first==c.submit(cmd,peers)
    assert c.state['tasks'][task][3]==1 and c.state['edits']['garden'][0]==root(draft)
    _,late=proposal(plan,c.state,task,agent,lambda *_:'late','12'*16)
    run(owner,'revoke',task)
    reject(c.submit,late,peers)
    run(owner,'move',0,0,0)
    run(guest,'move',10000,0,0)
    assert visible(c.state,[0,0,0],100)==[who]
    assert terrain('planet',16,0)==terrain('planet',8,0,1)
    replacement=key()
    c.submit(intent(plan,restore,'recover',[pub(replacement)],actor=person),peers)
    reject(run,guest,'move',1,2,3)
    c.submit(intent(plan,replacement,'move',[1,2,3],person,1),peers)
    assert len(visible(c.state,[0,0,0],100))==2
    assert not inbox(c.state,person)[1]
    # Member 3 misses a decision. A new coordinator picks it up from another seat.
    lost=intent(plan,owner,'issue',['stone',who])
    issue=c.submit(lost,peers[:2])
    spare=Client(plan)
    spare.follow(peers[1])
    spare.catch_up(peers[2])
    assert spare.lookup(lost)==issue and spare.state==c.state
    assert len(set(x('head',None)[2] for x in peers))==1
    return c,issue[0][7][1]


def local(tmp):
    owner,recovery=key(),key()
    voters=[key() for _ in range(4)]
    keys=list(map(pub,voters))
    plan=[PROFILE,'A',pub(owner),pub(recovery),keys[:3],{}]
    seats=[Seat(tmp/(str(i)+'.db'),k,plan) for i,k in enumerate(voters)]
    peers=[n.handle for n in seats]
    c,_=scenario(plan,peers[:3],owner,recovery)
    c.catch_up(peers[3])
    rotate=intent(plan,owner,'rotate',[keys[1:]])
    reject(c.submit,rotate,peers[:2])
    c.submit(rotate,peers)
    reject(peers[0],'vote',intent(plan,owner,'move',[3,2,1]))
    pending=intent(plan,owner,'move',[3,2,1])
    peers[1]('vote',pending)
    other=Seat(tmp/'1.db',voters[1],plan)
    assert other.handle('pending',None)==pending
    reject(other.handle,'vote',intent(plan,owner,'move',[8,8,8]))
    c.submit(pending,[other.handle,*peers[2:]])
    assert c.state['epoch']==1
    print('PASS joint config, retired seat, pending vote recovery, independent coordinator')
    return plan


def cross(tmp):
    owner,restore=key(),key()
    members={name:[key() for _ in range(3)] for name in 'AB'}
    plans={w:[PROFILE,w,pub(owner),pub(restore),list(map(pub,members[w])),
              {other:list(map(pub,members[other]))}] for w,other in [('A','B'),('B','A')]}
    clients={w:Client(plans[w]) for w in plans}
    peers={w:[Seat(tmp/(w+str(i)+'.db'),k,plans[w]).handle for i,k in enumerate(members[w])] for w in plans}
    def send(w,verb,*args):
        return clients[w].submit(intent(plans[w],owner,verb,list(args)),peers[w])
    asset=send('A','issue','alloy',pub(owner))[0][7][1]
    request=send('A','lock',asset,0,'B')
    reject(send,'B','receive',[request[0],request[1][:1]],'accept')
    reject(send,'B','receive',[request[0],request[1][:1]*2],'accept')
    receipt=send('B','receive',request,'accept')
    reject(send,'B','receive',request,'reject')
    assert clients['A'].state['assets'][asset][2]=='locked'
    send('A','finish',receipt)
    req=send('B','lock',asset,1,'A')
    send('B','finish',send('A','receive',req,'accept'))
    assert clients['A'].state['assets'][asset][1:]==[2,'active']
    reject(send,'B','receive',request,'accept')
    print('PASS dual domain quorum receipts, refusal of missing or duplicate seats, return and replay')


def ipv6(tmp):
    with ExitStack() as stack:
        _,client_pair,guest_pair=credentials(tmp,protocol='wrp-mesh/1',keep_server_key=True,
                                  keep_client_key=True,keep_guest_key=True,self_signed=True)
        (tmp/'ca.pem').unlink()
        voter,owner,restore=key(),key(),key()
        plan=[PROFILE,'Harbor',pub(owner),pub(restore),list(map(pub,[voter,key(),key()])),{}]
        seat=Seat(tmp/'ipv6.db',voter,plan)
        sock=stack.enter_context(socket.socket(socket.AF_INET6))
        sock.bind(('::1',0))
        sock.listen(2)
        stop=threading.Event()
        th=threading.Thread(target=serve,args=(sock,context(tmp,True,[tmp/'reader.test.pem']),seat.handle,stop,[identity_pin(tmp/'reader.test.pem')]))
        th.start()
        stack.callback(th.join)
        stack.callback(stop.set)
        link=Link(context(tmp,False,[tmp/'writer.test.pem']),('::1',sock.getsockname()[1]),identity_pin(tmp/'writer.test.pem'))
        stack.callback(link.close)
        assert link('head',None)[0]==pub(voter)
        try:
            Link(context(tmp,False,[tmp/'writer.test.pem']),('::1',sock.getsockname()[1]),'00'*32)
        except ValueError as exc:
            assert str(exc)=='untrusted server key identity'
        else:
            raise AssertionError('server certificate pin mismatch admitted')
        denied=Link(context(tmp,False,[tmp/'writer.test.pem'],'guest.test'),('::1',sock.getsockname()[1]),identity_pin(tmp/'writer.test.pem'))
        stack.callback(denied.close)
        try:
            denied('head',None)
        except (ConnectionError,OSError):
            pass
        else:
            raise AssertionError('trusted CA but unpinned guest admitted')
        print('PASS IPv6 mTLS signed endpoint, authorized reader admitted and guest certificate refused')


if __name__=='__main__':
    if not __debug__:
        raise RuntimeError('assertions required')
    with TemporaryDirectory() as folder:
        local(Path(folder))
        cross(Path(folder))
        ipv6(Path(folder))
