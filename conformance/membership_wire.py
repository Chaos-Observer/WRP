"""M1/1 single-seat transfer of an O1 stream between W1 groups."""
from hashlib import sha256
from check_live_votes import Group,public,replay,cbor,decode,scope
from identity_log import verify
from witness_wire import array
from wrp.membership import RetiringWitness
from wrp.witness import require,term_number

OWNER = b'WRP-M1-OWNER\0'
FREEZE = b'WRP-M1-RETIRED\0'


class Origin(Group):
    def __init__(self,fields):
        super().__init__(fields)
        self.config = sha256(b'WRP-M1-ORIGIN\0'+self.config).digest()


def proposal(plan,old,following,commit):
    term,history,votes = array(decode(commit),3)
    root = old.certificate(term,history,votes)
    state,_ = replay(plan,history)
    require(decode(old.fields)[0]==scope(plan),'stream')
    return [1,old.config,term,len(history),root,sha256(state.encode()).digest(),following]


def validate(plan,old,packet):
    commit,body,sig = array(decode(packet),3)
    version,origin,term,count,root,snapshot,fields = array(body,7)
    require(cbor(body)==cbor(proposal(plan,old,fields,commit)),'transition')
    verify(plan[3],OWNER,body,sig)
    next_group = Group(fields)
    prior = decode(old.fields)
    require(fields[:2]==prior[:2] and fields[3]==prior[3] and
            sum(a!=b for a,b in zip(fields[2],old.members))==1,'replacement')
    newkey, = set(next_group.members)-set(old.members)
    require(newkey not in plan[1:4],'role')
    next_group.config = sha256(b'WRP-M1-NEXT\0'+cbor(body)).digest()
    return next_group,term,decode(commit)[1],body


def freeze(path,member,plan,old,packet):
    successor,term,history,body = validate(plan,old,packet)
    require(public(member) in old.members,'old member')
    guard = RetiringWitness(path,old.config,public(member))
    guard.retire(term,history,successor.config)
    return [public(member),member.sign(FREEZE+cbor(body))]


def activate(plan,old,bridge):
    packet,receipts = array(decode(bridge),2)
    successor,_,history,body = validate(plan,old,packet)
    require(type(receipts) is list and 2<=len(receipts)<=3,'retirement quorum')
    seen = set()
    for pair in receipts:
        member,sig = array(pair,2)
        require(type(member) is bytes and member in old.members and member not in seen,'old member')
        verify(member,FREEZE,body,sig)
        seen.add(member)
    return successor,history


def vote(path,member,plan,group,base,raw):
    _,_,history = group.inspect(raw)
    if history is not None:
        replay(plan,base+history)
    store = RetiringWitness(path,group.config,public(member))
    return group.process(path,member,raw,store=store)
