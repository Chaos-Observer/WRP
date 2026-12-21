"""Signed F1 input sets and independent pre-vote replay."""
from hashlib import sha256
from check_live_votes import Group,public,cbor,decode,worker
from identity_log import verify
from witness_wire import array
from wrp.frames import Scene
from wrp.witness import require

DOMAIN = b'WRP-F1-INPUT\0'


def binding(plan):
    require(type(plan) is list and len(plan)==5 and all(type(p) is bytes and len(p)==32
            for p in plan) and len(set(plan))==5,'plan')
    return sha256(b'WRP-F1-PLAN\0'+cbor(plan)).digest()


def sign(plan,key,*cmd):
    body = [binding(plan),list(cmd)]
    return cbor([body,key.sign(DOMAIN+cbor(body))])


def frame(tick,packets):
    return cbor([tick,sorted(set(packets))])


def replay(plan,history):
    state,events = Scene(),[]
    for raw in history:
        tick,packets = array(decode(raw),2)
        require(type(packets) is list and 1<=len(packets)<=8 and
                all(type(p) is bytes for p in packets) and packets==sorted(set(packets)),'canonical batch')
        commands = []
        for packet in packets:
            body,sig = array(decode(packet),2)
            scope,cmd = array(body,2)
            actor = array(cmd,5)[0]
            require(scope==binding(plan) and type(actor) is int and 0<=actor<=3,'actor')
            verify(plan[actor+1],DOMAIN,body,sig)
            commands.append(cmd)
        state,outcomes = state.step(tick,commands)
        events.append(outcomes)
    return state,events


def process(root,packet):
    return vote_process(root,packet,binding,lambda plan,group,h: replay(plan,h))


def vote_process(root,packet,scope,apply):
    import os
    from check_escrow import key
    from wrp.witness import Witness
    mode,value = array(decode(packet),2)
    if mode=='new':
        return worker(root,cbor(['new',None]))
    member = key((root/'local.seed').read_bytes())
    config = root/'frame.cbor'
    if mode=='bind':
        with config.open('xb') as f:
            f.write(value)
    plan,fields = decode(config.read_bytes())
    require(fields[0]==scope(plan),'plan')
    group = Group(fields)
    require(public(member) in group.members,'member')
    path = root/'frame.db'
    if mode=='bind':
        Witness(path,group.config,public(member),create=True)
        return group.config
    if mode=='read':
        store = Witness(path,group.config,public(member))
        with store.transaction() as db:
            promised,accepted,h = store._load(db)
        state,results = apply(plan,group,h)
        return cbor([promised,accepted,state.snapshot(),results])
    try:
        _,_,entries = group.inspect(value)
        if entries is not None:
            apply(plan,group,entries)
        reply = group.process(path,member,value)
        if mode=='cut':
            os._exit(78)
        return cbor([True,reply])
    except ValueError as exc:
        return cbor([False,str(exc)])
