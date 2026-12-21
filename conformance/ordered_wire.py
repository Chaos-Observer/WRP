"""O1 ordered stream over signed W3 segments. Separate plan and genesis domains."""
from hashlib import sha256

from active_guard_wire import GuardedReplica
from agent_wire import read_signed, sign
from chunk_wire import seal_bytes
from core_wire import cbor, decode
from segment_wire import SegmentGroup, verifier
from witness_wire import Group, array
from wrp.capacity import check_capacity
from wrp.chunks import content_id
from wrp.ordered import Stream, digest, number
from wrp.segments import Segment
from wrp.witness import require

ROLES = {'consume':1,'delivered':2,'close':3}


def scope(plan):
    nonce,agent,receiver,owner,units = array(plan,5)
    require(all(digest(x) for x in plan[:4]) and len({agent,receiver,owner})==3 and
            number(units) and units>0,'stream plan')
    return sha256(b'WRP-O1-PLAN\0'+cbor(plan)).digest()


def genesis(fields):
    return Segment(sha256(b'WRP-O1-GENESIS\0'+Group(fields).config).digest())


def successor(cursor,count,root):
    pos = cursor.successor(count,root).start
    return Segment(sha256(b'WRP-O1-NEXT\0'+cursor.config+pos.to_bytes(8,'big')+root).digest(),pos)


def verify_chain(fields):
    return verifier(fields,successor=successor)


def message(key,binding,verb,index,value):
    return cbor([verb,sign(key,b'WRP-O1-ACTION\0',[binding,verb,index,value])])


def transition(state,entry,plan):
    verb,envelope = array(decode(entry),2)
    require(type(verb) is str and verb in ROLES,'operation')
    binding,action,index,value = read_signed(envelope,plan[ROLES[verb]],b'WRP-O1-ACTION\0',4)
    require(binding==state.scope and action==verb,'action binding')
    if verb=='consume':
        return state.submit(index,value)
    return state.control(verb,index,value)


class OrderedGroup(SegmentGroup):
    business_verbs = tuple(ROLES)


class OrderedReplica(GuardedReplica):
    group_type = OrderedGroup
    make_genesis = staticmethod(genesis)
    make_verifier = staticmethod(verify_chain)

    def __init__(self,path,fields,secret,*,plan,anchor,create=False):
        require(fields[0]==scope(plan),'stream plan')
        self.plan = plan
        super().__init__(path,fields,secret,owner=plan[3],anchor=anchor,create=create)

    def bind(self,*,create):
        history = super().bind(create=create)
        if self.base is not None:
            Stream.restore(self.base,scope(self.plan),self.plan[4])
        return history

    def vote(self,raw,manifest):
        _,_,history = self.group.inspect(raw)
        if history:
            view = OrderedProjection(self.plan,self.cursor,self.base,
                                     content_id(self.base) if self.base is not None else None)
            view(history)
            self.check_archive(view.region)
        return super().vote(raw,manifest)

    def install(self,header,manifest):
        from wrp.chunks import Manifest
        state = self.archive.read(Manifest.decode(manifest).root)
        self.check_archive(Stream.restore(state,scope(self.plan),self.plan[4]))
        return super().install(header,manifest)

    def check_archive(self,state):
        # Base O1 has no external receipt availability requirement.
        pass

    def _admit_seal(self,manifest,history):
        return self.archive.begin_seal(manifest,expected=self.cursor)


class OrderedProjection:
    seal_bytes = staticmethod(seal_bytes)

    def __init__(self,plan,cursor,base=None,expected=None):
        self.plan,self.cursor = plan,cursor
        self.applied,self.result = [],None
        if base is None:
            require(cursor.start==0 and expected is None,'missing base')
            self.region = Stream.new(scope(plan),plan[4])
        else:
            require(cursor.start>0 and content_id(base)==expected,'snapshot digest')
            self.region = Stream.restore(base,scope(plan),plan[4])

    @staticmethod
    def snapshot(region):
        return region.encode()

    def check(self,entry):
        state,_ = transition(self.region,entry,self.plan)
        check_capacity(len(self.applied)+1,sum(map(len,self.applied))+len(entry),
                       len(state.encode()),0)

    def __call__(self,history):
        require(history[:len(self.applied)]==self.applied,'preview rollback')
        state,result = self.region,self.result
        for i in range(len(self.applied),len(history)):
            entry = history[i]
            if decode(entry)[0]=='seal':
                require(i==len(history)-1 and i>0 and
                        entry==seal_bytes(self.cursor,history[:i],state.encode()),'seal')
                result = None
            else:
                state,result = transition(state,entry,self.plan)
        state.validate()
        self.region,self.result,self.applied = state,result,history.copy()
        return result
