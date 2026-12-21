"""O1 ordered consumption stream. Pure immutable transitions on authenticated inputs."""
from dataclasses import dataclass, replace
from hashlib import sha256
from struct import Struct

from .witness import require

WINDOW = 1024
MAX_BATCH = 16
MAX_INT = 2**63-1
HEADER = Struct('>4s32sQQQQQQ32s')
ROW = Struct('>Q32sQB')


def number(n):
    return type(n) is int and 0<=n<=MAX_INT


def digest(b):
    return type(b) is bytes and len(b)==32


def initial_root(scope):
    return sha256(b'WRP-O1-ROOT\0'+scope).digest()


def validate_batch(first,items):
    require(number(first) and first>0 and type(items) is list and 1<=len(items)<=MAX_BATCH
            and first+len(items)-1<=MAX_INT,'batch')
    require(all(type(item) is list and len(item)==2 and digest(item[0]) and
                number(item[1]) and item[1]>0 for item in items),'intent')


@dataclass(frozen=True)
class Stream:
    scope: bytes
    initial: int
    balance: int
    floor: int
    last: int
    delivered: int
    spent: int  # committed units in the closed prefix only
    prefix: bytes
    rows: tuple

    @classmethod
    def new(cls,scope,units):
        require(digest(scope) and number(units) and units>0,'stream')
        return cls(scope,units,units,0,0,0,0,initial_root(scope),())

    def validate(self):
        require(digest(self.scope) and digest(self.prefix) and
                all(number(x) for x in (self.initial,self.balance,self.floor,self.last,
                                         self.delivered,self.spent)) and self.initial>0,'stream')
        require(self.floor<=self.delivered<=self.last and type(self.rows) is tuple and
                self.last-self.floor==len(self.rows)<=WINDOW,'stream bounds')
        require(self.spent<=self.initial and
                (self.floor or (not self.spent and self.prefix==initial_root(self.scope))),'baseline')
        available = self.initial-self.spent
        for seq,(index,intent,amount,ok) in enumerate(self.rows,self.floor+1):
            require(number(index) and index==seq and digest(intent) and number(amount) and amount>0
                    and type(ok) is int and ok in (0,1) and ok==int(amount<=available),'decision')
            available -= amount*ok
        require(available==self.balance,'conservation')

    def encode(self):
        self.validate()
        header = HEADER.pack(b'WRO1',self.scope,self.initial,self.balance,self.floor,self.last,
                             self.delivered,self.spent,self.prefix)
        return header+b''.join(ROW.pack(*r) for r in self.rows)

    @classmethod
    def restore(cls,raw,scope,units):
        require(type(raw) is bytes and HEADER.size<=len(raw)<=HEADER.size+WINDOW*ROW.size
                and (len(raw)-HEADER.size)%ROW.size==0,'snapshot frame')
        magic,binding,initial,*rest = HEADER.unpack_from(raw)
        require(magic==b'WRO1' and digest(scope) and binding==scope and number(units)
                and initial==units,'snapshot binding')
        state = cls(scope,initial,*rest,tuple(ROW.iter_unpack(raw[HEADER.size:])))
        state.validate()
        return state

    def submit(self,first,items):
        validate_batch(first,items)
        if first<=self.floor:
            return self,'HISTORY_REQUIRED'
        end = first+len(items)-1
        if first<=self.last:
            if end>self.last:
                return self,'OVERLAP'
            prior = self.rows[first-self.floor-1:end-self.floor]
            if [[r[1],r[2]] for r in prior]!=items:
                return self,'ID_CONFLICT'
            return self,('REPLAY',tuple(r[3] for r in prior))
        if first!=self.last+1:
            return self,'GAP'
        if len(self.rows)+len(items)>WINDOW:
            return self,'BUSY'
        balance = self.balance
        added = []
        for i,(intent,amount) in enumerate(items,first):
            ok = int(amount<=balance)
            added.append((i,intent,amount,ok))
            balance -= amount*ok
        return replace(self,last=end,rows=self.rows+tuple(added),balance=balance),(
            'DECIDED',tuple(r[3] for r in added))

    def at(self,through):
        require(number(through) and self.floor<=through<=self.last,'prefix range')
        root = self.prefix
        for row in self.rows[:through-self.floor]:
            root = sha256(b'WRP-O1-STEP\0'+root+ROW.pack(*row)).digest()
        return root

    def control(self,verb,through,root):
        require(verb in ('delivered','close') and number(through) and through>0
                and digest(root),'control')
        if through<self.floor:
            return self,'HISTORY_REQUIRED'
        require(self.at(through)==root,'prefix binding')
        if verb=='delivered':
            return replace(self,delivered=max(self.delivered,through)),'ACKED'
        if through>self.delivered:
            return self,'PENDING'
        count = through-self.floor
        spent = self.spent+sum(n*ok for _,_,n,ok in self.rows[:count])
        return replace(self,floor=through,prefix=root,spent=spent,rows=self.rows[count:]),'CLOSED'
