"""Signed E1 plan, transfer and receipt adapters for the three-region lab."""
from hashlib import sha256

from agent_wire import Authority, SCOPE, read_signed, sign
from check_identity import public
from identity_log import check
from wrp.escrow import Escrow

PLAN = b'WRP-E1-PLAN\0'
MOVE = b'WRP-E1-MOVE\0'
ACK = b'WRP-E1-ACK\0'
SHARES = {'A':40,'B':35,'C':25}


def allocate(owner, keys, nonce):
    return sign(owner, PLAN, [list(SCOPE.fields()), nonce, 100,
                              [[r, keys[r], n] for r,n in SHARES.items()]])


class Region:
    def __init__(self, path, name, key, owner, plan, *, create=False):
        scope, nonce, total, rows = read_signed(plan,owner,PLAN,4)
        check(scope == list(SCOPE.fields()) and type(nonce) is bytes and len(nonce)==32, 'scope')
        check(type(total) is int and total == sum(SHARES.values()), 'total')
        check(type(rows) is list and len(rows)==len(SHARES), 'regions')
        self.keys = {}
        for row,(r,n) in zip(rows,SHARES.items()):
            check(type(row) is list and len(row)==3 and row[0]==r and type(row[2]) is int
                  and row[2]==n and type(row[1]) is bytes and len(row[1])==32, 'region')
            self.keys[r] = row[1]
        check(len(set(self.keys.values()) | {owner}) == 4 and self.keys.get(name)==public(key), 'key')
        self.name, self.key = name, key
        self.plan = sha256(plan).digest()
        self.store = Escrow(path,SCOPE,self.plan,name,SHARES,create=create)
        self.agent = Authority(path,owner,create=create,pool=self.store.pool)

    def _move(self, dest, op, units):
        return sign(self.key,MOVE,[self.plan,self.name,dest,op,units])

    def send(self, dest, op, units):
        status = self.store.send(dest,op,units)
        if status == 'REJECTED':
            raise ValueError(status)
        return self._move(dest,op,units)

    def pending(self):
        return [self._move(*row) for row in self.store.pending()]

    def receive(self, source, raw):
        check(source in self.keys,'source')
        body = read_signed(raw,self.keys[source],MOVE,5)
        plan, src, dest, op, units = body
        check(plan == self.plan and source == src and dest == self.name,'route')
        self.store.receive(src,op,units)
        return sign(self.key,ACK,body)

    def acknowledge(self, dest, raw):
        check(dest in self.keys,'destination')
        plan, src, recipient, op, units = read_signed(raw,self.keys[dest],ACK,5)
        check(plan == self.plan and src == self.name and recipient == dest,'route')
        self.store.acknowledge(dest,op,units)
