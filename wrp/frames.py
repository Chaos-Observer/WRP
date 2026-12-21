"""F1 reference frame rules. Trusted adapters authenticate each instruction."""
from dataclasses import dataclass
from .witness import require,term_number


@dataclass(frozen=True)
class Scene:
    tick: int = 0
    budget: int = 2
    items: tuple = (-1,-1,-1)
    alive: tuple = (True,True,True)
    revoked: bool = False
    receipts: tuple = ()

    def snapshot(self):
        return [self.tick,self.budget,list(self.items),list(self.alive),self.revoked,
                [list(row) for row in self.receipts]]

    def step(self,tick,commands):
        require(term_number(tick) and tick==self.tick+1,'tick')
        require(type(commands) is list and 1<=len(commands)<=8,'batch')
        by_id = {}
        for command in commands:
            require(type(command) is list and len(command)==5,'command')
            actor,op,at,verb,target = command
            require(type(actor) is int and 0<=actor<=3 and term_number(op) and
                    term_number(at) and at<=tick and type(target) is int and 0<=target<3,'input')
            require((actor==3 and verb=='revoke' and target==1) or
                    (actor<3 and (verb=='take' or verb=='shoot' and actor!=target)),'role')
            require(by_id.setdefault((actor,op),command)==command,'ambiguous operation')
        prior = {(a,k):(t,v,x,r) for a,k,t,v,x,r in self.receipts}
        def order(c):
            a,k,*_ = c
            return (-1 if a==3 else (a-(tick-1))%3,k)
        items,alive = list(self.items),list(self.alive)
        budget,revoked = self.budget,self.revoked
        receipts,results = list(self.receipts),[]
        used = set()
        for a,k,t,v,x in sorted(by_id.values(),key=order):
            old = prior.get((a,k))
            if a==1 and revoked:
                result = 'DENIED'
            elif old:
                result = 'REPLAY_'+old[3] if old[:3]==(t,v,x) else 'ID_CONFLICT'
            elif t!=tick:
                result = 'LATE'
            elif (a,v) in used:
                result = 'LIMIT'
            else:
                used.add((a,v))
                if a==3:
                    revoked,result = True,'REVOKED'
                elif not self.alive[a]:
                    result = 'INACTIVE'
                elif v=='shoot':
                    if self.alive[x]:
                        alive[x],result = False,'HIT'
                    else:
                        result = 'INACTIVE'
                elif items[x]!=-1:
                    result = 'TAKEN'
                elif not budget:
                    result = 'EXHAUSTED'
                else:
                    items[x],result = a,'ACQUIRED'
                    budget -= 1
            if not old and t==tick:
                receipts.append((a,k,t,v,x,result))
            results.append([a,k,result])
        require(budget>=0 and budget+sum(i>=0 for i in items)==2,'conservation')
        return Scene(tick,budget,tuple(items),tuple(alive),revoked,tuple(receipts)),results
