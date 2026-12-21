"""Deterministic application multicast model. All sites and latencies are synthetic."""
from collections import defaultdict
from hashlib import sha256
from heapq import heappop, heappush


def tree(edges, source, destinations, down):
    graph=defaultdict(list)
    for a,b,latency in edges:
        if down not in (a,b):
            graph[a].append((b,latency))
            graph[b].append((a,latency))
    pending=[(0,source,())]
    paths={}
    while pending:
        cost,node,path=heappop(pending)
        if node in paths:
            continue
        paths[node]=path
        for other,delay in graph[node]:
            heappush(pending,(cost+delay,other,path+((node,other),)))
    return {link for d in destinations for link in paths.get(d,())},destinations-set(paths)


class Subscriber:
    """One authorized public stream and epoch. Digests are consistency checks only."""
    def __init__(self):
        self.cursor=0
        self.entries={}

    def consume(self, seq, payload):
        digest=sha256(payload).digest()
        if seq in self.entries and self.entries[seq]!=digest:
            raise ValueError('conflicting content')
        if seq > self.cursor+32:
            raise ValueError('snapshot required')
        self.entries[seq]=digest
        while self.cursor+1 in self.entries:
            self.cursor+=1


def main():
    edges=[('source','hub1',40),('source','hub2',60),
           ('hub1','EU',8),('hub2','EU',15),('hub1','Asia',45),('hub2','Asia',55),
           ('hub1','Americas',52),('hub2','Americas',25),('hub2','private',5)]
    audience={'EU':4000,'Asia':3500,'Americas':2500}
    viewers={name:Subscriber() for name in audience}
    stream={i:f'public:{i}'.encode() for i in range(1,9)}
    fanouts=[]
    for seq,payload in stream.items():
        down='hub1' if seq>=4 else None
        links,missing=tree(edges,'source',set(audience),down)
        assert not missing and not any('private' in link for link in links)
        if down:
            assert not any(down in link for link in links)
        fanouts.append(sum(1 for a,b in links if a=='source'))
        for region,client in viewers.items():
            if region=='Asia' and seq==4:
                continue
            client.consume(seq,payload)
            if seq==5:
                client.consume(seq,payload)
                if region=='Asia':
                    assert client.cursor==3
                    client.consume(4,stream[4])
                    assert client.cursor==5
    assert fanouts==[2,2,2,1,1,1,1,1]
    assert all(v.cursor==8 and len(v.entries)==8 for v in viewers.values())
    assert tree(edges,'source',set(audience),'source')[1]==set(audience)
    for bad in [(3,b'fork'),(45,b'too far')]:
        try:
            viewers['EU'].consume(*bad)
        except ValueError:
            continue
        raise AssertionError('unsafe update accepted')
    print(f'PASS: logical fanout to {sum(audience.values())} assumed viewers, '
          '3 regional cursors, hub loss, gap recovery, duplicate and conflict handling')


if __name__=='__main__':
    if not __debug__:
        raise SystemExit('enable assertions')
    main()
