"""Derived local interest grid and deterministic global terrain samples."""
from itertools import product
from .mesh import check,number
from .mesh_sdk import terrain


class Grid:
    def __init__(self,width=256):
        check(number(width,1,100000),'width')
        self.width=width
        self.buckets={}
        self.positions={}

    def cell(self,pos):
        check(len(pos)==3 and all(number(x,-100000000,100000000) for x in pos),'position')
        return tuple(x//self.width for x in pos)

    def update(self,entity,pos):
        key=self.cell(pos)
        if entity in self.positions:
            previous=self.cell(self.positions[entity])
            self.buckets[previous].remove(entity)
            if not self.buckets[previous]:
                del self.buckets[previous]
        self.positions[entity]=tuple(pos)
        self.buckets.setdefault(key,set()).add(entity)

    def nearby(self,center,radius):
        self.cell(center)
        check(number(radius,0,self.width*8),'range')
        candidates=0
        matches=[]
        span=[range((x-radius)//self.width,(x+radius)//self.width+1) for x in center]
        for cell in product(*span):
            for entity in self.buckets.get(cell,()):
                candidates+=1
                if sum((x-y)**2 for x,y in zip(center,self.positions[entity]))<=radius**2:
                    matches.append(entity)
        return sorted(matches),candidates


def chunk(seed,i,j,level,edits):
    """Same footprint at four detail levels. Changes use global, integer coordinates."""
    check(number(level,0,3),'level')
    side=32
    step=1<<level
    def sample(x,z):
        if (x,z) in edits:
            return edits[x,z]
        return terrain(seed,x,z)
    return [[sample(i*side+x,j*side+z) for x in range(0,side+1,step)]
            for z in range(0,side+1,step)]
