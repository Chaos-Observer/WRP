"""Bounded anonymous per-launch counters. No raw events or persistent device ID."""
from threading import Lock
from time import monotonic
from secrets import token_hex
import re

OPS=('queue','cancel','grant','settle','move','export','state','register','login','logout','other')
LIMITS=(10,50,100,250,500,1000,2000,5000,10000)
VERSION='0.1.0-alpha.1'


class Stats:
    def __init__(self):
        self.lock=Lock()
        self.start=monotonic()
        self.run=token_hex(12)
        self.counts={}

    def add(self,op,status,ms):
        with self.lock:
            key=op if type(op) is str and op in OPS else 'other'
            row=self.counts.setdefault(key,[0]*13)
            row[0 if status==200 else 1 if 400<=status<500 else 2]+=1
            row[3+sum(ms>v for v in LIMITS)]+=1

    def export(self):
        with self.lock:
            return dict(schema='wrp-pilot/1',build=VERSION,run=self.run,mode='local',
                        uptime_s=int(monotonic()-self.start),bins_ms=list(LIMITS),
                        counts={k:list(v) for k,v in self.counts.items()})


def validate(d):
    if type(d)!=dict or set(d)!={'schema','build','run','mode','uptime_s','bins_ms','counts'}:
        raise ValueError('shape')
    if (d['schema']!='wrp-pilot/1' or d['build']!=VERSION or d['mode']!='local'
            or not isinstance(d['run'],str) or not re.fullmatch('[0-9a-f]{24}',d['run'])
            or type(d['uptime_s']) is not int or not 0<=d['uptime_s']<=31536000
            or d['bins_ms']!=list(LIMITS) or type(d['counts']) is not dict):
        raise ValueError('metadata')
    for k,a in d['counts'].items():
        if (k not in OPS or type(a)!=list or len(a)!=13 or
                not all(type(n) is int and 0<=n<=100000000 for n in a) or sum(a[:3])!=sum(a[3:])):
            raise ValueError('row')
    return d
