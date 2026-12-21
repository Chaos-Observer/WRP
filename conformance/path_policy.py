"""Policy for two explicit routes per peer. No discovery, DNS, or automatic LAN access."""
from collections import deque
from ipaddress import ip_address, ip_network
from math import isfinite
import socket
from statistics import median

from ipv6_transport import endpoint

PRIVATE = tuple(map(ip_network, ('10.0.0.0/8','172.16.0.0/12','192.168.0.0/16','fc00::/7')))


def nearby(host, local=False):
    """Only operator-provisioned addresses. Address scope does not prove adjacency."""
    if not isinstance(host,str) or '%' in host:
        raise ValueError('literal without scope required')
    addr = ip_address(host)
    if local and str(addr)=='127.0.0.1':
        return str(addr)
    if local or not any(addr in net for net in PRIVATE):
        raise ValueError('expected RFC 1918 or ULA address')
    return str(addr)


def routes(addresses, extra, local):
    if set(addresses)!=set('ABC') or (extra and set(extra)!=set(addresses)):
        raise ValueError('one endpoint per member required')
    result = {}
    seen = set()
    for name in addresses:
        primary, port = addresses[name]
        primary = endpoint(primary,local=local)
        if (primary=='::1')!=local:
            raise ValueError('mixed test scopes')
        paths = {'primary':(primary,port)}
        if extra:
            host, other = extra[name]
            paths['near']=(nearby(host,local),other)
        for host, number in paths.values():
            if type(number)!=int or not 1<=number<=65535 or (host,number) in seen:
                raise ValueError('invalid or duplicate endpoint')
            seen.add((host,number))
        result[name]=paths
    if extra and len({family(p['near'][0]) for p in result.values()})!=1:
        raise ValueError('near path family mismatch')
    return result


def family(host):
    return socket.AF_INET6 if ip_address(host).version==6 else socket.AF_INET


class Preference:
    """Compare equal probe rounds, never application service time."""
    def __init__(self):
        self.active='primary'
        self.window=deque(maxlen=6)
        self.streak=0
        self.switches=0

    def change(self, path):
        if path!=self.active:
            self.switches+=1
            self.active=path
        self.window.clear()
        self.streak=0

    def sample(self, primary, near):
        for value in (primary,near):
            if value is not None and (not isfinite(value) or value<0):
                raise ValueError('invalid sample')
        self.window.append((primary,near))
        i=int(self.active=='near')
        other=('near','primary')[i]
        current, candidate=zip(*((row[i],row[1-i]) for row in self.window))
        if current[-1] is None:
            self.streak=0
            if candidate[-1] is not None:
                self.change(other)
            return
        a=[x for x in current if x is not None]
        b=[x for x in candidate if x is not None]
        # Prefer the stable link when loss persists. Otherwise avoid flapping
        # on small differences or on a faster but less reliable link.
        better=(candidate[-1] is not None and len(b)>=3 and len(b)>=len(a)
                and (len(b)>=len(a)+2 or median(b)<0.80*median(a)))
        self.streak=self.streak+1 if better else 0
        if self.streak>=3:
            self.change(other)
