"""Strict IPv6 endpoints for the WRP peer labs. No DNS or IPv4 fallback."""
from ipaddress import IPv6Address, IPv6Network
import socket

GLOBAL = IPv6Network('2000::/3')
EXCLUDED = tuple(map(IPv6Network, (
    '2001::/23', '2001:db8::/32', '2002::/16', '3fff::/20'
)))


def endpoint(value, *, local=False):
    if not isinstance(value, str) or '%' in value:
        raise ValueError('expected an unscoped IPv6 literal')
    addr = IPv6Address(value)
    if local and addr.is_loopback:
        return '::1'
    if (addr not in GLOBAL or not addr.is_global or addr.is_multicast or
            any(addr in subnet for subnet in EXCLUDED)):
        raise ValueError('remote test requires global unicast IPv6')
    return str(addr)


def login(value):
    user, host = value.rsplit('@', 1)
    if not user:
        raise ValueError('missing SSH user')
    if host.startswith('[') and host.endswith(']'):
        host = host[1:-1]
    return user, endpoint(host)


def tcp6():
    sock = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
    try:
        sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
        return sock
    except Exception:
        sock.close()
        raise


def connect6(host, port, timeout=10):
    host = endpoint(host)
    sock = tcp6()
    try:
        sock.settimeout(timeout)
        sock.connect((host, port))
        endpoint(sock.getsockname()[0])
        if endpoint(sock.getpeername()[0]) != host:
            raise ValueError('unexpected IPv6 peer')
        return sock
    except Exception:
        sock.close()
        raise


def preflight(values):
    hosts = [login(v)[1] for v in values]
    if len(hosts) != 2 or len(set(hosts)) != 2:
        raise ValueError('two distinct peer IPv6 addresses required')
    sources = set()
    for host in hosts:
        # UDP connect selects a route without transmitting a datagram.
        with socket.socket(socket.AF_INET6, socket.SOCK_DGRAM) as route:
            route.connect((host, 22))
            sources.add(endpoint(route.getsockname()[0]))
    if len(sources) != 1 or sources.intersection(hosts):
        raise ValueError('this three-host lab requires one distinct local IPv6 source')
    return sources.pop()


def validate_targets(values):
    try:
        return preflight(values)
    except (ValueError, OSError) as exc:
        raise SystemExit(f'IPv6 preflight failed: {exc}. No IPv4 fallback.') from exc
