#!/usr/bin/env python3
"""Zero-configuration connectivity prototype for connecting machines.

Implements the frozen wrp-zero-config/1 control messages from
docs/current/architecture/network.md over UDP:

  serve  rendezvous + relay on --listen HOST:PORT (also answers `observe` via
         the registration reply, providing STUN-like mapping discovery)
  node   register local + observed candidates, answer probes/ops, optionally
         message a peer through direct IPv4/IPv6, LAN near-local or relay

Examples:

  machine A: python tools/network/wrp_zeroconf.py serve --listen 0.0.0.0:9000
  machine A: python tools/network/wrp_zeroconf.py node --id alice --listen 0.0.0.0:7810 \
                 --rendezvous 192.168.1.50:9000
  machine B: python tools/network/wrp_zeroconf.py node --id bob --rendezvous 192.168.1.50:9000 \
                 --peer alice --text hello

  # offline invite (no rendezvous lookup): copy the `invite` object printed by
  # the responder into a file and pass --peer-invite @invite.json
  # multiple rendezvous/relay endpoints: --rendezvous 192.168.1.50:9000,vps:9000

Scope: Python loopback/LAN/VPS-relay prototype. The proof field is a
shared-secret demo HMAC, not record-signature/enrollment verification; there is
no TLS/QUIC or production TURN/MASQUE adapter. For internet-wide tests run
`serve` on a host with a reachable UDP port.
"""
import argparse
import hashlib
import hmac
import ipaddress
import json
import os
import queue
import secrets
import socket
import sys
import threading
import time

PROFILE = "wrp-zero-config/1"
MAX_CONTROL_BYTES = 4096
MAX_CANDIDATES = 16
MAX_PAYLOAD_BYTES = 2048
DEFAULT_TTL = 600
MAX_SESSION_TTL = 600
MAX_SESSION_QUOTA = 1024 * 1024
MAX_RECORDS = 1024
MAX_ATTACHED = 1024
MAX_SESSIONS = 1024
MAX_RECORD_TTL = 7 * 86400
CLOCK_SKEW = 300
RATE_PER_SECOND = 100.0
RATE_BURST = 200.0
MAX_RATE_BUCKETS = 1024
DEFAULT_SECRET = "wrp-zeroconf-demo-secret"
SCOPE_RANK = {"global-v6": 0, "ipv4": 1, "near-local": 2, "relay": 3}
PROBE_TIMEOUT = 0.25
ALLOC_TIMEOUT = 0.5
OP_TIMEOUT = 1.2


def cand(scope, address, port, priority=100, generation=1):
    return {
        "scope": scope,
        "address": address,
        "port": str(port),
        "priority": str(priority),
        "generation": str(generation),
    }


def valid_id(value):
    return isinstance(value, str) and 1 <= len(value) <= 32 and all(
        c.isalnum() or c in "_.-" for c in value
    )


def valid_session(value):
    return isinstance(value, str) and 1 <= len(value) <= 96 and all(
        c.isalnum() or c in "_.:-" for c in value
    )


def candidate_scope(address):
    try:
        ip = ipaddress.ip_address(address)
    except ValueError:
        return None
    if ip.version == 6:
        if (int(ip) >> 120 & 0xE0) == 0x20 and ip.is_global and not ip.is_multicast:
            return "global-v6"
        if ip.is_loopback or ip.is_private or ip.is_link_local:
            return "near-local"
        return None
    if ip.is_global and not ip.is_multicast:
        return "ipv4"
    if ip.is_loopback or ip.is_private or ip.is_link_local:
        return "near-local"
    return None


def classify_candidate(address, port, priority=100, generation=1):
    scope = candidate_scope(address)
    if scope is None:
        return None
    return cand(scope, str(ipaddress.ip_address(address)), port, priority, generation)


def control_candidate_ok(c):
    try:
        scope = c["scope"]
        port = int(c["port"])
        priority = int(c["priority"])
        generation = int(c["generation"])
        if scope not in SCOPE_RANK or not (1 <= port <= 65535):
            return False
        if not (0 <= priority <= 255) or generation < 1:
            return False
        if not isinstance(c["port"], str) or not isinstance(c["priority"], str):
            return False
        ip = ipaddress.ip_address(c["address"])
    except (KeyError, ValueError, TypeError):
        return False
    if scope == "ipv4":
        return ip.version == 4 and ip.is_global and not ip.is_multicast
    if scope == "global-v6":
        if ip.version != 6 or ip.is_loopback:
            return False
        return (int(ip) >> 120 & 0xE0) == 0x20 and ip.is_global and not ip.is_multicast
    if scope == "near-local":
        return ip.is_private or ip.is_link_local or ip.is_loopback
    if scope == "relay":
        # Harness note: private LAN relay endpoints are accepted for two-machine
        # tests; signed production records keep the stricter public-only rule.
        return ip.is_loopback or ip.is_private or ip.is_global
    return False


def _norm_host(host):
    return host[7:] if host.startswith("::ffff:") else host


def same_endpoint(a, b):
    return _norm_host(a[0]) == _norm_host(b[0]) and a[1] == b[1]


class Sock:
    def __init__(self, bind):
        host, port = bind
        family = socket.AF_INET6 if ":" in host else socket.AF_INET
        self.family = family
        self.sock = socket.socket(family, socket.SOCK_DGRAM)
        if family == socket.AF_INET6:
            try:
                self.sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)
            except OSError:
                pass
        self.sock.bind((host, port))
        self.addr = self.sock.getsockname()

    def send(self, obj, addr):
        if self.family == socket.AF_INET6 and len(addr) == 2 and ":" not in addr[0]:
            addr = ("::ffff:" + addr[0], addr[1], 0, 0)
        try:
            self.sock.sendto(json.dumps(obj, separators=(",", ":")).encode(), addr)
        except OSError:
            pass

    def recv(self, timeout):
        self.sock.settimeout(timeout)
        try:
            data, addr = self.sock.recvfrom(65535)
        except OSError:
            return None
        if len(data) > MAX_CONTROL_BYTES:
            return None
        try:
            msg = json.loads(data.decode())
        except (UnicodeDecodeError, json.JSONDecodeError):
            return None
        if not isinstance(msg, dict):
            return None
        return msg, addr

    def close(self):
        try:
            self.sock.close()
        except OSError:
            pass


def parse_host_port(text, allow_zero=True):
    text = text.strip()
    if text.startswith("["):
        end = text.find("]")
        if end < 0 or end + 2 > len(text) or text[end + 1] != ":":
            raise argparse.ArgumentTypeError(f"expected [ADDR]:PORT, got {text!r}")
        host, port_text = text[1:end], text[end + 2 :]
    else:
        host, sep, port_text = text.rpartition(":")
        if not sep:
            raise argparse.ArgumentTypeError(f"expected HOST:PORT, got {text!r}")
    if not port_text.isdigit():
        raise argparse.ArgumentTypeError(f"invalid port in {text!r}")
    host = host or "0.0.0.0"
    port = int(port_text)
    if not (0 <= port <= 65535) or (port == 0 and not allow_zero):
        raise argparse.ArgumentTypeError(f"invalid port in {text!r}")
    return host, port


def resolve_endpoint(host, port):
    infos = socket.getaddrinfo(host, port, socket.AF_UNSPEC, socket.SOCK_DGRAM)
    if not infos:
        raise argparse.ArgumentTypeError(f"cannot resolve {host}:{port}")
    return infos[0][4]


def parse_endpoint_list(text):
    addresses = []
    for part in (text or "").split(","):
        if not part.strip():
            continue
        addresses.append(resolve_endpoint(*parse_host_port(part, allow_zero=False)))
    return addresses


def local_ipv4_addresses():
    found = {"127.0.0.1"}
    try:
        for info in socket.getaddrinfo(socket.gethostname(), None, socket.AF_INET):
            found.add(info[4][0])
    except OSError:
        pass
    try:
        probe = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        probe.connect(("192.0.2.1", 9))
        found.add(probe.getsockname()[0])
        probe.close()
    except OSError:
        pass
    out = []
    for text in sorted(found):
        ip = ipaddress.ip_address(text)
        if (ip.is_loopback or ip.is_private) and not ip.is_link_local:
            out.append(text)
    return out


class ZeroConfigServer:
    def __init__(self, bind):
        self.sock = Sock(bind)
        self.addr = self.sock.addr
        self.records = {}
        self.record_sources = {}
        self.revocations = {}
        self.attached = {}
        self.sessions = {}
        self.tunnels = {}
        self.tunnel_listeners = {}
        self.rates = {}
        self.stopped = False

    def _allow(self, addr):
        now = time.monotonic()
        ip = addr[0]
        if ip not in self.rates and len(self.rates) >= MAX_RATE_BUCKETS:
            return False
        tokens, last = self.rates.get(ip, (RATE_BURST, now))
        tokens = min(RATE_BURST, tokens + (now - last) * RATE_PER_SECOND)
        if tokens < 1.0:
            self.rates[ip] = (tokens, now)
            return False
        self.rates[ip] = (tokens - 1.0, now)
        return True

    def _bind_tunnel_socket(self):
        sock = socket.socket(self.sock.family, socket.SOCK_DGRAM)
        host = self.sock.addr[0]
        if self.sock.family == socket.AF_INET6:
            sock.bind((host, 0, 0, 0))
        else:
            sock.bind((host, 0))
        sock.settimeout(0.02)
        return sock

    @staticmethod
    def _forward_tunnel(client_sock, peer_sock, quota, deadline):
        client_addr = None
        peer_addr = None
        total = 0
        while time.monotonic() < deadline and total < quota:
            for sock, is_client in ((client_sock, True), (peer_sock, False)):
                try:
                    data, addr = sock.recvfrom(4096)
                except OSError:
                    continue
                if is_client:
                    if client_addr is None:
                        client_addr = addr
                    if addr == client_addr and len(data) > 1:
                        if peer_addr is not None:
                            total += len(data)
                            try:
                                peer_sock.sendto(data, peer_addr)
                            except OSError:
                                pass
                else:
                    if peer_addr is None:
                        peer_addr = addr
                    if addr == peer_addr and len(data) > 1:
                        if client_addr is not None:
                            total += len(data)
                            try:
                                client_sock.sendto(data, client_addr)
                            except OSError:
                                pass

    def _tunnel_open(self, msg, addr):
        sid = msg.get("session")
        initiator, peer = msg.get("initiator"), msg.get("peer")
        if not valid_session(sid):
            self.sock.send({"type": "error", "reason": "unattached"}, addr)
            return
        if not valid_id(initiator) or not valid_id(peer) or initiator == peer:
            self.sock.send({"type": "error", "session": sid, "reason": "invalid"}, addr)
            return
        if self.attached.get(initiator) != addr or peer not in self.attached:
            self.sock.send({"type": "error", "session": sid, "reason": "unattached"}, addr)
            return
        try:
            quota = min(int(msg.get("quota_bytes", MAX_SESSION_QUOTA)), MAX_SESSION_QUOTA)
        except (TypeError, ValueError):
            quota = MAX_SESSION_QUOTA
        if quota <= 0:
            self.sock.send({"type": "error", "session": sid, "reason": "quota"}, addr)
            return
        now = time.monotonic()
        for key in [key for key, item in self.tunnels.items() if now >= item["expires"]]:
            self.tunnels.pop(key, None)
        if sid in self.tunnels or sid in self.sessions:
            self.sock.send({"type": "error", "session": sid, "reason": "session"}, addr)
            return
        if len(self.tunnels) + len(self.sessions) >= MAX_SESSIONS:
            self.sock.send({"type": "error", "session": sid, "reason": "quota"}, addr)
            return
        try:
            client_sock = self._bind_tunnel_socket()
            peer_sock = self._bind_tunnel_socket()
        except OSError:
            self.sock.send({"type": "error", "session": sid, "reason": "quota"}, addr)
            return
        client_port = client_sock.getsockname()[1]
        peer_port = peer_sock.getsockname()[1]
        expires = now + MAX_SESSION_TTL
        self.tunnels[sid] = {
            "peer": peer,
            "client_port": client_port,
            "peer_port": peer_port,
            "expires": expires,
        }
        threading.Thread(
            target=self._forward_tunnel,
            args=(client_sock, peer_sock, quota, expires),
            daemon=True,
        ).start()
        reply = {
            "type": "tunnel_opened",
            "session": sid,
            "client_port": client_port,
            "peer_port": peer_port,
            "ttl_seconds": MAX_SESSION_TTL,
        }
        self.sock.send(reply, addr)
        listener = self.tunnel_listeners.get(peer)
        if listener is not None:
            self.sock.send(dict(reply, type="tunnel_offer"), listener)

    def _tunnel_join(self, msg, addr):
        sid = msg.get("session")
        node = msg.get("node_id")
        if not valid_session(sid):
            self.sock.send({"type": "error", "reason": "session"}, addr)
            return
        if not valid_id(node) or self.attached.get(node) != addr:
            self.sock.send({"type": "error", "session": sid, "reason": "forbidden"}, addr)
            return
        tunnel = self.tunnels.get(sid)
        if tunnel is None:
            self.sock.send({"type": "error", "session": sid, "reason": "session"}, addr)
            return
        if time.monotonic() >= tunnel["expires"]:
            self.tunnels.pop(sid, None)
            self.sock.send({"type": "error", "session": sid, "reason": "expired"}, addr)
            return
        if tunnel["peer"] != node:
            self.sock.send({"type": "error", "session": sid, "reason": "forbidden"}, addr)
            return
        self.sock.send(
            {
                "type": "tunnel_joined",
                "session": sid,
                "client_port": tunnel["client_port"],
                "peer_port": tunnel["peer_port"],
                "ttl_seconds": MAX_SESSION_TTL,
            },
            addr,
        )

    def run(self):
        while not self.stopped:
            got = self.sock.recv(0.2)
            if not got:
                continue
            msg, addr = got
            self.handle(msg, addr)

    def handle(self, msg, addr):
        if not self._allow(addr):
            return
        kind = msg.get("type")
        if kind == "register":
            nid = msg.get("node_id")
            candidates = msg.get("candidates")
            if (
                not valid_id(nid)
                or not isinstance(candidates, list)
                or not (1 <= len(candidates) <= MAX_CANDIDATES)
                or not all(control_candidate_ok(c) for c in candidates)
            ):
                self.sock.send({"type": "error", "reason": "invalid"}, addr)
                return
            now = int(time.time())
            try:
                issued = int(msg.get("issued_at", "0"))
                expires = int(msg.get("expires_at", "0"))
            except (TypeError, ValueError):
                self.sock.send({"type": "error", "reason": "invalid"}, addr)
                return
            if (
                issued <= 0
                or expires <= issued
                or expires - issued > MAX_RECORD_TTL
                or issued > now + CLOCK_SKEW
            ):
                self.sock.send({"type": "error", "reason": "invalid"}, addr)
                return
            if expires <= now:
                self.sock.send({"type": "error", "reason": "expired"}, addr)
                return
            try:
                seq_value = int(msg.get("seq", "1"))
            except (TypeError, ValueError):
                seq_value = 0
            if seq_value < 1:
                self.sock.send({"type": "error", "reason": "invalid"}, addr)
                return
            if nid in self.revocations and seq_value <= self.revocations[nid]:
                self.sock.send({"type": "error", "reason": "revoked"}, addr)
                return
            if nid not in self.records and len(self.records) >= MAX_RECORDS:
                self.sock.send({"type": "error", "reason": "quota"}, addr)
                return
            self.records[nid] = {
                "type": "record",
                "node_id": nid,
                "seq": str(seq_value),
                "issued_at": str(issued),
                "expires_at": str(expires),
                "candidates": candidates,
            }
            self.record_sources[nid] = addr
            self.sock.send(
                {
                    "type": "registered",
                    "ttl_seconds": DEFAULT_TTL,
                    "observed": {"address": addr[0], "port": addr[1]},
                },
                addr,
            )
        elif kind == "lookup":
            peer = msg.get("peer")
            record = self.records.get(peer)
            if record is not None:
                try:
                    expires = int(record.get("expires_at", "0"))
                except (TypeError, ValueError):
                    expires = 0
                if expires <= int(time.time()):
                    self.records.pop(peer, None)
                    self.record_sources.pop(peer, None)
                    record = None
            if record is None:
                self.sock.send({"type": "not_found"}, addr)
            else:
                self.sock.send(record, addr)
        elif kind == "revoke":
            nid = msg.get("node_id")
            record = self.records.get(nid)
            try:
                seq_value = int(msg.get("seq"))
            except (TypeError, ValueError):
                seq_value = None
            if (
                record is None
                or seq_value is None
                or self.record_sources.get(nid) != addr
                or seq_value != int(record.get("seq", "0"))
            ):
                self.sock.send({"type": "error", "reason": "forbidden"}, addr)
                return
            self.revocations[nid] = max(self.revocations.get(nid, 0), seq_value)
            self.records.pop(nid, None)
            self.record_sources.pop(nid, None)
            self.sock.send({"type": "revoked", "node_id": nid, "seq": str(seq_value)}, addr)
        elif kind == "tunnel_listen":
            nid = msg.get("node_id")
            if not valid_id(nid) or self.attached.get(nid) != addr:
                self.sock.send({"type": "error", "reason": "forbidden"}, addr)
                return
            if nid not in self.tunnel_listeners and len(self.tunnel_listeners) >= MAX_ATTACHED:
                self.sock.send({"type": "error", "reason": "quota"}, addr)
                return
            self.tunnel_listeners[nid] = addr
            self.sock.send({"type": "tunnel_listened", "node_id": nid}, addr)
        elif kind == "tunnel_open":
            self._tunnel_open(msg, addr)
        elif kind == "tunnel_join":
            self._tunnel_join(msg, addr)
        elif kind == "attach":
            nid = msg.get("node_id")
            if not valid_id(nid):
                return
            existing = self.attached.get(nid)
            if existing is not None and existing != addr:
                self.sock.send({"type": "error", "reason": "forbidden"}, addr)
                return
            if existing is None and len(self.attached) >= MAX_ATTACHED:
                self.sock.send({"type": "error", "reason": "quota"}, addr)
                return
            self.attached[nid] = addr
            self.sock.send({"type": "attached", "node_id": nid}, addr)
        elif kind == "allocate":
            sid = msg.get("session")
            initiator, peer = msg.get("initiator"), msg.get("peer")
            if (
                not valid_session(sid)
                or initiator not in self.attached
                or peer not in self.attached
            ):
                self.sock.send({"type": "error", "session": sid, "reason": "unattached"}, addr)
                return
            try:
                quota = min(int(msg.get("quota_bytes", MAX_SESSION_QUOTA)), MAX_SESSION_QUOTA)
            except (TypeError, ValueError):
                quota = MAX_SESSION_QUOTA
            if quota <= 0:
                self.sock.send({"type": "error", "session": sid, "reason": "quota"}, addr)
                return
            if sid in self.sessions:
                self.sock.send({"type": "error", "session": sid, "reason": "session"}, addr)
                return
            if len(self.sessions) >= MAX_SESSIONS:
                self.sock.send({"type": "error", "session": sid, "reason": "quota"}, addr)
                return
            self.sessions[sid] = {
                "a": initiator,
                "b": peer,
                "bytes": 0,
                "quota": quota,
                "expires": time.monotonic() + MAX_SESSION_TTL,
            }
            self.sock.send(
                {
                    "type": "allocated",
                    "session": sid,
                    "expires_at": str(int(time.time()) + MAX_SESSION_TTL),
                },
                addr,
            )
        elif kind == "data":
            sid = msg.get("session")
            session = self.sessions.get(sid)
            sender = msg.get("from")
            if not session or sender not in (session["a"], session["b"]):
                self.sock.send({"type": "error", "session": sid, "reason": "session"}, addr)
                return
            if self.attached.get(sender) != addr:
                self.sock.send({"type": "error", "session": sid, "reason": "forbidden"}, addr)
                return
            if time.monotonic() >= session.get("expires", 0):
                self.sessions.pop(sid, None)
                self.sock.send({"type": "error", "session": sid, "reason": "expired"}, addr)
                return
            payload = msg.get("payload")
            size = len(json.dumps(payload, separators=(",", ":")).encode())
            if size > MAX_PAYLOAD_BYTES or session["bytes"] + size > session["quota"]:
                self.sock.send({"type": "error", "session": sid, "reason": "quota"}, addr)
                return
            session["bytes"] += size
            target = session["b"] if sender == session["a"] else session["a"]
            self.sock.send(
                {"type": "data", "session": sid, "from": sender, "payload": payload},
                self.attached[target],
            )


class Node:
    def __init__(self, node_id, bind, secret):
        self.node_id = node_id
        self.secret = secret.encode()
        self.sock = Sock(bind)
        self.port = self.sock.addr[1]
        self.inbox = queue.Queue()
        self.results = {}
        self.stopped = threading.Event()
        self.thread = threading.Thread(target=self._reader, daemon=True)
        self.thread.start()

    def _reader(self):
        while not self.stopped.is_set():
            got = self.sock.recv(0.1)
            if got:
                self.inbox.put(got)

    def sign(self, op_id, value):
        return hmac.new(
            self.secret, f"{self.node_id}|{op_id}|{value}".encode(), hashlib.sha256
        ).hexdigest()

    def apply(self, op_id, payload):
        if op_id not in self.results:
            value = f"{self.node_id}:{(payload or {}).get('cmd')}"
            self.results[op_id] = {
                "type": "op_result",
                "op_id": op_id,
                "authority": self.node_id,
                "value": value,
                "proof": self.sign(op_id, value),
            }
        return self.results[op_id]

    def _handle_local(self, msg, addr):
        kind = msg.get("type")
        if kind == "probe":
            self.sock.send(
                {"type": "probe_ack", "nonce": msg.get("nonce"), "node_id": self.node_id}, addr
            )
            return True
        if kind == "op" and isinstance(msg.get("op_id"), str):
            self.sock.send(self.apply(msg["op_id"], msg.get("payload") or {}), addr)
            return True
        if kind == "data":
            payload = msg.get("payload")
            if (
                isinstance(payload, dict)
                and payload.get("type") == "op"
                and isinstance(payload.get("op_id"), str)
            ):
                reply = self.apply(payload["op_id"], payload.get("payload") or {})
                self.sock.send(
                    {
                        "type": "data",
                        "session": msg.get("session"),
                        "from": self.node_id,
                        "payload": reply,
                    },
                    addr,
                )
                return True
        return False

    def wait(self, predicate, timeout):
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            remaining = max(0.01, deadline - time.monotonic())
            try:
                msg, addr = self.inbox.get(timeout=min(0.05, remaining))
            except queue.Empty:
                continue
            if not isinstance(msg, dict):
                continue
            if self._handle_local(msg, addr):
                continue
            if predicate(msg, addr):
                return msg
        return None

    def serve_forever(self):
        while not self.stopped.is_set():
            try:
                msg, addr = self.inbox.get(timeout=0.2)
            except queue.Empty:
                continue
            if isinstance(msg, dict):
                self._handle_local(msg, addr)

    def close(self):
        self.stopped.set()
        self.sock.close()

    def attach(self, relay_addr):
        self.sock.send({"type": "attach", "node_id": self.node_id}, relay_addr)
        return self.wait(
            lambda msg, _: msg.get("type") == "attached" and msg.get("node_id") == self.node_id,
            1.0,
        )

    def register(self, server_addr, record_candidates, seq=1):
        now = int(time.time())
        self.sock.send(
            {
                "type": "register",
                "node_id": self.node_id,
                "seq": str(seq),
                "issued_at": str(now),
                "expires_at": str(now + DEFAULT_TTL),
                "candidates": record_candidates,
            },
            server_addr,
        )
        return self.wait(lambda msg, _: msg.get("type") == "registered", 1.0)

    def lookup(self, server_addr, peer):
        self.sock.send({"type": "lookup", "peer": peer}, server_addr)
        return self.wait(
            lambda msg, _: msg.get("type") == "record" and msg.get("node_id") == peer, 1.0
        )

    def verify(self, rec, op_id, authority):
        if (
            rec.get("type") != "op_result"
            or rec.get("op_id") != op_id
            or rec.get("authority") != authority
        ):
            return False
        value = rec.get("value")
        expected = hmac.new(
            self.secret, f"{authority}|{op_id}|{value}".encode(), hashlib.sha256
        ).hexdigest()
        return hmac.compare_digest(str(rec.get("proof", "")), expected)

    def probe(self, addr):
        nonce = secrets.token_hex(8)
        self.sock.send({"type": "probe", "nonce": nonce}, addr)
        return bool(
            self.wait(
                lambda msg, from_addr: msg.get("type") == "probe_ack"
                and msg.get("nonce") == nonce
                and same_endpoint(from_addr, addr),
                PROBE_TIMEOUT,
            )
        )

    def perform(self, record, peer_id, text):
        accepted, rejected = [], []
        for c in record.get("candidates", []):
            (accepted if control_candidate_ok(c) else rejected).append(c)
        accepted.sort(
            key=lambda c: (
                SCOPE_RANK[c["scope"]],
                -int(c["priority"]),
                -int(c["generation"]),
                c["address"],
                int(c["port"]),
            )
        )
        op_id = secrets.token_hex(8)

        def direct_attempt(c):
            try:
                addr = resolve_endpoint(c["address"], int(c["port"]))
            except OSError:
                return None
            if not self.probe(addr):
                return None
            self.sock.send({"type": "op", "op_id": op_id, "payload": {"cmd": text}}, addr)
            reply = self.wait(
                lambda msg, from_addr: same_endpoint(from_addr, addr)
                and msg.get("type") == "op_result"
                and msg.get("op_id") == op_id,
                OP_TIMEOUT,
            )
            if reply is None:
                return {"status": "unknown", "path": "direct", "scope": c["scope"], "rejected": rejected}
            if not self.verify(reply, op_id, peer_id):
                return {"status": "rejected", "path": "direct", "scope": c["scope"], "rejected": rejected}
            return {"status": "ok", "path": "direct", "scope": c["scope"], "result": reply, "rejected": rejected}

        for c in accepted:
            if c["scope"] == "relay":
                continue
            outcome = direct_attempt(c)
            if outcome is not None:
                return outcome

        for c in accepted:
            if c["scope"] != "relay":
                continue
            try:
                relay_addr = resolve_endpoint(c["address"], int(c["port"]))
            except OSError:
                continue
            session = f"{self.node_id}.{op_id}.relay"
            self.sock.send(
                {
                    "type": "allocate",
                    "session": session,
                    "initiator": self.node_id,
                    "peer": peer_id,
                    "quota_bytes": 65536,
                },
                relay_addr,
            )
            alloc = self.wait(
                lambda msg, _: msg.get("session") == session
                and msg.get("type") in ("allocated", "error"),
                ALLOC_TIMEOUT,
            )
            if alloc is None or alloc.get("type") == "error":
                continue
            self.sock.send(
                {
                    "type": "data",
                    "session": session,
                    "from": self.node_id,
                    "payload": {"type": "op", "op_id": op_id, "payload": {"cmd": text}},
                },
                relay_addr,
            )
            reply = self.wait(
                lambda msg, _: msg.get("type") == "data"
                and msg.get("session") == session
                and isinstance(msg.get("payload"), dict)
                and msg["payload"].get("type") == "op_result"
                and msg["payload"].get("op_id") == op_id,
                OP_TIMEOUT,
            )
            if reply is None:
                return {"status": "unknown", "path": "relay", "rejected": rejected}
            inner = reply["payload"]
            if not self.verify(inner, op_id, peer_id):
                return {"status": "rejected", "path": "relay", "rejected": rejected}
            return {"status": "ok", "path": "relay", "result": inner, "rejected": rejected}
        return {"status": "unreachable", "path": None, "rejected": rejected}


def build_candidates(host, port, no_direct, extra):
    candidates = []
    if not no_direct:
        hosts = local_ipv4_addresses() if host in ("0.0.0.0", "::") else [host]
        for address in hosts:
            item = classify_candidate(address, port, 250, 1)
            if item and item not in candidates:
                candidates.append(item)
    for entry in extra:
        advertise_port = port
        advertise_address = entry
        if entry.startswith("["):
            advertise_address, advertise_port = parse_host_port(entry, allow_zero=False)
        elif entry.count(":") == 1 and entry.rsplit(":", 1)[1].isdigit():
            advertise_address, advertise_port = parse_host_port(entry, allow_zero=False)
        item = classify_candidate(advertise_address, advertise_port, 230, 1)
        if item is None:
            raise ValueError(f"cannot advertise address {entry!r}")
        if item not in candidates:
            candidates.append(item)
    return candidates


def load_invite(value):
    if value.startswith("@"):
        with open(value[1:], "r", encoding="utf-8") as handle:
            value = handle.read()
    invite = json.loads(value)
    if not isinstance(invite, dict) or not isinstance(invite.get("candidates"), list):
        raise ValueError("invite must be a JSON object with candidates[]")
    return invite


def cmd_serve(args):
    host, port = parse_host_port(args.listen)
    server = ZeroConfigServer((host, port))
    event = {
        "profile": PROFILE,
        "event": "listening",
        "listen": f"{host}:{server.addr[1]}",
        "port": server.addr[1],
        "lan": local_ipv4_addresses() if host in ("0.0.0.0", "") else [host],
    }
    print(json.dumps(event), flush=True)
    try:
        server.run()
    except KeyboardInterrupt:
        server.stopped = True
    return 0


def cmd_node(args):
    if not valid_id(args.id):
        print(json.dumps({"event": "error", "error": "invalid --id"}), flush=True)
        return 2
    host, port = parse_host_port(args.listen)
    node = Node(args.id, (host, port), args.secret)
    extra = [part.strip() for part in (args.advertise or "").split(",") if part.strip()]
    try:
        if args.peer_invite:
            try:
                invite = load_invite(args.peer_invite)
            except (OSError, ValueError) as error:
                print(json.dumps({"event": "error", "error": f"bad invite: {error}"}), flush=True)
                return 2
            if invite.get("profile") != PROFILE:
                print(json.dumps({"event": "error", "error": "invite profile mismatch"}), flush=True)
                return 2
            target = args.peer or invite.get("node_id")
            if not valid_id(target):
                print(json.dumps({"event": "error", "error": "invite has no valid node_id"}), flush=True)
                return 2
            for c in invite["candidates"]:
                if isinstance(c, dict) and c.get("scope") == "relay":
                    try:
                        node.attach(resolve_endpoint(c["address"], int(c["port"])))
                    except (OSError, ValueError, KeyError):
                        pass
            outcome = node.perform(invite, target, args.text)
            outcome.update({"event": "result", "from": args.id, "to": target, "text": args.text, "mode": "invite"})
            print(json.dumps(outcome, ensure_ascii=False), flush=True)
            return 0 if outcome["status"] == "ok" else 1

        servers_text = args.rendezvous or args.relay
        relays_text = args.relay or args.rendezvous
        if not servers_text:
            print(json.dumps({"event": "error", "error": "need --rendezvous, --relay or --peer-invite"}), flush=True)
            return 2
        server_addrs = parse_endpoint_list(servers_text)
        relay_addrs = parse_endpoint_list(relays_text)
        if not server_addrs:
            print(json.dumps({"event": "error", "error": "no server endpoint"}), flush=True)
            return 2
        for relay_addr in relay_addrs:
            node.attach(relay_addr)

        try:
            candidates = build_candidates(host, node.port, args.no_direct, extra)
        except ValueError as error:
            print(json.dumps({"event": "error", "error": str(error)}), flush=True)
            return 2
        for index, relay_addr in enumerate(relay_addrs):
            relay_ip = str(ipaddress.ip_address(relay_addr[0]))
            candidates.append(cand("relay", relay_ip, relay_addr[1], max(0, 50 - index), 1))

        replies = [node.register(server_addr, candidates, 1) for server_addr in server_addrs]
        if not any(replies):
            print(json.dumps({"event": "error", "error": "rendezvous register failed"}), flush=True)
            return 1

        observed = next((reply["observed"] for reply in replies if reply and reply.get("observed")), None)
        if observed and not args.no_direct:
            observed_ip = str(ipaddress.ip_address(observed["address"]))
            if not any(
                c["address"] == observed_ip and int(c["port"]) == int(observed["port"])
                for c in candidates
            ):
                extra_candidate = classify_candidate(observed_ip, int(observed["port"]), 240, 1)
                if extra_candidate:
                    candidates.append(extra_candidate)
                    for server_addr in server_addrs:
                        node.register(server_addr, candidates, 2)

        now = int(time.time())
        invite = {
            "profile": PROFILE,
            "node_id": args.id,
            "issued_at": str(now),
            "expires_at": str(now + DEFAULT_TTL),
            "candidates": candidates,
        }
        print(
            json.dumps(
                {
                    "event": "ready",
                    "profile": PROFILE,
                    "node_id": args.id,
                    "listen_port": node.port,
                    "candidates": candidates,
                    "invite": invite,
                    "mode": "send" if args.peer else "responder",
                }
            ),
            flush=True,
        )
        if args.revoke:
            node.sock.send(
                {"type": "revoke", "node_id": args.id, "seq": args.revoke_seq},
                server_addrs[0],
            )
            reply = node.wait(lambda msg, _: msg.get("type") in ("revoked", "error"), 1.0)
            print(json.dumps({"event": "revoke", "node_id": args.id, "reply": reply}), flush=True)
            return 0 if reply and reply.get("type") == "revoked" else 1
        if not args.peer:
            try:
                node.serve_forever()
            except KeyboardInterrupt:
                pass
            return 0
        record = None
        for server_addr in server_addrs:
            record = node.lookup(server_addr, args.peer)
            if record is not None:
                break
        if record is None:
            print(json.dumps({"event": "error", "error": "peer not found", "peer": args.peer}), flush=True)
            return 1
        outcome = node.perform(record, args.peer, args.text)
        outcome.update({"event": "result", "from": args.id, "to": args.peer, "text": args.text})
        print(json.dumps(outcome, ensure_ascii=False), flush=True)
        return 0 if outcome["status"] == "ok" else 1
    finally:
        node.close()


def build_parser():
    parser = argparse.ArgumentParser(description="WRP zero-config connectivity prototype")
    sub = parser.add_subparsers(dest="command", required=True)

    serve = sub.add_parser("serve", help="run rendezvous + relay on one UDP port")
    serve.add_argument("--listen", default="0.0.0.0:9000", help="HOST:PORT to bind")
    serve.set_defaults(func=cmd_serve)

    node = sub.add_parser("node", help="register a node and optionally message a peer")
    node.add_argument("--id", required=True, help="node id (1-32 chars: letters, digits, _ . -)")
    node.add_argument("--listen", default="0.0.0.0:0", help="HOST:PORT to bind")
    node.add_argument("--rendezvous", help="comma-separated rendezvous HOST:PORT list")
    node.add_argument("--relay", help="comma-separated relay HOST:PORT list (defaults to --rendezvous)")
    node.add_argument("--peer", help="peer node id to message")
    node.add_argument("--peer-invite", help="offline invite JSON or @file (skips rendezvous lookup)")
    node.add_argument("--advertise", help="comma-separated extra addresses to advertise")
    node.add_argument("--text", default="hello", help="text for --peer")
    node.add_argument("--secret", default=os.environ.get("WRP_ZEROCONF_SECRET", DEFAULT_SECRET))
    node.add_argument("--no-direct", action="store_true", help="advertise only relay candidates")
    node.add_argument("--revoke", action="store_true", help="revoke this node's record and exit")
    node.add_argument("--revoke-seq", default="1", help="seq of the record being revoked")
    node.set_defaults(func=cmd_node)
    return parser


def main():
    args = build_parser().parse_args()
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
