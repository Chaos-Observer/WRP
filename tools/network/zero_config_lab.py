#!/usr/bin/env python3
"""Loopback zero-configuration connectivity lab (ZC prototype).

Exercises the rendezvous / probe / relay-fallback / original-key recovery flow
described in docs/current/architecture/network.md using real UDP sockets
on 127.0.0.1.

Scope: loopback lab prototype only. It is not a production relay or
rendezvous, provides no TLS/QUIC or record-signature verification, does not
implement real NAT traversal, and proves no public IPv4/IPv6 reachability.
Loopback addresses are accepted for near-local and relay scopes only in this
harness; production record validation lives in
crates/wrp-protocol/src/connectivity.rs and conformance/node/check_zero_config_v1.mjs.
"""
import hashlib
import hmac
import ipaddress
import json
import secrets
import select
import socket
import sys
import threading
import time

PROFILE = "wrp-zero-config/1"
SCOPE_RANK = {"global-v6": 0, "ipv4": 1, "near-local": 2, "relay": 3}
SECRET = b"loopback-lab-test-secret"
PROBE_TIMEOUT = 0.2
RELAY_ALLOC_TIMEOUT = 0.3
OP_TIMEOUT = 0.7


class Udp:
    def __init__(self):
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.bind(("127.0.0.1", 0))
        self.addr = self.sock.getsockname()

    def send(self, obj, addr):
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
        try:
            return json.loads(data.decode()), addr
        except (UnicodeDecodeError, json.JSONDecodeError):
            return None

    def close(self):
        try:
            self.sock.close()
        except OSError:
            pass


def cand(scope, address, port, priority=100, generation=1):
    return {
        "scope": scope,
        "address": address,
        "port": str(port),
        "priority": str(priority),
        "generation": str(generation),
    }


def candidate_ok(c):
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
        return ip.version == 4 and not (
            ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_multicast
            or ip.is_reserved or ip.is_unspecified or not ip.is_global
        )
    if scope == "global-v6":
        if ip.version != 6 or ip.is_loopback:
            return False
        first = int(ip) >> 120
        return (first & 0xE0) == 0x20 and not ip.is_private and not ip.is_reserved
    if scope == "near-local":
        return ip.is_private or ip.is_link_local or ip.is_loopback
    if scope == "relay":
        return ip.is_loopback or ip.is_global
    return False


class Rendezvous(threading.Thread):
    def __init__(self):
        super().__init__(daemon=True)
        self.udp = Udp()
        self.addr = self.udp.addr
        self.records = {}
        self.lookups = 0
        self.stopped = threading.Event()

    def run(self):
        while not self.stopped.is_set():
            got = self.udp.recv(0.05)
            if not got:
                continue
            msg, addr = got
            kind = msg.get("type")
            if kind == "register":
                self.records[msg["node_id"]] = msg["candidates"]
                self.udp.send({"type": "registered"}, addr)
            elif kind == "lookup":
                self.lookups += 1
                cands = self.records.get(msg["peer"])
                if cands is None:
                    self.udp.send({"type": "not_found"}, addr)
                else:
                    self.udp.send({"type": "record", "node_id": msg["peer"], "candidates": cands}, addr)

    def stop(self):
        self.stopped.set()
        self.join(2)
        self.udp.close()


class Relay(threading.Thread):
    def __init__(self, quota=4096):
        super().__init__(daemon=True)
        self.udp = Udp()
        self.addr = self.udp.addr
        self.quota = quota
        self.attached = {}
        self.sessions = {}
        self.drop_reply_once = False
        self.forge = False
        self.rejected = 0
        self.forwards = 0
        self.alive = True
        self.stopped = threading.Event()

    def run(self):
        while not self.stopped.is_set():
            got = self.udp.recv(0.05)
            if not got:
                continue
            msg, addr = got
            kind = msg.get("type")
            if kind == "attach":
                self.attached[msg["node_id"]] = addr
                self.udp.send({"type": "attached", "node_id": msg["node_id"]}, addr)
            elif kind == "allocate":
                sid = msg.get("session")
                a, b = msg.get("initiator"), msg.get("peer")
                if a not in self.attached or b not in self.attached:
                    self.rejected += 1
                    self.udp.send({"type": "error", "session": sid, "reason": "unattached"}, addr)
                    continue
                if sid not in self.sessions:
                    limit = min(int(msg.get("quota", self.quota)), self.quota)
                    self.sessions[sid] = {"a": a, "b": b, "bytes": 0, "quota": limit}
                self.udp.send({"type": "allocated", "session": sid}, addr)
            elif kind == "data":
                sid = msg.get("session")
                session = self.sessions.get(sid)
                sender = msg.get("from")
                if not session or sender not in (session["a"], session["b"]):
                    self.rejected += 1
                    self.udp.send({"type": "error", "session": sid, "reason": "session"}, addr)
                    continue
                payload = msg.get("payload")
                target = session["b"] if sender == session["a"] else session["a"]
                if isinstance(payload, dict) and payload.get("type") == "op" and self.forge:
                    forged = {
                        "type": "op_result",
                        "op_id": payload.get("op_id"),
                        "authority": target,
                        "value": "forged",
                        "proof": "00" * 32,
                    }
                    self.udp.send(
                        {"type": "data", "session": sid, "from": target, "payload": forged},
                        self.attached[sender],
                    )
                    continue
                size = len(json.dumps(payload, separators=(",", ":")).encode())
                if session["bytes"] + size > session["quota"]:
                    self.rejected += 1
                    self.udp.send({"type": "error", "session": sid, "reason": "quota"}, addr)
                    continue
                session["bytes"] += size
                self.forwards += 1
                if isinstance(payload, dict) and payload.get("type") == "op_result" and self.drop_reply_once:
                    self.drop_reply_once = False
                    continue
                self.udp.send(
                    {"type": "data", "session": sid, "from": sender, "payload": payload},
                    self.attached[target],
                )

    def stop(self):
        self.alive = False
        self.stopped.set()
        self.join(2)
        self.udp.close()


class Authority(threading.Thread):
    def __init__(self, node_id, secret):
        super().__init__(daemon=True)
        self.node_id = node_id
        self.secret = secret
        self.udp = Udp()
        self.addr = self.udp.addr
        self.rep = Udp()
        self.results = {}
        self.apply_count = {}
        self.respond_probes = True
        self.stopped = threading.Event()

    def attach(self, relay):
        self.rep.send({"type": "attach", "node_id": self.node_id}, relay.addr)
        deadline = time.monotonic() + 1.0
        while time.monotonic() < deadline:
            got = self.rep.recv(0.05)
            if got and got[0].get("type") == "attached":
                return True
        return False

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
            self.apply_count[op_id] = 1
        return self.results[op_id]

    def _respond(self, msg, reply):
        kind = msg.get("type")
        if kind == "probe" and self.respond_probes:
            reply({"type": "probe_ack", "nonce": msg.get("nonce"), "node_id": self.node_id})
        elif kind == "op":
            reply(self.apply(msg["op_id"], msg.get("payload") or {}))

    def run(self):
        while not self.stopped.is_set():
            try:
                ready, _, _ = select.select([self.udp.sock, self.rep.sock], [], [], 0.05)
            except (OSError, ValueError):
                break
            for sock in ready:
                if sock is self.rep.sock:
                    got = self.rep.recv(0.01)
                    if not got:
                        continue
                    msg, addr = got
                    if msg.get("type") == "data":
                        session = msg.get("session")
                        self._respond(
                            msg.get("payload") or {},
                            lambda out, s=session, a=addr: self.rep.send(
                                {"type": "data", "session": s, "from": self.node_id, "payload": out}, a
                            ),
                        )
                else:
                    got = self.udp.recv(0.01)
                    if not got:
                        continue
                    msg, addr = got
                    self._respond(msg, lambda out, a=addr: self.udp.send(out, a))

    def stop(self):
        self.stopped.set()
        self.join(2)
        self.udp.close()
        self.rep.close()


class Client:
    def __init__(self, node_id, secret, rendezvous, relays):
        self.node_id = node_id
        self.secret = secret
        self.rendezvous = rendezvous
        self.udp = Udp()
        self.rep = Udp()
        self.relays = {relay.addr: relay for relay in relays}
        self.cache = {}
        self.last_rejected = []
        for relay in relays:
            self._attach(relay)

    def _attach(self, relay):
        self.rep.send({"type": "attach", "node_id": self.node_id}, relay.addr)
        deadline = time.monotonic() + 1.0
        while time.monotonic() < deadline:
            got = self.rep.recv(0.05)
            if got and got[0].get("type") == "attached":
                return True
        return False

    def register(self, node_id, candidates):
        self.udp.send(
            {"type": "register", "node_id": node_id, "candidates": candidates}, self.rendezvous.addr
        )
        deadline = time.monotonic() + 1.0
        while time.monotonic() < deadline:
            got = self.udp.recv(0.05)
            if got and got[0].get("type") == "registered":
                return True
        return False

    def lookup(self, peer):
        self.udp.send({"type": "lookup", "peer": peer}, self.rendezvous.addr)
        deadline = time.monotonic() + 0.5
        while time.monotonic() < deadline:
            got = self.udp.recv(0.05)
            if got and got[0].get("type") == "record" and got[0].get("node_id") == peer:
                record = got[0]
                self.cache[peer] = record
                return record
        return None

    def validate(self, record):
        accepted, rejected = [], []
        for c in record.get("candidates", []):
            (accepted if candidate_ok(c) else rejected).append(c)
        accepted.sort(
            key=lambda c: (
                SCOPE_RANK[c["scope"]],
                -int(c["priority"]),
                -int(c["generation"]),
                c["address"],
                int(c["port"]),
            )
        )
        self.last_rejected = rejected
        return accepted, rejected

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
        self.udp.send({"type": "probe", "nonce": nonce}, addr)
        deadline = time.monotonic() + PROBE_TIMEOUT
        while time.monotonic() < deadline:
            got = self.udp.recv(0.05)
            if got and got[0].get("type") == "probe_ack" and got[0].get("nonce") == nonce:
                return True
        return False

    def _wait_direct_result(self, op_id, authority):
        deadline = time.monotonic() + OP_TIMEOUT
        while time.monotonic() < deadline:
            got = self.udp.recv(0.05)
            if not got:
                continue
            msg, _ = got
            if msg.get("type") == "op_result" and msg.get("op_id") == op_id:
                if self.verify(msg, op_id, authority):
                    return msg
                return "rejected"
        return None

    def _relay_attempt(self, relay, record_candidate, op_id, payload, authority):
        session = f"{self.node_id}>{op_id}>relay-{relay.addr[1]}"
        self.rep.send(
            {"type": "allocate", "session": session, "initiator": self.node_id, "peer": authority},
            relay.addr,
        )
        deadline = time.monotonic() + RELAY_ALLOC_TIMEOUT
        allocated = False
        while time.monotonic() < deadline:
            got = self.rep.recv(0.05)
            if not got:
                continue
            msg, _ = got
            if msg.get("type") == "allocated" and msg.get("session") == session:
                allocated = True
                break
            if msg.get("type") == "error" and msg.get("session") == session:
                return {"status": "relay_rejected", "reason": msg.get("reason")}
        if not allocated:
            return {"status": "relay_unavailable"}
        self.rep.send(
            {
                "type": "data",
                "session": session,
                "from": self.node_id,
                "payload": {"type": "op", "op_id": op_id, "payload": payload},
            },
            relay.addr,
        )
        deadline = time.monotonic() + OP_TIMEOUT
        while time.monotonic() < deadline:
            got = self.rep.recv(0.05)
            if not got:
                continue
            msg, _ = got
            if msg.get("type") == "error" and msg.get("session") == session:
                return {"status": "relay_rejected", "reason": msg.get("reason")}
            if msg.get("type") == "data" and msg.get("session") == session:
                inner = msg.get("payload") or {}
                if inner.get("type") == "op_result" and inner.get("op_id") == op_id:
                    if self.verify(inner, op_id, authority):
                        return {"status": "ok", "result": inner}
                    return {"status": "rejected"}
        return {"status": "unknown"}

    def perform(self, record, op_id, payload, authority, allow_relay=True):
        accepted, rejected = self.validate(record)
        for c in accepted:
            if c["scope"] == "relay":
                continue
            addr = (c["address"], int(c["port"]))
            if not self.probe(addr):
                continue
            self.udp.send({"type": "op", "op_id": op_id, "payload": payload}, addr)
            result = self._wait_direct_result(op_id, authority)
            if result == "rejected":
                return {"status": "rejected", "path": c["scope"], "rejected": rejected}
            if result is None:
                return {"status": "unknown", "path": c["scope"], "rejected": rejected}
            return {"status": "ok", "path": c["scope"], "result": result, "rejected": rejected}
        if not allow_relay:
            return {"status": "unreachable", "rejected": rejected}
        last = "unreachable"
        for c in accepted:
            if c["scope"] != "relay":
                continue
            relay = self.relays.get((c["address"], int(c["port"])))
            if relay is None or not relay.alive:
                last = "relay_unavailable"
                continue
            outcome = self._relay_attempt(relay, c, op_id, payload, authority)
            if outcome["status"] == "ok":
                return {"status": "ok", "path": "relay", "result": outcome["result"], "rejected": rejected}
            if outcome["status"] == "rejected":
                return {"status": "rejected", "path": "relay", "rejected": rejected}
            if outcome["status"] == "unknown":
                return {"status": "unknown", "path": "relay", "rejected": rejected}
            last = outcome["status"]
        return {"status": last, "rejected": rejected}

    def close(self):
        self.udp.close()
        self.rep.close()


def cleanup(*items):
    for item in reversed(items):
        if item is None:
            continue
        if hasattr(item, "close"):
            item.close()
        elif hasattr(item, "stop"):
            item.stop()


def scenario_direct_path_selected():
    rv, r1 = Rendezvous(), Relay()
    r1.start()
    rv.start()
    b = Authority("b" * 16, SECRET)
    b.start()
    b.attach(r1)
    a = Client("a" * 16, SECRET, rv, [r1])
    try:
        record_candidates = [cand("near-local", "127.0.0.1", b.addr[1], 250, 1)]
        a.register(b.node_id, record_candidates)
        record = a.lookup(b.node_id)
        if not record:
            return False, {"error": "record not found"}
        out = a.perform(record, "op-direct-1", {"cmd": "gather"}, b.node_id)
        ok = (
            out["status"] == "ok"
            and out["path"] == "near-local"
            and b.apply_count.get("op-direct-1") == 1
        )
        return ok, {"status": out["status"], "path": out.get("path"), "applied": b.apply_count.get("op-direct-1")}
    finally:
        cleanup(a, b, r1, rv)


def scenario_punch_failure_falls_back_to_relay():
    rv, r1, hole = Rendezvous(), Relay(), Udp()
    r1.start()
    rv.start()
    b = Authority("b" * 16, SECRET)
    b.start()
    b.attach(r1)
    a = Client("a" * 16, SECRET, rv, [r1])
    try:
        record_candidates = [
            cand("near-local", "127.0.0.1", hole.addr[1], 250, 1),
            cand("relay", "127.0.0.1", r1.addr[1], 50, 1),
        ]
        a.register(b.node_id, record_candidates)
        record = a.lookup(b.node_id)
        out = a.perform(record, "op-relay-1", {"cmd": "gather"}, b.node_id)
        ok = (
            out["status"] == "ok"
            and out["path"] == "relay"
            and r1.forwards > 0
            and b.apply_count.get("op-relay-1") == 1
        )
        return ok, {"status": out["status"], "path": out.get("path"), "relay_forwards": r1.forwards}
    finally:
        cleanup(a, b, r1, rv, hole)


def scenario_poisoned_candidate_rejected():
    rv, r1, hole = Rendezvous(), Relay(), Udp()
    r1.start()
    rv.start()
    b = Authority("b" * 16, SECRET)
    b.start()
    b.attach(r1)
    a = Client("a" * 16, SECRET, rv, [r1])
    try:
        record_candidates = [
            cand("ipv4", "10.0.0.5", 7810, 200, 1),
            cand("near-local", "127.0.0.1", hole.addr[1], 250, 1),
            cand("relay", "127.0.0.1", r1.addr[1], 50, 1),
        ]
        a.register(b.node_id, record_candidates)
        record = a.lookup(b.node_id)
        out = a.perform(record, "op-poison-1", {"cmd": "gather"}, b.node_id)
        rejected_addrs = [c["address"] for c in out.get("rejected", [])]
        ok = (
            out["status"] == "ok"
            and out["path"] == "relay"
            and "10.0.0.5" in rejected_addrs
        )
        return ok, {"status": out["status"], "path": out.get("path"), "rejected": rejected_addrs}
    finally:
        cleanup(a, b, r1, rv, hole)


def scenario_relay_failover_original_key():
    rv, r1, r2, hole = Rendezvous(), Relay(), Relay(), Udp()
    r1.start()
    r2.start()
    rv.start()
    b = Authority("b" * 16, SECRET)
    b.start()
    b.attach(r1)
    b.attach(r2)
    a = Client("a" * 16, SECRET, rv, [r1, r2])
    try:
        record_candidates = [
            cand("near-local", "127.0.0.1", hole.addr[1], 250, 1),
            cand("relay", "127.0.0.1", r1.addr[1], 200, 1),
            cand("relay", "127.0.0.1", r2.addr[1], 100, 1),
        ]
        a.register(b.node_id, record_candidates)
        record = a.lookup(b.node_id)
        r1.drop_reply_once = True
        first = a.perform(record, "op-failover-7", {"cmd": "build"}, b.node_id)
        r1.stop()
        second = a.perform(record, "op-failover-7", {"cmd": "build"}, b.node_id)
        ok = (
            first["status"] == "unknown"
            and second["status"] == "ok"
            and second["path"] == "relay"
            and b.apply_count.get("op-failover-7") == 1
            and second["result"]["value"] == f"{b.node_id}:build"
        )
        return ok, {
            "first_status": first["status"],
            "second_status": second["status"],
            "applied_once": b.apply_count.get("op-failover-7") == 1,
        }
    finally:
        cleanup(a, b, r1, r2, rv, hole)


def scenario_relay_quota_rejects_new_session():
    rv, r1, hole = Rendezvous(), Relay(quota=400), Udp()
    r1.start()
    rv.start()
    b = Authority("b" * 16, SECRET)
    b.start()
    b.attach(r1)
    a = Client("a" * 16, SECRET, rv, [r1])
    try:
        record_candidates = [
            cand("near-local", "127.0.0.1", hole.addr[1], 250, 1),
            cand("relay", "127.0.0.1", r1.addr[1], 50, 1),
        ]
        a.register(b.node_id, record_candidates)
        record = a.lookup(b.node_id)
        first = a.perform(record, "op-q-1", {"cmd": "small"}, b.node_id)
        second = a.perform(record, "op-q-2", {"cmd": "big", "pad": "x" * 1000}, b.node_id)
        ok = (
            first["status"] == "ok"
            and second["status"] in ("unreachable", "relay_rejected")
            and r1.rejected >= 1
            and b.apply_count.get("op-q-1") == 1
        )
        return ok, {
            "first_status": first["status"],
            "second_status": second["status"],
            "relay_rejected": r1.rejected,
        }
    finally:
        cleanup(a, b, r1, rv, hole)


def scenario_rendezvous_offline_uses_cached_peer():
    rv, r1, hole = Rendezvous(), Relay(), Udp()
    r1.start()
    rv.start()
    b = Authority("b" * 16, SECRET)
    b.start()
    b.attach(r1)
    a = Client("a" * 16, SECRET, rv, [r1])
    try:
        record_candidates = [
            cand("near-local", "127.0.0.1", hole.addr[1], 250, 1),
            cand("relay", "127.0.0.1", r1.addr[1], 50, 1),
        ]
        a.register(b.node_id, record_candidates)
        record = a.lookup(b.node_id)
        rv.stop()
        fresh = a.lookup(b.node_id)
        out = a.perform(record, "op-offline-8", {"cmd": "continue"}, b.node_id)
        ok = fresh is None and out["status"] == "ok" and out["path"] == "relay"
        return ok, {"fresh_lookup": fresh is None, "status": out["status"], "path": out.get("path")}
    finally:
        cleanup(a, b, r1, rv, hole)


def scenario_forged_relay_reply_rejected():
    rv, r1, hole = Rendezvous(), Relay(), Udp()
    r1.forge = True
    r1.start()
    rv.start()
    b = Authority("b" * 16, SECRET)
    b.start()
    b.attach(r1)
    a = Client("a" * 16, SECRET, rv, [r1])
    try:
        record_candidates = [
            cand("near-local", "127.0.0.1", hole.addr[1], 250, 1),
            cand("relay", "127.0.0.1", r1.addr[1], 50, 1),
        ]
        a.register(b.node_id, record_candidates)
        record = a.lookup(b.node_id)
        out = a.perform(record, "op-forge-9", {"cmd": "transfer"}, b.node_id)
        ok = out["status"] == "rejected" and b.apply_count.get("op-forge-9", 0) == 0
        return ok, {"status": out["status"], "authority_applied": b.apply_count.get("op-forge-9", 0)}
    finally:
        cleanup(a, b, r1, rv, hole)


SCENARIOS = [
    ("ZC-loopback-direct-path", scenario_direct_path_selected),
    ("ZC-loopback-nat-fallback-relay", scenario_punch_failure_falls_back_to_relay),
    ("ZC-loopback-poison-rejected", scenario_poisoned_candidate_rejected),
    ("ZC-loopback-relay-failover-original-key", scenario_relay_failover_original_key),
    ("ZC-loopback-relay-quota-isolation", scenario_relay_quota_rejects_new_session),
    ("ZC-loopback-rendezvous-offline-cache", scenario_rendezvous_offline_uses_cached_peer),
    ("ZC-loopback-forged-reply-rejected", scenario_forged_relay_reply_rejected),
]


def main():
    results = []
    for name, fn in SCENARIOS:
        try:
            passed, detail = fn()
        except Exception as error:  # noqa: BLE001 - report every scenario failure
            passed, detail = False, {"exception": f"{type(error).__name__}: {error}"}
        results.append({"name": name, "passed": bool(passed), "detail": detail})
    report = {
        "profile": PROFILE,
        "passed": all(row["passed"] for row in results),
        "scenarios": len(results),
        "scope": "loopback UDP lab for rendezvous/probe/relay-fallback/original-key flow; not production relay, TLS/QUIC, real NAT traversal or public IPv4/IPv6 evidence",
        "results": results,
    }
    print(json.dumps(report, ensure_ascii=False, indent=2))
    return 0 if report["passed"] else 1


if __name__ == "__main__":
    sys.exit(main())
