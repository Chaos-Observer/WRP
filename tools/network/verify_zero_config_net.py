#!/usr/bin/env python3
"""Subprocess checks for the wrp-zero-config/1 two-machine prototype.

Scope: loopback/lab verification of tools/network/wrp_zeroconf.py paths (direct IPv4,
IPv6 loopback, dual-stack node, relay fallback, offline invite, multi-rendezvous
fallback). It provides no public-network, TLS/QUIC or production relay evidence.
"""
import itertools
import json
import os
import socket
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
TOOL = os.path.join(HERE, "wrp_zeroconf.py")


def free_port(family=socket.AF_INET, host="127.0.0.1"):
    probe = socket.socket(family, socket.SOCK_DGRAM)
    probe.bind((host, 0))
    port = probe.getsockname()[1]
    probe.close()
    return port


def spawn(args):
    process = subprocess.Popen(
        [sys.executable, TOOL] + args,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    line = process.stdout.readline()
    try:
        info = json.loads(line)
    except json.JSONDecodeError:
        info = {"raw": line, "stderr": process.stderr.read()}
    return process, info


_SEND_SEQUENCE = itertools.count(1)


def send(args):
    args = list(args)
    if "--id" in args:
        args[args.index("--id") + 1] = f"bob{next(_SEND_SEQUENCE)}"
    result = subprocess.run(
        [sys.executable, TOOL, "node"] + args,
        capture_output=True,
        text=True,
        timeout=30,
    )
    lines = [line for line in result.stdout.splitlines() if line.strip()]
    parsed = json.loads(lines[-1]) if lines else {"stderr": result.stderr}
    return result.returncode, parsed


def stop(processes):
    for process in processes:
        try:
            process.terminate()
            process.wait(3)
        except Exception:  # noqa: BLE001
            pass


def run_scenarios():
    results = []
    processes = []

    def record(name, ok, detail):
        results.append({"name": name, "passed": bool(ok), "detail": detail})

    try:
        port = free_port()
        server, _ = spawn(["serve", "--listen", f"127.0.0.1:{port}"])
        processes.append(server)

        # 1. IPv4 loopback direct (near-local)
        alice_port = free_port()
        alice, alice_info = spawn(
            ["node", "--id", "alice", "--listen", f"127.0.0.1:{alice_port}", "--rendezvous", f"127.0.0.1:{port}"]
        )
        processes.append(alice)
        rc, result = send(
            ["--id", "bob", "--rendezvous", f"127.0.0.1:{port}", "--peer", "alice", "--text", "v4-hello"]
        )
        record(
            "direct-ipv4-near-local",
            rc == 0 and result.get("status") == "ok" and result.get("path") == "direct",
            {"status": result.get("status"), "path": result.get("path"), "scope": result.get("scope")},
        )

        # 2. Offline invite (no rendezvous lookup by sender)
        rc, result = send(["--id", "bob", "--peer-invite", json.dumps(alice_info.get("invite")), "--text", "invite"])
        record(
            "offline-invite-direct",
            rc == 0 and result.get("status") == "ok" and result.get("mode") == "invite",
            {"status": result.get("status"), "path": result.get("path"), "mode": result.get("mode")},
        )

        # 3. Relay fallback via --no-direct peer, online and via invite
        stop([alice])
        processes.remove(alice)
        relay_port = free_port()
        relay_only, relay_info = spawn(
            [
                "node", "--id", "relay-alice", "--listen", f"127.0.0.1:{relay_port}",
                "--rendezvous", f"127.0.0.1:{port}", "--no-direct",
            ]
        )
        processes.append(relay_only)
        rc, online = send(
            ["--id", "bob", "--rendezvous", f"127.0.0.1:{port}", "--peer", "relay-alice", "--text", "relay"]
        )
        rc2, invited = send(["--id", "bob", "--peer-invite", json.dumps(relay_info.get("invite")), "--text", "relay-invite"])
        record(
            "relay-fallback",
            rc == 0 and online.get("path") == "relay" and rc2 == 0 and invited.get("path") == "relay",
            {"online": online.get("path"), "invite": invited.get("path")},
        )

        # 4. IPv6 loopback direct with IPv6 rendezvous/relay
        port6 = free_port(socket.AF_INET6, "::1")
        server6, _ = spawn(["serve", "--listen", f"[::1]:{port6}"])
        processes.append(server6)
        v6_port = free_port(socket.AF_INET6, "::1")
        v6_node, _ = spawn(
            ["node", "--id", "v6alice", "--listen", f"[::1]:{v6_port}", "--rendezvous", f"[::1]:{port6}"]
        )
        processes.append(v6_node)
        rc, result = send(
            ["--id", "bob", "--listen", f"[::1]:{free_port(socket.AF_INET6, '::1')}",
             "--rendezvous", f"[::1]:{port6}", "--peer", "v6alice", "--text", "v6"]
        )
        record(
            "direct-ipv6-loopback",
            rc == 0 and result.get("status") == "ok" and result.get("scope") == "near-local",
            {"status": result.get("status"), "path": result.get("path"), "scope": result.get("scope")},
        )

        # 5. Dual-stack IPv6 node on IPv4 rendezvous/relay, reached over IPv4
        dual_port = free_port()
        dual, dual_info = spawn(
            ["node", "--id", "dual", "--listen", f"[::]:{dual_port}", "--rendezvous", f"127.0.0.1:{port}"]
        )
        processes.append(dual)
        rc, result = send(
            ["--id", "bob", "--rendezvous", f"127.0.0.1:{port}", "--peer", "dual", "--text", "dual"]
        )
        record(
            "dual-stack-node-on-ipv4",
            rc == 0 and result.get("status") == "ok" and result.get("path") == "direct",
            {"status": result.get("status"), "path": result.get("path")},
        )

        # 5b. Revocation removes the record; later lookup fails
        revoke_port = free_port()
        revoked = subprocess.run(
            [
                sys.executable, TOOL, "node", "--id", "revokable",
                "--listen", f"127.0.0.1:{revoke_port}",
                "--rendezvous", f"127.0.0.1:{port}", "--revoke",
            ],
            capture_output=True, text=True, timeout=20,
        )
        revoke_lines = [json.loads(line) for line in revoked.stdout.splitlines() if line.strip()]
        revoke_reply = revoke_lines[-1] if revoke_lines else {}
        rc, result = send(
            ["--id", "bob", "--rendezvous", f"127.0.0.1:{port}", "--peer", "revokable", "--text", "x"]
        )
        record(
            "revocation-removes-record",
            revoked.returncode == 0
            and revoke_reply.get("event") == "revoke"
            and revoke_reply.get("reply", {}).get("type") == "revoked"
            and rc != 0
            and result.get("error") == "peer not found",
            {"revoke": revoke_reply.get("reply", {}).get("type"), "lookup_rc": rc},
        )

        # 5c. Python prototype tunnel forwarding (control plane + opaque data)
        def raw_socket():
            sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            sock.bind(("127.0.0.1", 0))
            return sock

        def raw_recv(sock, timeout=1.5):
            sock.settimeout(timeout)
            data, source = sock.recvfrom(65535)
            return json.loads(data.decode()), source

        control_a = raw_socket()
        control_b = raw_socket()
        server_addr = ("127.0.0.1", port)
        control_a.sendto(json.dumps({"type": "attach", "node_id": "tun-alice"}).encode(), server_addr)
        attached_a, _ = raw_recv(control_a)
        control_b.sendto(json.dumps({"type": "attach", "node_id": "tun-bob"}).encode(), server_addr)
        attached_b, _ = raw_recv(control_b)
        control_a.sendto(json.dumps({"type": "tunnel_listen", "node_id": "tun-alice"}).encode(), server_addr)
        listened, _ = raw_recv(control_a)
        control_b.sendto(
            json.dumps({
                "type": "tunnel_open",
                "session": "py-tunnel-1",
                "initiator": "tun-bob",
                "peer": "tun-alice",
                "quota_bytes": 65536,
            }).encode(),
            server_addr,
        )
        opened, _ = raw_recv(control_b)
        offer, _ = raw_recv(control_a)
        control_a.sendto(
            json.dumps({"type": "tunnel_join", "session": "py-tunnel-1", "node_id": "tun-alice"}).encode(),
            server_addr,
        )
        joined, _ = raw_recv(control_a)
        control_b.sendto(
            json.dumps({"type": "tunnel_join", "session": "py-tunnel-1", "node_id": "tun-bob"}).encode(),
            server_addr,
        )
        wrong_join, _ = raw_recv(control_b)

        data_a = raw_socket()
        data_b = raw_socket()
        if opened.get("type") == "tunnel_opened":
            relay_port = opened["client_port"]
            peer_port = opened["peer_port"]
            data_b.sendto(b"\0", ("127.0.0.1", relay_port))
            data_a.sendto(b"\0", ("127.0.0.1", peer_port))
            time.sleep(0.1)
            data_b.sendto(b"quic-ping", ("127.0.0.1", relay_port))
            data_a.settimeout(1.5)
            ping, ping_src = data_a.recvfrom(4096)
            data_a.sendto(b"quic-pong", ("127.0.0.1", peer_port))
            data_b.settimeout(1.5)
            pong, pong_src = data_b.recvfrom(4096)
            tunnel_ok = (
                attached_a.get("type") == "attached"
                and attached_b.get("type") == "attached"
                and listened.get("type") == "tunnel_listened"
                and offer.get("type") == "tunnel_offer"
                and offer.get("session") == "py-tunnel-1"
                and joined.get("type") == "tunnel_joined"
                and joined.get("peer_port") == peer_port
                and wrong_join.get("type") == "error"
                and wrong_join.get("reason") == "forbidden"
                and ping == b"quic-ping"
                and ping_src[1] == peer_port
                and pong == b"quic-pong"
                and pong_src[1] == relay_port
            )
        else:
            tunnel_ok = False
        for sock in (control_a, control_b, data_a, data_b):
            sock.close()
        record(
            "python-tunnel-forwarding",
            tunnel_ok,
            {
                "opened": opened.get("type"),
                "offer": offer.get("type"),
                "joined": joined.get("type"),
                "wrong_join": wrong_join.get("reason"),
            },
        )

        # 6. Multi-rendezvous fallback after first server stops
        second_port = free_port()
        second_server, _ = spawn(["serve", "--listen", f"127.0.0.1:{second_port}"])
        processes.append(second_server)
        multi_port = free_port()
        multi, _ = spawn(
            [
                "node", "--id", "multi", "--listen", f"127.0.0.1:{multi_port}",
                "--rendezvous", f"127.0.0.1:{port},127.0.0.1:{second_port}",
            ]
        )
        processes.append(multi)
        stop([server])
        processes.remove(server)
        rc, result = send(
            [
                "--id", "bob", "--rendezvous", f"127.0.0.1:{port},127.0.0.1:{second_port}",
                "--peer", "multi", "--text", "multi",
            ]
        )
        record(
            "multi-rendezvous-fallback",
            rc == 0 and result.get("status") == "ok" and result.get("path") == "direct",
            {"status": result.get("status"), "path": result.get("path")},
        )
    finally:
        stop(processes)
    return results


def main():
    results = run_scenarios()
    report = {
        "profile": "wrp-zero-config/1",
        "passed": all(row["passed"] for row in results),
        "scenarios": len(results),
        "scope": "loopback subprocess checks for tools/network/wrp_zeroconf.py (IPv4/IPv6 direct, dual-stack, relay fallback, offline invite, revocation, multi-rendezvous); no public-network, TLS/QUIC or production relay evidence",
        "results": results,
    }
    print(json.dumps(report, indent=2))
    return 0 if report["passed"] else 1


if __name__ == "__main__":
    sys.exit(main())
