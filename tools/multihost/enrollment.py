"""Use only pre-enrolled private IPv4 trial machines and an interactive terminal."""
import getpass
import ipaddress
import json
import re
import sys
import warnings

from .hosts import workshop_placement


def enrolled(path):
    records = workshop_placement(json.loads(path.read_bytes())["remote_hosts"])
    allowed = [ipaddress.ip_network(cidr) for cidr in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")]
    for record in records:
        address = ipaddress.IPv4Address(record["address"])
        if str(address) != record["address"] or not any(address in block for block in allowed):
            raise ValueError("expected an enrolled private IPv4 host")
        if not re.fullmatch(r"SHA256:[a-zA-Z0-9+/]{43}", record["ssh_host_key_sha256"]):
            raise ValueError("invalid SSH host fingerprint")
    return {r["architecture"]: r for r in records}


def open_connections(record, username, count):
    from verify_rust_multihost import Remote

    if not 1 <= count <= 7:
        raise ValueError("expected one to seven isolated connections")

    if not sys.stdin.isatty() or not username:
        raise RuntimeError("use an interactive terminal with a private prompt")
    with warnings.catch_warnings():
        warnings.simplefilter("error", getpass.GetPassWarning)
        credential = dict(username=username, password=getpass.getpass("Credential for " + record["architecture"] + ": "))
    clients = []
    try:
        for _ in range(count):
            clients.append(Remote(record, credential))
        return clients
    except BaseException:
        for client in clients:
            client.close()
        raise
    finally:
        credential.clear()


def connect(record, username):
    return open_connections(record, username, 1)[0]
