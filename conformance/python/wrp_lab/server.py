"""Loopback-only lab server, static enrollment and a one-shot fault injection."""
from datetime import datetime, timedelta, timezone
import os
import secrets
import socketserver
import ssl

import cbor2
from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

from .domain import apply, setup
from .wire import PROFILE, digest, receive, seal, send, verify


def issue_tls(folder, hours=1):
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, "localhost")])
    now = datetime.now(timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name)
            .public_key(key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(now - timedelta(minutes=1))
            .not_valid_after(now + timedelta(hours=hours))
            .add_extension(x509.SubjectAlternativeName([x509.DNSName("localhost")]), False)
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), True)
            .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(key.public_key()), False)
            .sign(key, hashes.SHA256()))
    pem = cert.public_bytes(serialization.Encoding.PEM)
    (folder / "tls.pem").write_bytes(pem)
    (folder / "key.pem").write_bytes(key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption()))
    return pem.decode("ascii")


def serve(folder, members, seed, control, inject, *, port=0, dispatch=None):
    if dispatch is None:
        path = folder / "world.db"
        setup(path)
        dispatch = lambda actor, command: apply(path, actor, command)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    ctx.load_cert_chain(folder / "tls.pem", folder / "key.pem")

    class Handler(socketserver.BaseRequestHandler):
        def handle(self):
            self.request.settimeout(5)
            try:
                with ctx.wrap_socket(self.request, server_side=True) as conn:
                    nonce = secrets.token_bytes(32)
                    send(conn, dict(profile=PROFILE, nonce=nonce))
                    packet = receive(conn)
                    actor = packet["body"]["actor"]
                    req = verify(members[actor], packet, "request", nonce)
                    if set(req) != {"kind", "nonce", "actor", "command"}:
                        return
                    reply = dispatch(actor, req["command"])
                    if inject and reply["status"] == "RESERVED":
                        os._exit(73)
                    msg = dict(kind="reply", nonce=nonce, request=digest(req), result=reply)
                    send(conn, seal(seed, msg))
            except (EOFError, OSError, ValueError, KeyError, TypeError,
                    InvalidSignature, cbor2.CBORDecodeError):
                return

    with socketserver.ThreadingTCPServer(("127.0.0.1", port), Handler) as server:
        if control is None:
            print("Listening", server.server_address, flush=True)
            server.serve_forever()
            return
        server.timeout = 0.1
        control.send(server.server_address)
        while not control.poll():
            server.handle_request()
