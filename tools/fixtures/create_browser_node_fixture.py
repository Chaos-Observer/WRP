"""Create temporary identities for actual local browser/QUIC acceptance only.

The caller owns a new private temporary directory and deletes it after the test.
No capability, private key or user credential is printed or added to evidence.
"""
from datetime import datetime, timedelta, timezone
import json
import os
from pathlib import Path
import sys
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID, ExtendedKeyUsageOID


def create_identity(root, name):
    now = datetime.now(timezone.utc)
    key = ec.generate_private_key(ec.SECP256R1())
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)])
    cert = (x509.CertificateBuilder().subject_name(subject).issuer_name(subject).public_key(key.public_key())
            .serial_number(x509.random_serial_number()).not_valid_before(now - timedelta(minutes=5))
            .not_valid_after(now + timedelta(hours=2))
            .add_extension(x509.SubjectAlternativeName([x509.DNSName("localhost")]), critical=False)
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
            .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH, ExtendedKeyUsageOID.CLIENT_AUTH]), critical=False)
            .sign(key, hashes.SHA256()))
    path = root / (name + ".key.der")
    path.write_bytes(key.private_bytes(serialization.Encoding.DER, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
    os.chmod(path, 0o600)
    (root / (name + ".cert.der")).write_bytes(cert.public_bytes(serialization.Encoding.DER))


def main():
    root = Path(sys.argv[1]).resolve(strict=True)
    if len(sys.argv) == 3:
        address = sys.argv[2]
        if not address.startswith("[::1]:") or not address.rsplit(":", 1)[1].isdigit():
            raise SystemExit("expected the fixture's IPv6 loopback address")
        for name, actor in (("one", 1), ("two", 2)):
            config = {"actor": [actor] * 32, "bind": "[::1]:0", "server_address": address,
                      "server_name": "localhost", "world": [5] * 32,
                      "certificate": name + ".cert.der", "private_key": name + ".key.der",
                      "server_certificate": "host.cert.der"}
            (root / (name + ".json")).write_text(json.dumps(config), encoding="utf-8")
        return
    if not root.is_dir() or any(root.iterdir()):
        raise SystemExit("fixture requires a fresh empty temporary directory")
    for name in ("host", "one", "two"):
        create_identity(root, name)
    config = {"bind": "[::1]:0", "world": [5] * 32, "database": "world.sqlite", "certificate": "host.cert.der", "private_key": "host.key.der",
              "peers": [{"certificate": "one.cert.der", "actor": [1] * 32}, {"certificate": "two.cert.der", "actor": [2] * 32}]}
    (root / "host.json").write_text(json.dumps(config), encoding="utf-8")


if __name__ == "__main__":
    main()
