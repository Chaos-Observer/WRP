"""Bounded synthetic credentials and source inventory. No SSH dependency."""

from datetime import datetime, timedelta, timezone
import gzip
import hashlib
import io
from pathlib import Path
import tarfile

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID, ExtendedKeyUsageOID

ROOT = Path(__file__).resolve().parents[2]


def digest(data):
    return hashlib.sha256(data).hexdigest()


def bundle():
    files = [
        ROOT / "Cargo.toml",
        ROOT / "Cargo.lock",
        ROOT / "tools/verify_rust_multihost.py",
        Path(__file__).resolve(),
    ]
    # Rust tests include shared protocol vectors outside specs/examples.
    for folder, extensions in (("crates", {".rs", ".toml", ".md"}), ("specs", {".json", ".md"})):
        for path in (ROOT / folder).rglob("*"):
            if path.is_symlink() or path.resolve() != path:
                raise ValueError("linked source is not portable")
            if path.is_file() and path.suffix in extensions and "target" not in path.parts:
                files.append(path)
    data = io.BytesIO()
    inventory = {}
    with tarfile.open(fileobj=data, mode="w") as archive:
        for path in sorted(files):
            name = path.relative_to(ROOT).as_posix()
            raw = path.read_bytes()
            inventory[name] = digest(raw)
            item = tarfile.TarInfo(name)
            item.size = len(raw)
            item.mode = 0o644
            archive.addfile(item, io.BytesIO(raw))
    return gzip.compress(data.getvalue(), mtime=0), inventory


def identity(name):
    key = ec.generate_private_key(ec.SECP256R1())
    now = datetime.now(timezone.utc)
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)])
    certificate = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=5))
        .not_valid_after(now + timedelta(days=1))
        .add_extension(x509.SubjectAlternativeName([x509.DNSName("localhost")]), critical=False)
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(
            x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH, ExtendedKeyUsageOID.CLIENT_AUTH]),
            critical=False,
        )
        .sign(key, hashes.SHA256())
    )
    return (
        certificate.public_bytes(serialization.Encoding.DER),
        key.private_bytes(
            serialization.Encoding.DER, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
        ),
    )
