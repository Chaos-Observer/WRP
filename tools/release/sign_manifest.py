#!/usr/bin/env python3
"""Create and verify a signed WRP release manifest.

The manifest is intentionally independent of GitHub, a portal or a package
registry. It signs the exact relative paths, byte lengths and SHA-256 digests
of an already-built release directory. A verifier can therefore run offline
before extracting an archive. Private-key handling stays outside the project.

This is release evidence tooling. It does not make an unsigned preview a
production release and it does not replace an independent security review.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

PROFILE = "wrp.release.signature/1.0.0"
MAX_ARTIFACTS = 100_000
MAX_PATH_BYTES = 512
MAX_MANIFEST_BYTES = 16 * 1024 * 1024


def canonical_json(value: Any) -> bytes:
    return json.dumps(
        value, ensure_ascii=False, sort_keys=True, separators=(",", ":")
    ).encode("utf-8")


def digest_file(path: Path) -> tuple[int, str]:
    digest = hashlib.sha256()
    size = 0
    with path.open("rb") as source:
        while chunk := source.read(1024 * 1024):
            size += len(chunk)
            digest.update(chunk)
    return size, digest.hexdigest()


def inventory(root: Path) -> list[dict[str, Any]]:
    if not root.is_dir():
        raise ValueError(f"release directory does not exist: {root}")
    files: list[dict[str, Any]] = []
    for path in sorted(p for p in root.rglob("*") if p.is_file()):
        relative = path.relative_to(root).as_posix()
        if relative.startswith(".") or ".." in Path(relative).parts:
            raise ValueError(f"unsafe release path: {relative}")
        if len(relative.encode("utf-8")) > MAX_PATH_BYTES:
            raise ValueError(f"release path exceeds {MAX_PATH_BYTES} bytes: {relative}")
        size, sha256 = digest_file(path)
        files.append({"path": relative, "size": size, "sha256": sha256})
    if not files:
        raise ValueError("release directory is empty")
    if len(files) > MAX_ARTIFACTS:
        raise ValueError(f"release has more than {MAX_ARTIFACTS} files")
    return files


def load_private(path: Path) -> Ed25519PrivateKey:
    raw = path.read_bytes()
    if len(raw) == 32:
        return Ed25519PrivateKey.from_private_bytes(raw)
    try:
        decoded = bytes.fromhex(raw.decode("ascii").strip())
    except (UnicodeDecodeError, ValueError):
        try:
            decoded = base64.b64decode(raw, validate=True)
        except Exception as exc:  # pragma: no cover - defensive boundary
            raise ValueError("private key must be raw 32 bytes, hex or base64") from exc
    if len(decoded) != 32:
        raise ValueError("Ed25519 private key must be exactly 32 bytes")
    return Ed25519PrivateKey.from_private_bytes(decoded)


def load_public(value: str) -> Ed25519PublicKey:
    candidate = Path(value)
    raw = candidate.read_bytes() if candidate.is_file() else value.encode("ascii")
    if len(raw) != 32:
        try:
            raw = bytes.fromhex(raw.decode("ascii").strip())
        except (UnicodeDecodeError, ValueError):
            raw = base64.b64decode(raw, validate=True)
    if len(raw) != 32:
        raise ValueError("Ed25519 public key must be exactly 32 bytes")
    return Ed25519PublicKey.from_public_bytes(raw)


def unsigned_manifest(root: Path, release: str, commit: str, build_epoch: int) -> dict[str, Any]:
    return {
        "profile": PROFILE,
        "release": release,
        "source_commit": commit,
        "build_epoch": build_epoch,
        "artifacts": inventory(root),
    }


def signing_bytes(manifest: dict[str, Any]) -> bytes:
    payload = {key: value for key, value in manifest.items() if key != "signature"}
    if payload.get("profile") != PROFILE:
        raise ValueError("unsupported release signature profile")
    return canonical_json(payload)


def create(args: argparse.Namespace) -> int:
    manifest = unsigned_manifest(Path(args.release_dir), args.release, args.commit, args.build_epoch)
    key = load_private(Path(args.private_key))
    public = key.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw
    )
    manifest["publisher_key"] = public.hex()
    manifest["signature"] = base64.b64encode(key.sign(signing_bytes(manifest))).decode("ascii")
    output = Path(args.output)
    output.parent.mkdir(parents=True, exist_ok=True)
    encoded = canonical_json(manifest) + b"\n"
    if len(encoded) > MAX_MANIFEST_BYTES:
        raise ValueError("signed manifest exceeds size bound")
    output.write_bytes(encoded)
    return 0


def verify(args: argparse.Namespace) -> int:
    manifest_path = Path(args.manifest)
    encoded = manifest_path.read_bytes()
    if len(encoded) > MAX_MANIFEST_BYTES:
        raise ValueError("signed manifest exceeds size bound")
    manifest = json.loads(encoded)
    if not isinstance(manifest, dict) or manifest.get("profile") != PROFILE:
        raise ValueError("unsupported or malformed release signature profile")
    signature = base64.b64decode(manifest.pop("signature"), validate=True)
    publisher = manifest.pop("publisher_key")
    if args.public_key:
        expected = load_public(args.public_key).public_bytes(
            serialization.Encoding.Raw, serialization.PublicFormat.Raw
        ).hex()
        if publisher != expected:
            raise ValueError("publisher key does not match the manifest")
    load_public(publisher).verify(signature, signing_bytes({**manifest, "publisher_key": publisher}))
    actual = inventory(Path(args.release_dir))
    if actual != manifest.get("artifacts"):
        raise ValueError("release inventory does not match signed manifest")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser()
    sub = parser.add_subparsers(dest="command", required=True)
    make = sub.add_parser("create")
    make.add_argument("release_dir")
    make.add_argument("output")
    make.add_argument("--release", required=True)
    make.add_argument("--commit", required=True)
    make.add_argument("--build-epoch", type=int, required=True)
    make.add_argument("--private-key", required=True)
    make.set_defaults(run=create)
    check = sub.add_parser("verify")
    check.add_argument("release_dir")
    check.add_argument("manifest")
    check.add_argument("--public-key")
    check.set_defaults(run=verify)
    args = parser.parse_args()
    try:
        return args.run(args)
    except (OSError, ValueError, KeyError, json.JSONDecodeError) as exc:
        parser.error(str(exc))
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
