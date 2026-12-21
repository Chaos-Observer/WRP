"""Candidate durable one-page read response journal for one service node.

This module provides local atomic persistence and exact replay. It does not establish
permit authenticity, replica consensus, replicated durability, or authorization ordering.
"""
from contextlib import closing
from dataclasses import dataclass
import hashlib
import json
import sqlite3
from pathlib import Path

from .read_permit import (ReadPermit, ReadPermitError, ReadRequest, ReadResponse,
                          authorize_request, validate_response)


class ReadPermitStoreError(RuntimeError):
    pass


@dataclass(frozen=True)
class StoredReadResponse:
    response: ReadResponse
    payload: bytes
    payload_sha256: str
    certificate: bytes | None = None
    certificate_sha256: str | None = None


class ReadPermitStore:
    """SQLite journal with atomic first-write and byte-for-byte retry semantics."""

    def __init__(self, path):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with closing(self._connect()) as db:
            version=db.execute("PRAGMA user_version").fetchone()[0]
            if version not in (0,1,2):
                raise ReadPermitStoreError("unsupported response journal schema version")
            db.execute("BEGIN IMMEDIATE")
            exists=db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='read_permit_response'").fetchone()
            migrate=bool(exists and "certificate" not in {row[1] for row in db.execute("PRAGMA table_info(read_permit_response)")})
            if migrate:
                db.execute("ALTER TABLE read_permit_response RENAME TO read_permit_response_v1")
            db.execute("""CREATE TABLE IF NOT EXISTS read_permit_response (
                permit_binding TEXT PRIMARY KEY,
                permit_ref TEXT NOT NULL,
                query_ref TEXT NOT NULL,
                snapshot_ref TEXT NOT NULL,
                filter_ref TEXT NOT NULL,
                page INTEGER NOT NULL CHECK(page = 0),
                content_ref TEXT NOT NULL,
                byte_count INTEGER NOT NULL CHECK(byte_count >= 0),
                payload_sha256 TEXT NOT NULL,
                payload BLOB NOT NULL,
                schema_version INTEGER NOT NULL CHECK(schema_version = 2),
                certificate_sha256 TEXT,
                certificate BLOB
            ) WITHOUT ROWID""")
            if migrate:
                db.execute("""INSERT INTO read_permit_response
                    SELECT permit_binding,permit_ref,query_ref,snapshot_ref,filter_ref,page,
                    content_ref,byte_count,payload_sha256,payload,2,NULL,NULL
                    FROM read_permit_response_v1""")
                db.execute("DROP TABLE read_permit_response_v1")
            db.execute("PRAGMA user_version = 2")
            db.execute("COMMIT")

    def _connect(self):
        db = sqlite3.connect(self.path, timeout=10, isolation_level=None)
        db.execute("PRAGMA journal_mode = WAL")
        db.execute("PRAGMA synchronous = FULL")
        db.execute("PRAGMA foreign_keys = ON")
        db.execute("PRAGMA busy_timeout = 10000")
        return db

    @staticmethod
    def _binding(permit, binding):
        if type(permit) is not ReadPermit or type(binding) is not str:
            raise ReadPermitStoreError("invalid permit or binding")
        # authorize_request owns the canonical digest construction. Its request argument
        # must match exactly and is checked by persist_response before this helper is used.
        if len(binding) != 64 or any(c not in "0123456789abcdef" for c in binding):
            raise ReadPermitStoreError("invalid permit binding")
        return binding

    def persist_response(self, permit, request, binding, response, payload, *,
                         now_earliest_ms, now_latest_ms, max_clock_uncertainty_ms,
                         latest_revoke_position=None, certificate=None):
        """Atomically save an authorized response and optional verified certificate."""
        if type(payload) is not bytes:
            raise ReadPermitStoreError("payload must be immutable bytes")
        try:
            expected = authorize_request(permit, request, now_earliest_ms=now_earliest_ms,
                now_latest_ms=now_latest_ms, max_clock_uncertainty_ms=max_clock_uncertainty_ms,
                latest_revoke_position=latest_revoke_position)
            if expected != self._binding(permit, binding):
                raise ReadPermitStoreError("permit binding does not match authorized request")
            validate_response(permit, binding, response)
        except ReadPermitError as exc:
            raise ReadPermitStoreError("read permit authorization refused") from exc
        if len(payload) != response.byte_count:
            raise ReadPermitStoreError("payload length does not match response byte count")
        if certificate is not None and (type(certificate) is not bytes or not 1 <= len(certificate) <= 16384):
            raise ReadPermitStoreError("certificate must be bounded immutable bytes")
        digest = hashlib.sha256(payload).hexdigest()
        certificate_digest = hashlib.sha256(certificate).hexdigest() if certificate is not None else None
        try:
            with closing(self._connect()) as db:
                db.execute("BEGIN IMMEDIATE")
                row = db.execute("SELECT permit_ref,query_ref,snapshot_ref,filter_ref,page,content_ref,byte_count,payload_sha256,payload,schema_version,certificate_sha256,certificate FROM read_permit_response WHERE permit_binding=?", (binding,)).fetchone()
                expected_row = (response.permit_ref,response.query_ref,response.snapshot_ref,response.filter_ref,
                                response.page,response.content_ref,response.byte_count,digest,payload,1)
                if row is None:
                    db.execute("INSERT INTO read_permit_response (permit_binding,permit_ref,query_ref,snapshot_ref,filter_ref,page,content_ref,byte_count,payload_sha256,payload,schema_version,certificate_sha256,certificate) VALUES (?,?,?,?,?,?,?,?,?,?,2,?,?)",
                        (binding,response.permit_ref,response.query_ref,response.snapshot_ref,response.filter_ref,
                         response.page,response.content_ref,response.byte_count,digest,payload,certificate_digest,certificate))
                    db.execute("COMMIT")
                    return StoredReadResponse(response,payload,digest,certificate,certificate_digest)
                if tuple(row[:9]) != expected_row[:9] or row[9] != 2:
                    db.execute("ROLLBACK")
                    raise ReadPermitStoreError("permit already committed to a different response")
                saved_digest,saved_certificate=row[10],row[11]
                if ((saved_certificate is None)!=(saved_digest is None) or
                        (saved_certificate is not None and (type(saved_certificate) is not bytes or
                         hashlib.sha256(saved_certificate).hexdigest()!=saved_digest))):
                    db.execute("ROLLBACK")
                    raise ReadPermitStoreError("stored response certificate integrity check failed")
                if saved_certificate is None and certificate is not None:
                    db.execute("UPDATE read_permit_response SET certificate_sha256=?,certificate=? WHERE permit_binding=? AND certificate IS NULL",
                               (certificate_digest,certificate,binding))
                    saved_digest,saved_certificate=certificate_digest,certificate
                db.execute("COMMIT")
                if saved_certificate is not None and hashlib.sha256(saved_certificate).hexdigest()!=saved_digest:
                    raise ReadPermitStoreError("stored response certificate integrity check failed")
                return StoredReadResponse(response,payload,digest,saved_certificate,saved_digest)
        except sqlite3.Error as exc:
            raise ReadPermitStoreError("response journal transaction failed") from exc

    def get_response(self, permit, binding):
        """Return the exact committed response, including after permit expiry or revocation."""
        binding=self._binding(permit,binding)
        try:
            with closing(self._connect()) as db:
                row=db.execute("SELECT permit_ref,query_ref,snapshot_ref,filter_ref,page,content_ref,byte_count,payload_sha256,payload,schema_version,certificate_sha256,certificate FROM read_permit_response WHERE permit_binding=?",(binding,)).fetchone()
        except sqlite3.Error as exc:
            raise ReadPermitStoreError("response journal read failed") from exc
        if row is None:
            return None
        permit_ref,query_ref,snapshot_ref,filter_ref,page,content_ref,byte_count,digest,payload,version,certificate_digest,certificate=row
        if version != 2 or permit_ref != permit.permit_ref or len(payload) != byte_count or hashlib.sha256(payload).hexdigest() != digest:
            raise ReadPermitStoreError("stored response integrity check failed")
        if ((certificate is None) != (certificate_digest is None) or
                (certificate is not None and (type(certificate) is not bytes or hashlib.sha256(certificate).hexdigest()!=certificate_digest))):
            raise ReadPermitStoreError("stored response certificate integrity check failed")
        response=ReadResponse(permit_ref,query_ref,snapshot_ref,filter_ref,page,content_ref,byte_count)
        try: validate_response(permit,binding,response)
        except ReadPermitError as exc: raise ReadPermitStoreError("stored response scope check failed") from exc
        return StoredReadResponse(response,payload,digest,certificate,certificate_digest)
