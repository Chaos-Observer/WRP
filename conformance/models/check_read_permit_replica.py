"""Signed read-response quorum certificate and durable installation checks."""
from contextlib import closing
from dataclasses import replace
from pathlib import Path
import sqlite3
import sys
from tempfile import TemporaryDirectory

sys.path.insert(0,str(Path(__file__).resolve().parents[2]))
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from wrp_runtime.read_permit import ReadPermit,ReadRequest,ReadResponse,authorize_request
from wrp_runtime.read_permit_replica import (ReadReplicaError,attest,certificate,install_certificate,
    configuration_ref,record_digest,response_record,verify_certificate,load_certified_response)
from wrp_runtime.read_permit_store import ReadPermitStore,ReadPermitStoreError


def refused(fn):
    try:fn()
    except ReadReplicaError:return
    raise AssertionError("invalid response certificate was accepted")


def main():
    permit=ReadPermit("p1","auth-domain","data-domain","pairwise-reader-A","device-A","query-91",
        "snapshot-7","filter-public-map","permit-replica-1",11,1000,1100,1,4096)
    request=ReadRequest("p1","data-domain","pairwise-reader-A","device-A","query-91","snapshot-7","filter-public-map")
    binding=authorize_request(permit,request,now_earliest_ms=1010,now_latest_ms=1015,max_clock_uncertainty_ms=5)
    response=ReadResponse("permit-replica-1","query-91","snapshot-7","filter-public-map",0,"content-1",7)
    payload=b"payload"
    keys=[Ed25519PrivateKey.generate() for _ in range(3)]
    members=[k.public_key().public_bytes_raw().hex() for k in keys]
    record=response_record(binding,response,payload)
    assert len(record_digest(record))==64
    att=[attest(keys[i],record,members,threshold=2) for i in (0,1)]
    cert=certificate(record,att,members,threshold=2)
    assert verify_certificate(cert,members,threshold=2)==record
    with TemporaryDirectory() as folder:
        store=ReadPermitStore(Path(folder)/"replica.sqlite3")
        installed=install_certificate(store,permit,request,binding,response,payload,cert,members,threshold=2,
            now_earliest_ms=1010,now_latest_ms=1015,max_clock_uncertainty_ms=5)
        assert installed.payload==payload and installed.certificate is not None and installed.certificate_sha256 is not None
        assert install_certificate(store,permit,request,binding,response,payload,cert,members,threshold=2,
            now_earliest_ms=1010,now_latest_ms=1015,max_clock_uncertainty_ms=5)==installed
        restored=ReadPermitStore(Path(folder)/"replica.sqlite3").get_response(permit,binding)
        assert load_certified_response(ReadPermitStore(Path(folder)/"replica.sqlite3"),permit,binding,members)==installed
        assert restored==installed and verify_certificate(__import__("json").loads(restored.certificate),members,threshold=2)==record
    refused(lambda: attest(Ed25519PrivateKey.generate(),record,members,threshold=2))
    refused(lambda: certificate(record,[att[0]],members,threshold=2))
    refused(lambda: certificate(record,[att[0],att[0]],members,threshold=2))
    refused(lambda: certificate(record,[[members[2],att[0][1]]],members,threshold=1))
    refused(lambda: certificate(record,[[members[0],"00"*64]],members,threshold=1))
    altered=list(cert);altered[2]=list(altered[2]);altered[2][7]="content-2"
    refused(lambda: verify_certificate(altered,members,threshold=2))
    alternate=[members[0],members[1],Ed25519PrivateKey.generate().public_key().public_bytes_raw().hex()]
    assert configuration_ref(members,2)!=configuration_ref(alternate,2)
    refused(lambda: verify_certificate(cert,alternate,threshold=2))
    refused(lambda: verify_certificate(cert,members,threshold=1))
    changed_config=list(cert);changed_config[1]='0'*64
    refused(lambda: verify_certificate(changed_config,members,threshold=2))
    altered_attestations=list(cert);altered_attestations[3]=list(altered_attestations[3])
    altered_attestations[3][0]=[altered_attestations[3][0][0],'0'*128]
    refused(lambda: verify_certificate(altered_attestations,members,threshold=2))
    wrong=response_record(binding,replace(response,content_ref="content-2"),payload)
    assert verify_certificate(certificate(wrong,[attest(keys[i],wrong,members,threshold=2) for i in (0,1)],members,threshold=2),members,threshold=2)==wrong
    wrong_payload=b"changed"
    with TemporaryDirectory() as folder:
        store=ReadPermitStore(Path(folder)/"replica.sqlite3")
        refused(lambda: install_certificate(store,permit,request,binding,response,wrong_payload,cert,members,threshold=2,
            now_earliest_ms=1010,now_latest_ms=1015,max_clock_uncertainty_ms=5))
    # Version-1 response databases migrate in place while retaining exact old bytes.
    with TemporaryDirectory() as folder:
        legacy=Path(folder)/"legacy.sqlite3"
        import hashlib,json
        with closing(sqlite3.connect(legacy)) as db:
            db.execute("CREATE TABLE read_permit_response (permit_binding TEXT PRIMARY KEY,permit_ref TEXT NOT NULL,query_ref TEXT NOT NULL,snapshot_ref TEXT NOT NULL,filter_ref TEXT NOT NULL,page INTEGER NOT NULL,content_ref TEXT NOT NULL,byte_count INTEGER NOT NULL,payload_sha256 TEXT NOT NULL,payload BLOB NOT NULL,schema_version INTEGER NOT NULL CHECK(schema_version=1)) WITHOUT ROWID")
            db.execute("PRAGMA user_version=1")
            db.execute("INSERT INTO read_permit_response VALUES (?,?,?,?,?,?,?,?,?,?,1)",(binding,response.permit_ref,response.query_ref,response.snapshot_ref,response.filter_ref,response.page,response.content_ref,response.byte_count,hashlib.sha256(payload).hexdigest(),payload));db.commit()
        upgraded=ReadPermitStore(legacy)
        old=upgraded.get_response(permit,binding)
        assert old.payload==payload and old.certificate is None
        refused(lambda:load_certified_response(upgraded,permit,binding,members))
        saved=install_certificate(upgraded,permit,request,binding,response,payload,cert,members,threshold=2,
            now_earliest_ms=1010,now_latest_ms=1015,max_clock_uncertainty_ms=5)
        assert saved.certificate is not None
        assert ReadPermitStore(legacy).get_response(permit,binding)==saved
    with TemporaryDirectory() as folder:
        path=Path(folder)/"cert-corrupt.sqlite3"
        saved=install_certificate(ReadPermitStore(path),permit,request,binding,response,payload,cert,members,threshold=2,
            now_earliest_ms=1010,now_latest_ms=1015,max_clock_uncertainty_ms=5)
        with closing(sqlite3.connect(path)) as db:
            db.execute("UPDATE read_permit_response SET certificate=?",(b"altered",));db.commit()
        try:ReadPermitStore(path).get_response(permit,binding)
        except ReadPermitStoreError as exc:assert "certificate" in str(exc)
        else:raise AssertionError("tampered stored certificate passed integrity check")
    # A failed certificate write must not leave response bytes without their proof.
    with TemporaryDirectory() as folder:
        path=Path(folder)/"cert-rollback.sqlite3";store=ReadPermitStore(path)
        with closing(sqlite3.connect(path)) as db:
            db.execute("CREATE TRIGGER refuse_certificate BEFORE INSERT ON read_permit_response WHEN NEW.certificate IS NOT NULL BEGIN SELECT RAISE(ABORT,'injected certificate failure'); END")
        refused(lambda:install_certificate(store,permit,request,binding,response,payload,cert,members,
            now_earliest_ms=1010,now_latest_ms=1015,max_clock_uncertainty_ms=5))
        assert store.get_response(permit,binding) is None
    # Different valid signer subsets retain the first durable certificate.
    with TemporaryDirectory() as folder:
        store=ReadPermitStore(Path(folder)/"proofs.sqlite3")
        options=dict(now_earliest_ms=1010,now_latest_ms=1015,max_clock_uncertainty_ms=5)
        first=install_certificate(store,permit,request,binding,response,payload,cert,members,**options)
        other=certificate(record,[attest(keys[i],record,members) for i in (1,2)],members)
        assert other!=cert
        assert install_certificate(store,permit,request,binding,response,payload,other,members,**options)==first
        refused(lambda:load_certified_response(store,permit,binding,alternate))
        # Storage hashes alone cannot authenticate a rewritten certificate.
        forged=json.loads(first.certificate);forged[3][0][1]='0'*128
        encoded=json.dumps(forged,ensure_ascii=True,sort_keys=True,separators=(",",":"),allow_nan=False).encode('ascii')
        with closing(sqlite3.connect(store.path)) as db:
            db.execute("UPDATE read_permit_response SET certificate=?,certificate_sha256=?",(encoded,hashlib.sha256(encoded).hexdigest()));db.commit()
        refused(lambda:load_certified_response(store,permit,binding,members))
    # Reopening after a real post-commit process exit retains response and certificate.
    with TemporaryDirectory() as folder:
        import subprocess
        path=Path(folder)/"crash.sqlite3"
        child="""import json,os,sys
from pathlib import Path
from wrp_runtime.read_permit import ReadPermit,ReadRequest,ReadResponse
from wrp_runtime.read_permit_store import ReadPermitStore
from wrp_runtime.read_permit_replica import install_certificate
p,r,b,x,payload,cert,members=json.loads(Path(sys.argv[1]).read_text())
install_certificate(ReadPermitStore(sys.argv[2]),ReadPermit(*p),ReadRequest(*r),b,ReadResponse(*x),payload.encode(),cert,members,now_earliest_ms=1010,now_latest_ms=1015,max_clock_uncertainty_ms=5)
os._exit(73)
"""
        from dataclasses import astuple
        data=Path(folder)/"input.json"
        data.write_text(json.dumps([astuple(permit),astuple(request),binding,astuple(response),payload.decode(),cert,members]),encoding='utf8')
        result=subprocess.run([sys.executable,'-c',child,str(data),str(path)],cwd=Path(__file__).resolve().parents[2],timeout=25)
        assert result.returncode==73
        saved=load_certified_response(ReadPermitStore(path),permit,binding,members)
        assert saved.payload==payload and verify_certificate(json.loads(saved.certificate),members)==record
    revoked=replace(permit,issuance_position=13,permit_ref="permit-after-revoke")
    with TemporaryDirectory() as folder:
        refused(lambda: install_certificate(ReadPermitStore(Path(folder)/"unused.sqlite3"),revoked,request,binding,response,payload,cert,members,threshold=2,
            now_earliest_ms=1010,now_latest_ms=1015,max_clock_uncertainty_ms=5,latest_revoke_position=12))
    print("PASS signed response quorum, configuration binding, cross-roster replay rejection, exact response binding, atomic certificate persistence, migration and replay")


if __name__=="__main__":main()
