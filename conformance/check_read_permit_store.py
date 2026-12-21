"""Crash/reopen, atomic rollback, and competing-writer tests for the read response journal."""
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from dataclasses import replace
import os
import subprocess
from pathlib import Path
import sys
from tempfile import TemporaryDirectory

sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from wrp_runtime.read_permit import ReadPermit,ReadRequest,ReadResponse,authorize_request
from wrp_runtime.read_permit_store import ReadPermitStore,ReadPermitStoreError


def fixture():
    permit=ReadPermit("p1","auth-domain","data-domain","pairwise-reader-A","device-A","query-91",
        "snapshot-7","filter-public-map","permit-store-1",11,1000,1100,1,4096)
    request=ReadRequest("p1","data-domain","pairwise-reader-A","device-A","query-91","snapshot-7","filter-public-map")
    binding=authorize_request(permit,request,now_earliest_ms=1010,now_latest_ms=1015,max_clock_uncertainty_ms=5)
    response=ReadResponse("permit-store-1","query-91","snapshot-7","filter-public-map",0,"sha256-content",7)
    return permit,request,binding,response


def persist(store,permit,request,binding,response,payload=b"payload",time=(1010,1015),revoke=None):
    return store.persist_response(permit,request,binding,response,payload,
        now_earliest_ms=time[0],now_latest_ms=time[1],max_clock_uncertainty_ms=5,
        latest_revoke_position=revoke)


def main():
    with TemporaryDirectory() as folder:
        path=Path(folder)/"read-permit.sqlite3"
        permit,request,binding,response=fixture()
        store=ReadPermitStore(path)
        first=persist(store,permit,request,binding,response)
        assert first.payload==b"payload"
        retry=persist(store,permit,request,binding,response)
        assert retry==first
        # A committed response is available after service-object restart, expiry and revoke.
        reopened=ReadPermitStore(path)
        restored=reopened.get_response(permit,binding)
        assert restored==first
        assert restored==first
        assert reopened.get_response(permit,"0"*64) is None
        # Process exits immediately after commit and before any response can be delivered.
        crash_path=Path(folder)/"post-commit-exit.sqlite3"
        child_code = """import os,sys
from wrp_runtime.read_permit import ReadPermit,ReadRequest,ReadResponse,authorize_request
from wrp_runtime.read_permit_store import ReadPermitStore
p=ReadPermit('p1','auth-domain','data-domain','pairwise-reader-A','device-A','query-91','snapshot-7','filter-public-map','permit-store-1',11,1000,1100,1,4096)
r=ReadRequest('p1','data-domain','pairwise-reader-A','device-A','query-91','snapshot-7','filter-public-map')
b=authorize_request(p,r,now_earliest_ms=1010,now_latest_ms=1015,max_clock_uncertainty_ms=5)
x=ReadResponse('permit-store-1','query-91','snapshot-7','filter-public-map',0,'sha256-content',7)
ReadPermitStore(sys.argv[1]).persist_response(p,r,b,x,b'payload',now_earliest_ms=1010,now_latest_ms=1015,max_clock_uncertainty_ms=5)
os._exit(73)
"""
        child=subprocess.run([sys.executable,"-c",child_code,str(crash_path)],cwd=Path(__file__).resolve().parents[1],timeout=20)
        assert child.returncode==73
        assert ReadPermitStore(crash_path).get_response(permit,binding)==first
        # Competing payloads for the same permit cannot replace the first durable answer.
        try:persist(reopened,permit,request,binding,replace(response,content_ref="other-content"),b"payload")
        except ReadPermitStoreError:pass
        else:raise AssertionError("a permit was rebound to another content reference")
        try:persist(reopened,permit,request,binding,response,b"different")
        except ReadPermitStoreError:pass
        else:raise AssertionError("a permit was rebound to another payload")
        # A failed SQLite statement leaves no partial response. The same permit can then commit.
        rollback_path=Path(folder)/"rollback.sqlite3"
        rollback=ReadPermitStore(rollback_path)
        import sqlite3
        with closing(sqlite3.connect(rollback_path)) as db:
            db.execute("CREATE TRIGGER reject_read_insert BEFORE INSERT ON read_permit_response BEGIN SELECT RAISE(ABORT,'injected failure'); END")
        try:persist(rollback,permit,request,binding,response)
        except ReadPermitStoreError:pass
        else:raise AssertionError("injected durable write failure was accepted")
        assert rollback.get_response(permit,binding) is None
        with closing(sqlite3.connect(rollback_path)) as db:db.execute("DROP TRIGGER reject_read_insert")
        assert persist(rollback,permit,request,binding,response).payload==b"payload"
        # Distinct competing replies serialize. Exactly one is committed and later retries see it.
        race_path=Path(folder)/"race.sqlite3"
        race_store=ReadPermitStore(race_path)
        payloads=(b"winner-a",b"winner-b")
        responses=(replace(response,byte_count=len(payloads[0])),replace(response,byte_count=len(payloads[1])))
        def contender(index):
            try:return ("accepted",race_store.persist_response(permit,request,binding,responses[index],payloads[index],
                now_earliest_ms=1010,now_latest_ms=1015,max_clock_uncertainty_ms=5))
            except ReadPermitStoreError:return ("refused",None)
        with ThreadPoolExecutor(max_workers=2) as pool:results=list(pool.map(contender,(0,1)))
        assert sorted(x[0] for x in results)==["accepted","refused"]
        final=ReadPermitStore(race_path).get_response(permit,binding)
        assert final.payload in payloads
        corrupt_path=Path(folder)/"corrupt.sqlite3"
        corrupt=ReadPermitStore(corrupt_path)
        persist(corrupt,permit,request,binding,response)
        with closing(sqlite3.connect(corrupt_path)) as db:
            db.execute("UPDATE read_permit_response SET payload=?",(b"changed",));db.commit()
        try:corrupt.get_response(permit,binding)
        except ReadPermitStoreError:pass
        else:raise AssertionError("corrupt persisted response passed digest verification")
        future_path=Path(folder)/"future-schema.sqlite3"
        with closing(sqlite3.connect(future_path)) as db:db.execute("PRAGMA user_version = 3");db.commit()
        try:ReadPermitStore(future_path)
        except ReadPermitStoreError:pass
        else:raise AssertionError("newer response journal schema was silently downgraded")
        print("PASS atomic response journal, post-commit process exit replay, write-failure rollback, competing writers, immutable permit result and schema upgrade refusal")


if __name__=="__main__":main()
