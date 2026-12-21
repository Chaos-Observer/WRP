"""Read permit recipient, device, view, clock and byte-budget boundaries."""
from dataclasses import replace
from pathlib import Path
import sys
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from wrp_runtime.read_permit import (MAX_RESPONSE_BYTES, ReadPermit, ReadPermitError,
    ReadRequest, ReadResponse, authorize_request, validate_response)


def refused(callback):
    try:callback()
    except ReadPermitError:return
    raise AssertionError("invalid read permit accepted")


def main():
    permit=ReadPermit("p1","auth-domain","data-domain","pairwise-reader-A","device-A","query-91",
        "snapshot-7","filter-public-map","permit-4",11,1000,1100,1,4096)
    request=ReadRequest("p1","data-domain","pairwise-reader-A","device-A","query-91",
        "snapshot-7","filter-public-map")
    binding=authorize_request(permit,request,now_earliest_ms=1010,now_latest_ms=1015,max_clock_uncertainty_ms=5)
    assert validate_response(permit,binding,ReadResponse("permit-4","query-91","snapshot-7","filter-public-map",0,"content-1",4096))
    # Revocation and request race are decided by authorization position. A permit already issued
    # may finish one exact response before expiry. A later request needs a new ordered permit.
    issued_position, revoke_position=11,12
    assert issued_position < revoke_position and validate_response(permit,binding,
        ReadResponse("permit-4","query-91","snapshot-7","filter-public-map",0,"content-1",4096))
    late=replace(permit,issuance_position=13,permit_ref="permit-after-revoke")
    refused(lambda: authorize_request(late,request,now_earliest_ms=1010,now_latest_ms=1015,
        max_clock_uncertainty_ms=5,latest_revoke_position=revoke_position))
    cases=[("other audience",replace(request,audience_ref="pairwise-reader-B")),
           ("other device",replace(request,device_ref="device-B")),
           ("other domain",replace(request,data_domain="other-domain")),
           ("other query",replace(request,query_ref="query-92")),
           ("other snapshot",replace(request,snapshot_ref="snapshot-8")),
           ("wider filter",replace(request,filter_ref="filter-private-everything")),
           ("other profile",replace(request,profile="p2"))]
    for name,other in cases:refused(lambda q=other:authorize_request(permit,q,now_earliest_ms=1010,now_latest_ms=1015,max_clock_uncertainty_ms=5))
    refused(lambda:authorize_request(permit,request,now_earliest_ms=990,now_latest_ms=1005,max_clock_uncertainty_ms=15))
    refused(lambda:authorize_request(permit,request,now_earliest_ms=1095,now_latest_ms=1100,max_clock_uncertainty_ms=5))
    refused(lambda:authorize_request(permit,request,now_earliest_ms=1010,now_latest_ms=1015,max_clock_uncertainty_ms=4))
    for field,value in (("max_pages",2),("max_response_bytes",MAX_RESPONSE_BYTES+1),
                        ("expires_at_ms",permit.issued_at_ms),("expires_at_ms",permit.issued_at_ms+300001),
                        ("audience_ref",""),("device_ref","\ud800")):
        refused(lambda f=field,v=value:authorize_request(replace(permit,**{f:v}),request,
            now_earliest_ms=1010,now_latest_ms=1015,max_clock_uncertainty_ms=5))
    for response in (ReadResponse("permit-4","query-92","snapshot-7","filter-public-map",0,"content-1",10),
                     ReadResponse("permit-4","query-91","snapshot-8","filter-public-map",0,"content-1",10),
                     ReadResponse("permit-4","query-91","snapshot-7","filter-private-everything",0,"content-1",10),
                     ReadResponse("permit-4","query-91","snapshot-7","filter-public-map",1,"content-2",10),
                     ReadResponse("permit-4","query-91","snapshot-7","filter-public-map",0,"content-1",4097)):
        refused(lambda x=response:validate_response(permit,binding,x))
    refused(lambda: validate_response(permit,"0"*64,
        ReadResponse("permit-4","query-91","snapshot-7","filter-public-map",0,"content-1",10)))
    other_binding=authorize_request(replace(permit,permit_ref="permit-other"),request,
        now_earliest_ms=1010,now_latest_ms=1015,max_clock_uncertainty_ms=5)
    refused(lambda: validate_response(permit,other_binding,
        ReadResponse("permit-4","query-91","snapshot-7","filter-public-map",0,"content-1",10)))
    changed=replace(permit,max_response_bytes=2048)
    refused(lambda: validate_response(changed,binding,
        ReadResponse("permit-4","query-91","snapshot-7","filter-public-map",0,"content-1",10)))
    b=authorize_request(replace(permit,audience_ref="pairwise-reader-B",device_ref="device-B",query_ref="query-B",permit_ref="permit-B"),
        ReadRequest("p1","data-domain","pairwise-reader-B","device-B","query-B","snapshot-7","filter-public-map"),
        now_earliest_ms=1010,now_latest_ms=1015,max_clock_uncertainty_ms=5)
    assert b!=binding
    assert len(binding)==64
    print("PASS two audiences and devices, exact page and view binding, forged and stale bindings rejected, bounded validity and bytes, uncertain time fails closed")


if __name__=="__main__":main()
