"""Finite ordered read-permit model, one request and one data update.

An issued permit authorizes exactly the frozen view and audience. Revocation prevents new
permits. It cannot retract an already authorized reply or delivered plaintext.
"""
from collections import deque
from dataclasses import dataclass, replace
import argparse
from datetime import datetime, timezone
import json
from pathlib import Path


@dataclass(frozen=True)
class State:
    auth_events: tuple = ()
    current_view: int = 0
    request_view: int = -1
    permit_view: int = -1
    service_has_permit: bool = False
    response_view: int = -1
    delivered_view: int = -1
    messages: int = 0
    authorizer_up: bool = True
    service_up: bool = True


def invariant(s):
    if len(s.auth_events) != len(set(s.auth_events)):
        raise AssertionError("authorization consumed more than once")
    if "permit" in s.auth_events:
        if s.auth_events[0] != "permit":
            raise AssertionError("permit authorized after revocation")
        if s.permit_view != s.request_view or s.request_view < 0:
            raise AssertionError("permit scope does not bind requested view")
    elif s.permit_view != -1 or s.service_has_permit:
        raise AssertionError("service permission without ordered permit")
    if s.response_view >= 0 and (not s.service_has_permit or s.response_view != s.permit_view):
        raise AssertionError("response is outside authorized view")
    if s.delivered_view >= 0 and s.delivered_view != s.response_view:
        raise AssertionError("delivery changed response")


def transitions(s):
    yield "authorizer crash or restart", replace(s, authorizer_up=not s.authorizer_up)
    yield "service crash or restart", replace(s, service_up=not s.service_up)
    if s.current_view == 0:
        yield "data update", replace(s, current_view=1)
    if s.request_view == -1:
        yield "bind request to snapshot", replace(s, request_view=s.current_view)
    if s.authorizer_up:
        if "revoke" not in s.auth_events:
            yield "ordered revoke", replace(s, auth_events=s.auth_events+("revoke",))
            if "permit" not in s.auth_events and s.request_view >= 0:
                yield "ordered permit", replace(s, auth_events=s.auth_events+("permit",), permit_view=s.request_view)
        if s.permit_view >= 0:
            yield "resend original permit", replace(s, messages=s.messages | 1)
    if s.service_up:
        if s.service_has_permit and s.response_view == -1:
            # The frozen view remains readable under its permit even if data has advanced.
            yield "prepare fixed response", replace(s, response_view=s.permit_view)
        if s.response_view >= 0:
            yield "resend original response", replace(s, messages=s.messages | 2)
        # No local timeout authorizes a new view or declares an existing reply cancelled.
        yield "timeout", s
    for bit in (1,2):
        if s.messages & bit:
            yield "drop message", replace(s, messages=s.messages & ~bit)
            for retain in (True,False):
                base=replace(s,messages=s.messages if retain else s.messages & ~bit)
                if bit == 1 and s.service_up:
                    yield "deliver permit", replace(base,service_has_permit=True)
                if bit == 2:
                    yield "deliver response", replace(base,delivered_view=s.response_view)


def explore():
    first=State();queue=deque([first]);seen={first};edges=0;late_completion=False;reverse={first:set()}
    while queue:
        state=queue.popleft();invariant(state)
        if state.auth_events == ("permit","revoke") and state.delivered_view >= 0:
            late_completion=True
        for action,nxt in transitions(state):
            invariant(nxt);edges+=1;reverse.setdefault(nxt,set()).add(state)
            if state.permit_view >= 0 and nxt.permit_view != state.permit_view:
                raise AssertionError("same request was retargeted")
            if state.response_view >= 0 and nxt.response_view != state.response_view:
                raise AssertionError("replay produced a different response")
            if nxt not in seen:seen.add(nxt);queue.append(nxt)
    complete={s for s in seen if s.authorizer_up and s.service_up and
              (s.delivered_view >= 0 or s.auth_events == ("revoke",))}
    recoverable=set(complete);queue=deque(complete)
    while queue:
        for previous in reverse[queue.popleft()]:
            if previous not in recoverable:recoverable.add(previous);queue.append(previous)
    assert recoverable == seen
    assert late_completion, "pre-revocation permit completion must remain representable"
    negatives=[State(auth_events=("revoke","permit"),request_view=0,permit_view=0),
               State(auth_events=("permit",),request_view=0,permit_view=1),
               State(auth_events=("permit",),request_view=0,permit_view=0,service_has_permit=True,response_view=1),
               State(service_has_permit=True),
               State(auth_events=("permit","permit"),request_view=0,permit_view=0)]
    for invalid in negatives:
        try:invariant(invalid)
        except AssertionError:continue
        raise AssertionError("forbidden policy was accepted")
    return dict(states=len(seen),edges=edges,negative_controls=len(negatives),
                all_states_have_resolution_path=True,pre_revoke_permit_can_complete_after_revoke=late_completion)


def main():
    parser=argparse.ArgumentParser(description=__doc__);parser.add_argument("--report",type=Path);args=parser.parse_args()
    result=explore();result.update(schema="wrp-read-permit-model/1",passed=True,
        created_utc=datetime.now(timezone.utc).isoformat(),
        scope="one honest authorizer, one data service, one scoped request and one update, with process-availability interleavings",
        exclusions=["proof verification","multiple audiences","key revocation","persistent log loss or torn writes","recovery replay","permanent data loss","runtime integration"],
        liveness="existence of a resolution path, no arbitrary-schedule completion guarantee")
    if args.report:
        args.report.parent.mkdir(parents=True,exist_ok=True)
        with args.report.open("x",encoding="utf-8") as out:json.dump(result,out,indent=2);out.write("\n")
    print(f"PASS ordered read permit: {result['states']} states, {result['edges']} edges, {result['negative_controls']} negative controls")


if __name__ == "__main__":main()
