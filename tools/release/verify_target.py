"""Exercise an independently verified preview on its native host. No remote probes."""
import argparse
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile
from threading import Timer
from urllib.error import HTTPError
from urllib.request import build_opener, HTTPRedirectHandler, ProxyHandler, Request

from check_preview import check, decode, require, TRIAL_PROFILES


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise ValueError("loopback must never redirect")


def inventory_session(opener, origin, session, player):
    """Bind the fresh account's request function, keeping its bearer in memory only."""
    def read(path, body=None):
        headers = {"Origin": origin, "Authorization": "Bearer " + session["capability"]}
        if body is not None:
            headers["Content-Type"] = "application/json"
        req = Request(session["address"] + path, data=body, headers=headers)
        with opener.open(req, timeout=16) as response:
            require(response.status == 200 and response.headers.get("Cache-Control") == "no-store"
                    and response.headers.get("Access-Control-Allow-Origin") == origin, "inventory response headers")
            raw = response.read(16385)
            require(len(raw) <= 16384, "inventory reply too large")
            return decode(raw)
    view = read("/session")
    require(view["host_profile"] == "account-assets-raft-host/1" and view["actor"] == [player] * 32
            and view["grant"] == {"device": [player] * 32, "epoch": 0, "enrollment": [player] * 16}
            and view["read"] is True and view["spend"] is True and view["issue"] is (player == 1),
            "inventory device or role mismatch")

    def request(command):
        return read("/request", json.dumps({
            "profile": view["host_profile"], "enrollment_policy": view["enrollment_policy"],
            "command": command,
        }).encode("utf8"))

    require(view["read_policy"] == "quorum-read-index", "unexpected inventory read policy")
    return view, request


def inventory_roundtrip(devices):
    """Use only this fresh suite's volatile identities. Never export requests or capabilities."""
    require(len(devices) == 2, "expected two asset devices")
    (first, send), (second, receive) = devices
    require(first["world"] == second["world"] and first["enrollment_policy"] == second["enrollment_policy"]
            and first["actor"] != second["actor"], "asset device domain mismatch")
    item = "trial-alloy"

    def holdings(revision, amounts):
        for (view, request), (available, reserved) in zip(devices, amounts, strict=True):
            rows = [{"item": item, "available": str(available), "reserved": str(reserved)}]
            expected = {"account": view["actor"], "revision": str(revision),
                        "items": rows if available + reserved else [], "next": None}
            require(request({"Inventory": {"limit": 1, "cursor": None}}) == {"Inventory": expected},
                    "unexpected account inventory or revision")

    def original(view, revision, action):
        return {"world": view["world"], "account": view["actor"], "grant": view["grant"],
                "operation": [revision + 17] * 16, "expected_revision": str(revision), "action": action}

    def confirm(request, intent, outcome, lookup=False):
        reply = request({"Lookup" if lookup else "Submit": intent})
        decision = {"operation": intent["operation"], "revision": str(int(intent["expected_revision"]) + 1),
                    "outcome": outcome, "replayed": lookup}
        require(reply == {"Confirmed": {"original": intent, "decision": decision}},
                "asset decision differs from the exact original")

    holdings(0, [(0, 0), (0, 0)])
    issue = {"Issue": {"item": item, "to": first["actor"], "quantity": "10"}}
    try:
        receive({"Submit": original(second, 0, issue)})
    except HTTPError as error:
        error.close()
        require(error.code == 403, "expected device issue refusal")
    else:
        raise ValueError("asset portal allowed issue without grant")
    confirm(send, original(first, 0, issue), "Issued")
    transfer = original(first, 1, {"Transfer": {"item": item, "to": second["actor"], "quantity": "4"}})
    confirm(send, transfer, "Transferred")
    confirm(send, transfer, "Transferred", lookup=True)
    holdings(2, [(6, 0), (4, 0)])
    one = {"item": item, "quantity": "1"}
    confirm(receive, original(second, 2, {"Reserve": one}), "Reserved")
    holdings(3, [(6, 0), (3, 1)])
    confirm(receive, original(second, 3, {"Release": one}), "Released")
    holdings(4, [(6, 0), (4, 0)])


def launch_error(raw):
    # Only share known error codes. A failed process can also write file paths
    # or other private configuration to stderr.
    known = {b"replica_port_in_use", b"replica_port_unavailable", b"replica_stack_exhausted",
             b"replica_panic", b"replica_memory_exhausted", b"replica_initialization_failed",
             b"replica_closed_before_ready", b"incomplete_startup_reply", b"quorum_read_timeout",
             b"unsupported_suite_website", b"web_source_revision_mismatch", b"web_inventory_mismatch",
             b"device_enrollment_failed", b"unexpected_replica"}
    match = re.search(rb"(?m)^Trial stopped \(([a-z_]{1,48})\)\.", raw[:8192])
    if match and match[1] in known:
        return "launcher did not become ready (" + match[1].decode("ascii") + ")"
    return "launcher did not become ready"


def launch(root, binary, suite):
    mode = "suite" if suite else "play"
    services = ["helios", "alpine", "pelagos", "assets", "social"] if suite else ["helios"]
    suffix = r"/\?suite=1" if suite else r"/world/helios\?trial=1"
    path = "/__wrp_trial/suite" if suite else "/__wrp_trial/session"
    opener = build_opener(ProxyHandler({}), NoRedirect())
    with tempfile.TemporaryDirectory(prefix="wrp-trial-check-") as tmp:
        env = dict(os.environ, TEMP=tmp, TMP=tmp, TMPDIR=tmp)
        with subprocess.Popen([binary, mode], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                              stderr=subprocess.PIPE, env=env) as child:
            deadline = Timer(180, child.kill)
            deadline.daemon = True
            deadline.start()
            try:
                url = child.stdout.readline(200).decode("ascii").strip()
                match = re.fullmatch(r"(http://127\.0\.0\.1:[1-9][0-9]{0,4})" + suffix, url)
                if not match:
                    if not url:
                        raise ValueError(launch_error(child.stderr.read(8192)))
                    raise ValueError("unexpected launcher URL")
                origin = match[1]
                routes = ["/world/helios", "/account", "/world/pelagos", "/world/alpine", "/assets", "/inbox"]
                for page in routes:
                    with opener.open(origin + page, timeout=5) as response:
                        require(response.geturl() == origin + page and response.status == 200
                                and response.read(2**21) == (root / "web" / page[1:] / "index.html").read_bytes(),
                                "different static route")
                sessions, addresses, devices = set(), set(), []
                for service in services:
                    for player in (1, 2):
                        body = f"{service}:{player}" if suite else str(player)
                        request = Request(origin + path, data=body.encode("ascii"),
                                          headers={"Origin": origin, "X-WRP-Trial": "1", "Sec-Fetch-Site": "same-origin"})
                        with opener.open(request, timeout=5) as response:
                            require(response.geturl() == origin + path and response.status == 200 and
                                    response.headers.get("Cache-Control") == "no-store", "wrong session headers")
                            raw = response.read(1025)
                            require(len(raw) <= 1024, "session response too large")
                            session = decode(raw)
                            require(session["profile"] == TRIAL_PROFILES[int(suite)]
                                    and session["player"] == player and (not suite or session["service"] == service)
                                    and re.fullmatch(r"[0-9a-f]{64}", session["capability"])
                                    and re.fullmatch(r"http://127\.0\.0\.1:[1-9][0-9]{0,4}", session["address"]),
                                    "wrong session binding")
                            if service == "assets":
                                devices.append(inventory_session(opener, origin, session, player))
                            sessions.add(session["capability"])
                            addresses.add(session["address"])
                require(len(addresses) == len(sessions) == 2 * len(services), "session reuse")
                if suite:
                    inventory_roundtrip(devices)
            finally:
                try:
                    child.stdin.close()
                    child.wait(timeout=45)
                except subprocess.TimeoutExpired:
                    child.kill()
                    child.wait(timeout=10)
                    raise
                finally:
                    deadline.cancel()
            require(child.returncode == 0 and not list(Path(tmp).iterdir()), "incomplete trial shutdown")
    result = {"services": len(services), "sessions": len(sessions), "routes": len(routes), "cleaned": True}
    if suite:
        result["asset_conservation"] = True
    return result


def exercise(root):
    root = root.resolve(strict=True)
    result = check(root, smoke=True)
    info = decode((root / "preview.json").read_bytes())
    binary = str(root / "bin" / ("wrp-trial.exe" if os.name == "nt" else "wrp-trial"))
    runs = {}
    for family in ("IPv4", "IPv6"):
        raw = subprocess.run([binary, "check", "--" + family.lower()], capture_output=True, check=True,
                             stdin=subprocess.DEVNULL, timeout=210).stdout
        report = decode(raw)
        require(report["passed"] is True and report["cleaned"] is True and report["family"] == family
                and report["scope"] == "loopback" and report["public_reachability_tested"] is False
                and report["source_revision"] == result["revision"] and report["checks"] == result["trial"]["checks"],
                "unexpected dual-stack loopback result")
        runs[family] = report
    stats = {"schema": "wrp-target-check/1", "check": result, "trials": runs, "web": info["web"]}
    if info["web"] is not None:
        require(info["web"].get("trial_profiles") == TRIAL_PROFILES, "missing trial profiles")
        stats.update(play=launch(root, binary, False), suite=launch(root, binary, True))
    return stats


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path)
    parser.add_argument("--execute", action="store_true", required=True, help="Run the trusted programs on loopback")
    args = parser.parse_args()
    print(json.dumps(exercise(args.directory), sort_keys=True))
