"""Independent offline checks for the account-assets public JSON boundary.

No service calls, private keys or Rust process. Shape and matching replies do
not grant access. Live admission is exercised by tools/multihost.
"""

from collections import Counter
import json
from pathlib import Path
import re
import unicodedata

from jsonschema import Draft202012Validator

BASE = Path(__file__).resolve().parents[2] / "specs" / "assets" / "account"
U64 = (1 << 64) - 1
PROFILE = "account-assets-raft-host/1"
EVENTS = 256
OUTCOMES = {"Transfer": "Transferred", "Issue": "Issued", "Release": "Released", "Reserve": "Reserved"}
CONTROLS = {
    "AddDevice": "DeviceAdded",
    "RevokeDevice": "DeviceRevoked",
    "ApproveRecovery": "RecoveryApproved",
    "CancelRecovery": "RecoveryCancelled",
    "CommitRecovery": "RecoveryCommitted",
    "ProposeRecovery": "RecoveryProposed",
}


def require(ok):
    if not ok:
        raise ValueError("account asset contract mismatch")


def unique(pairs):
    data = {}
    for key, value in pairs:
        require(key not in data)
        data[key] = value
    return data


def invalid(token):
    raise ValueError("invalid number")


def loads(raw, maximum=None):
    if maximum is not None:
        require(len(raw) <= maximum)
    return json.loads(
        raw.decode("utf8"),
        object_pairs_hook=unique,
        parse_constant=invalid,
        parse_float=invalid,
        parse_int=lambda s: int(s) if s != "-0" else invalid(s),
    )


def encode(value):
    return json.dumps(value, separators=(",", ":"), ensure_ascii=False).encode("utf8")


def variant(obj):
    if isinstance(obj, str):
        return obj, None
    (pair,) = obj.items()
    return pair


def decimal(s, bound=U64):
    require(isinstance(s, str) and re.fullmatch(r"0|[1-9][0-9]{0,19}", s) and int(s) <= bound)
    return int(s)


def item(s):
    require(1 <= len(s.encode("utf8")) <= 96 and s.strip() == s)
    require(not any(unicodedata.category(c) == "Cc" for c in s))


def scoped(row, ctx, fields):
    require(all(row[k] == ctx[k] for k in fields))


def submission(row, ctx):
    scoped(row, ctx, ("world", "account"))
    _, action = variant(row["action"])
    decimal(row["expected_revision"])
    item(action["item"])
    decimal(action["quantity"])


def request(msg, ctx):
    require(msg["enrollment_policy"] == ctx["policy"] and any(ctx["request"]))
    name, body = variant(msg["command"])
    if name in ("Lookup", "Submit"):
        submission(body, ctx)
        if name == "Submit":
            require(body["operation"] == ctx["request"])
    elif name == "Balance":
        item(body["item"])
    elif name == "Inventory" and body["cursor"] is not None:
        c = body["cursor"]
        scoped(c, ctx, ("world", "account", "policy"))
        item(c["after"])
        decimal(c["revision"])
    elif name == "Control":
        intent = body["intent"]
        require(body["account"] == ctx["account"] and intent["operation"] == ctx["request"])
        if "ProposeRecovery" in intent["command"]:
            p = intent["command"]["ProposeRecovery"]["proposal"]
            members = p["new_recovery"]["members"]
            controllers = p["new_controllers"]
            require(p["old_epoch"] == intent["expected_epoch"])
            require(sorted(members) == members and sorted(controllers) == controllers)
            require(p["new_recovery"]["threshold"] <= len(members))
            require(not any(person in members for person in controllers))
    return name, body


def holding(row):
    item(row["item"])
    amount = decimal(row["available"]) + decimal(row["reserved"])
    require(amount <= U64)
    return amount


def inventory(page, body, ctx):
    require(page["account"] == ctx["account"])
    decimal(page["revision"], EVENTS)
    rows, last = page["items"], body["cursor"]
    require(len(rows) <= body["limit"])
    names = [entry["item"] for entry in rows]
    require(sorted(set(names)) == names and all(holding(row) > 0 for row in rows))
    if last:
        require(last["revision"] == page["revision"] and (not names or names[0] > last["after"]))
    if page["next"] is not None:
        c = page["next"]
        scoped(c, ctx, ("world", "account", "policy"))
        require(
            len(rows) == body["limit"] and names[-1] == c["after"] and c["revision"] == page["revision"]
        )


def reply(cmd, response, frame_class, ctx):
    name, body = cmd
    tag, out = variant(response)
    error = tag in ("Invalid", "Rejected", "Unavailable")
    require(frame_class == ("Error" if error else "Decision"))
    if error:
        if tag == "Rejected" and isinstance(out, dict):
            stale = out["Stale"]
            if name == "Submit":
                expected = body["expected_revision"]
            else:
                require(name == "Inventory" and body["cursor"] is not None)
                expected = body["cursor"]["revision"]
            require(
                expected == stale["expected"] and decimal(stale["actual"], EVENTS) != decimal(expected)
            )
        return
    if name == "Probe":
        require(tag == "Leader" and out["profile"] == PROFILE)
        scoped(out, ctx, ("world", "account", "policy"))
    elif name == "Access":
        require(tag == "Access" and out["account"] == ctx["account"])
        require(out["read"] or out["spend"] or out["issue"])
    elif name == "Control":
        intent = body["intent"]
        command, _ = variant(intent["command"])
        require(tag == "Controlled" and out["operation"] == intent["operation"])
        require(out["outcome"] == CONTROLS[command])
        require(out["epoch"] == intent["expected_epoch"] + (command == "CommitRecovery"))
    elif name == "Balance":
        require(tag == "Balance" and out["actor"] == ctx["account"] and out["item"] == body["item"])
        decimal(out["revision"], EVENTS)
        holding(out)
    elif name == "Inventory":
        require(tag == "Inventory")
        inventory(out, body, ctx)
    elif tag == "Unconfirmed":
        require(name == "Lookup")
    else:
        require(name in ("Lookup", "Submit") and tag == "Confirmed" and out["original"] == body)
        decision = out["decision"]
        action, data = variant(body["action"])
        require(decimal(data["quantity"]) != 0 and ("to" not in data or any(data["to"])))
        require(decision["operation"] == body["operation"] and decision["outcome"] == OUTCOMES[action])
        require(decimal(body["expected_revision"]) + 1 == decimal(decision["revision"], EVENTS))
        require(name != "Lookup" or decision["replayed"])


def check_suites():
    schema = loads((BASE / "messages.schema.json").read_bytes())
    Draft202012Validator.check_schema(schema)
    validators = {
        name: Draft202012Validator({"$defs": schema["$defs"], "$ref": "#/$defs/" + name})
        for name in ("input", "response", "recovery")
    }

    def validate(name, obj):
        raw = encode(obj)
        require(loads(raw, 16384 if name == "response" else 8192) == obj)
        require(validators[name].is_valid(obj))

    names, counts = set(), Counter()
    for path, group, expected in (
        ("requests", "request", 67),
        ("replies", "reply", 53),
        ("recovery", "recovery", 11),
    ):
        data = loads((BASE / "vectors" / (path + ".json")).read_bytes())
        ctx = data["context"]
        require(
            data["profile"] == "wrp-account-asset-conformance/1" and len(data["vectors"]) == expected
        )
        for case in data["vectors"]:
            name = case["name"]
            require(name not in names and case["expect"] in (group, "reject-" + group))
            names.add(name)
            counts[case["expect"]] += 1
            if group == "reply":
                # A malformed triggering request must never satisfy a negative reply vector.
                validate("input", case["input"])
                cmd = request(case["input"], ctx)
            try:
                if group == "request":
                    validate("input", case["input"])
                    request(case["input"], ctx)
                elif group == "reply":
                    validate("response", case["reply"])
                    reply(cmd, case["reply"], case["kind"], ctx)
                else:
                    file = case["file"]
                    validate("recovery", file)
                    require(file["enrollment_policy"] == ctx["policy"])
                    submission(file["original"], ctx)
                accepted = True
            except ValueError:
                accepted = False
            if accepted != (case["expect"] == group):
                raise AssertionError(f"unexpected outcome for {name}")
    require(len(counts) == 6)
    return counts


def check_browser():
    """Check the HTTP projection independently of a running replica."""
    from copy import deepcopy
    schema = loads((BASE / "messages.schema.json").read_bytes())
    def validator(name):
        return Draft202012Validator({"$defs": schema["$defs"], "$ref": "#/$defs/" + name})
    session_shape, input_shape = map(validator, ("browserSession", "browserInput"))
    source = loads((BASE / "vectors" / "replies.json").read_bytes())
    requests = {v["name"]: v["input"] for v in source["vectors"]}
    suite = loads((BASE / "vectors" / "browser.json").read_bytes())
    require(suite["profile"] == "wrp-account-asset-browser-conformance/1")
    require(len(suite["vectors"]) == len({v["name"] for v in suite["vectors"]}) == 16)
    require(session_shape.is_valid(suite["session"]))
    for field in suite["session"]:
        truncated = dict(suite["session"])
        del truncated[field]
        require(not session_shape.is_valid(truncated))
    for case in suite["vectors"]:
        session = deepcopy(suite["session"])
        session.update({k: case[k] for k in session if k in case})
        if case.get("rotate"):
            session["grant"]["enrollment"] = [99] * 16
        msg = deepcopy(requests[case["source"]])
        if case.get("action") == "Issue":
            action = msg["command"]["Submit"]["action"]
            action["Issue"] = action.pop("Transfer")
        try:
            require(session_shape.is_valid(session) and input_shape.is_valid(msg))
            ctx = dict(source["context"], world=session["world"], account=session["actor"],
                       policy=session["enrollment_policy"])
            name, body = request(msg, ctx)
            require(name in ("Balance", "Inventory", "Submit", "Lookup"))
            if name == "Submit":
                require(body["grant"] == session["grant"])
                require(session["issue" if "Issue" in body["action"] else "spend"])
            allowed = True
        except ValueError:
            allowed = False
        if allowed != case["allow"]:
            raise AssertionError("unexpected companion outcome: " + case["name"])
    return len(suite["vectors"])


def check_raw_limits():
    for raw in (
        b'{"profile":1,"profile":2}',
        b'{"a":{"epoch":1,"epoch":1}}',
        b"\xff",
        b"-0",
        b"2.0",
        b"NaN",
    ):
        try:
            loads(raw)
        except ValueError:
            continue
        raise AssertionError("ambiguous JSON accepted")
    for maximum in (8192, 16384):
        full = b'"Probe"'.ljust(maximum)
        require(loads(full, maximum) == "Probe")
        try:
            loads(full + b" ", maximum)
        except ValueError:
            continue
        raise AssertionError("excess bytes accepted")


if __name__ == "__main__":
    check_raw_limits()
    summary = check_suites()
    print(f'PASS {check_browser()} account inventory companion vectors')
    print(
        f"PASS {sum(summary.values())} public account asset vectors and raw JSON limits", dict(summary)
    )
