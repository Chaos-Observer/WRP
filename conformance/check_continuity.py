"""Offline toy migrations and presentation projections, Python 3.10+."""
import json
from pathlib import Path
from copy import deepcopy

SOURCE = Path(__file__).resolve().parents[1] / "specs/v0.4/continuity-1.json"


def convert(data):
    row = deepcopy(data)
    if row["format"] == 1:
        row["format"] = 2
        row["offset_mm"] = row.pop("offset_cm") * 10
    elif row["format"] == 2:
        row["format"] = 3
        row["elapsed_ms"] = row.pop("elapsed_s") * 1000
    else:
        raise ValueError("No conversion registered")
    return row


def project(row, device):
    if row["format"] != 3 or row["license"] != "public-view":
        raise ValueError("Unsupported view")
    if set(row["required"]) != {"public-view-v1"}:
        raise ValueError("Unsupported required capabilities")
    controls = {"text": ["1", "2"], "voice": ["east", "west"], "touch": ["left", "right"]}
    if row["actions"] != ["choose-east", "choose-west"]:
        raise ValueError("Action mapping unavailable")
    return dict(zip(controls[device], row["actions"]))


def check(condition, message):
    if not condition:
        raise AssertionError(message)


def run():
    source = json.loads(SOURCE.read_text(encoding="utf-8"))
    row = convert(convert(source))
    expected = {"world":"station", "event":"ev-17", "author":"lin", "license":"public-view",
                "offset_mm":1250, "elapsed_ms":4000, "optional":{"old-haptics":"AAEC"}}
    check(all(row[k] == v for k, v in expected.items()), row)
    check(source == json.loads(SOURCE.read_text(encoding="utf-8")), "changed source")
    for device, east in (("text","1"), ("voice","east"), ("touch","left")):
        view = project(row, device)
        check(view[east] == "choose-east" and set(view.values()) == {"choose-east","choose-west"}, view)
    for patch in ({"required": ["public-view-v1", "new-consent"]}, {"license":"expired"},
                  {"actions":["choose-east"]}, {"format":4}):
        try:
            project(row | patch, "text")
        except ValueError:
            continue
        raise AssertionError(patch)
    print("continuity-1: 2 conversions, 3 input maps, 4 rejection cases passed")


if __name__ == "__main__":
    run()
