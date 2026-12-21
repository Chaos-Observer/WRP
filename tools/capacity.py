"""WRP load-1. Logical payload arithmetic only. Python 3.10+, standard library."""
import argparse
import json
from pathlib import Path

INPUT = Path(__file__).resolve().parents[1] / "specs/v0.4/load-1.json"
KEYS = {"active", "neighbors", "state_bytes", "updates_per_s", "observers",
        "observer_feeds", "observer_bytes", "observer_hz", "agents",
        "decisions_per_min", "input_tokens", "output_tokens"}


def estimate(p):
    if set(p) != KEYS or any(type(v) is not int or v < 0 for v in p.values()):
        raise ValueError("Expected the load-1 nonnegative integer parameters")
    n = p["active"]
    others = max(0, n - 1)
    fanout = min(p["neighbors"], others)
    bits = 8 * p["state_bytes"] * p["updates_per_s"]
    viewer = 8 * p["observers"] * p["observer_feeds"] * p["observer_bytes"] * p["observer_hz"]
    per_min = p["agents"] * p["decisions_per_min"]
    return dict(full_bps=n * others * bits, local_bps=n * fanout * bits,
                viewer_bps=viewer, local_plus_viewers_bps=n * fanout * bits + viewer,
                input_tokens_per_min=per_min * p["input_tokens"],
                output_tokens_per_min=per_min * p["output_tokens"])


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config", type=Path, default=INPUT)
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args()
    data = json.loads(args.config.read_text(encoding="utf-8-sig"))
    if data["version"] != "load-1":
        raise ValueError("Unsupported workload version")
    rows = {}
    for item in data["scenarios"]:
        p = data["defaults"] | item
        name = p.pop("name")
        if name in rows:
            raise ValueError("Duplicate scenario name")
        rows[name] = estimate(p)
    if args.json:
        print(json.dumps(rows, indent=2))
        return
    print("scenario     full_Mbps    local_Mbps   viewers_Mbps   combined_Mbps   in_tok/s   out_tok/s")
    for name, result in rows.items():
        rates = [result[k] / 1e6 for k in ("full_bps", "local_bps", "viewer_bps", "local_plus_viewers_bps")]
        tokens = [result[k] / 60 for k in ("input_tokens_per_min", "output_tokens_per_min")]
        print(f"{name:10}" + "".join(f"{x:14.3f}" for x in rates + tokens))


if __name__ == "__main__":
    main()
