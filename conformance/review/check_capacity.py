"""Check the workload estimator through its CLI, without simulating a runtime."""
import json
from pathlib import Path
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[2]
CLI = ROOT / "tools/models/capacity.py"


def execute(*args):
    return subprocess.run([sys.executable, str(CLI), "--json", *args],
                          capture_output=True, text=True)


def verify(ok, detail):
    if not ok:
        raise RuntimeError(detail)


def main():
    result = execute()
    verify(result.returncode == 0, result.stderr)
    data = json.loads(result.stdout)
    verify(data["single"]["local_bps"] == data["single"]["full_bps"] == 0,
           "single participant should have no remote neighbors")
    verify(data["small"]["full_bps"] == 79_200_000, "full broadcast")
    verify(data["event"]["local_plus_viewers_bps"] == 558_400_000, "mixed event")
    verify(data["arena"]["local_bps"] == 40_000_000_000, "fixed neighborhood")
    verify(data["agents"]["input_tokens_per_min"] == 1_500_000_000 and
           data["agents"]["output_tokens_per_min"] == 500_000_000, "AI workload")
    fixture = json.loads((ROOT / "specs/v0.4/load-1.json").read_text(encoding="utf-8"))
    with tempfile.TemporaryDirectory() as tmp:
        config = Path(tmp) / "test.json"
        fixture["scenarios"] = [{"name":"pair", "active":2, "neighbors":100},
                                {"name":"empty", "active":0, "observers":1}]
        config.write_text(json.dumps(fixture), encoding="utf-8")
        result = execute("--config", str(config))
        verify(result.returncode == 0, result.stderr)
        data = json.loads(result.stdout)
        verify(data["pair"]["local_bps"] == data["pair"]["full_bps"] == 16_000,
               "fanout must cap at one peer")
        verify(data["empty"]["local_plus_viewers_bps"] == 1600, "independent public feed")
        for invalid in (-1, True, 0.1):
            fixture["scenarios"][0]["active"] = invalid
            config.write_text(json.dumps(fixture), encoding="utf-8")
            verify(execute("--config", str(config)).returncode != 0, "invalid active count")
    print("load-1: broadcast, neighborhood, mixed, AI, boundary and invalid-input checks passed")


if __name__ == "__main__":
    main()
