"""Prove recursive discovery never silently drops a relocated check."""
from pathlib import Path
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[2]


def inventory(*args):
    lines = subprocess.check_output(
        [sys.executable, str(ROOT / "tools/verify.py"), "--list", *args],
        cwd=Path(__file__).resolve().parent, text=True, encoding="utf-8"
    ).splitlines()
    assert lines and len(lines) == len(set(lines)), "empty or duplicate job list"
    return set(lines)


def main():
    full, quick = inventory(), inventory("--quick")
    assert len(quick) == 8 and quick < full
    drivers = {
        file.relative_to(ROOT).as_posix()
        for file in (ROOT / "conformance").rglob("check_*")
        if file.suffix in {".py", ".mjs"}
    }
    paired = "conformance/node/check_craft_session.mjs"
    driver = "conformance/scenarios/check_craft_session.py"
    assert paired in drivers and driver in full and paired not in full
    assert Path(paired).name in (ROOT / driver).read_text(encoding="utf-8")
    assert drivers - full == {paired}, sorted(drivers - full)
    for path in ("conformance/review/check_repository_layout.py", "tools/verify_module_map.py",
                 "conformance/node/check_route_withdrawal_v1.mjs", "conformance/node/check_zero_config_v1.mjs",
                 "tools/verify_release_design.py", "tools/verify_asset_contract.py",
                 "tools/test_prebuilt_replicas.py", "tools/models/test_simulate_region_capacity.py",
                 "wrp_lab.test_lab"):
        assert path in full, path
    for name in full:
        assert not Path(name).name.startswith("ssh_")
        if name != "wrp_lab.test_lab":
            assert (ROOT / name).is_file(), name
    print(f"PASS {len(full)} independent local jobs, {len(quick)} quick jobs, one paired Node driver")


if __name__ == "__main__":
    main()
