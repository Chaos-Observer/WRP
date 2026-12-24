"""Bind trusted GitHub audit and target-lab reports to the exact published bytes.

This offline consistency check trusts the lab controller and the prior audit.
It does not repeat Sigstore verification, authenticate physical placement, or
establish public-network or independent-operator acceptance.
"""
import argparse
from datetime import datetime
import json
from pathlib import Path
import re
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools"))

import audit_github as origin
from catalog import audit as archive_inventory, catalog
from check_preview import TARGETS, decode, file_digest, require, scan, sha, valid_revision
from evidence.distributed import concurrency
from evidence.trial import read_report
from verify_distributed_preview import inputs

REPORT_LIMIT = 1024 * 1024
VERIFIERS = {"catalog.py", "check_preview.py", "target_check.py", "verify_target.py"}


def bounded(path, limit=REPORT_LIMIT):
    require(origin.physical(path), "expected a regular input file")
    with path.open("rb") as stream:
        raw = stream.read(limit + 1)
    require(0 < len(raw) <= limit, "unexpected report size")
    return raw


def audit_receipt(value):
    version, sources = value["version"], value["sources"]
    require(isinstance(version, str) and re.fullmatch(origin.ALPHA, version)
            and set(sources) == {"WRP", "WRP-Platform"}
            and all(valid_revision(v) for v in sources.values()), "invalid audit source pair")
    tag = "wrp-preview-v" + version
    require(value["schema"] == "wrp-github-preview-audit/1" and value["tag"] == tag
            and value["release"] == origin.URL + "/releases/tag/" + tag
            and value["workflow"] == origin.WORKFLOW and valid_revision(value["tag_object"])
            and value["github_build_provenance"] is True and value["application_signed"] is False,
            "unexpected audit identity or scope")
    identity = value["repository_identity"]
    require(set(identity) == {"repository_id", "owner_id"}
            and all(isinstance(v, str) and re.fullmatch(r"[1-9][0-9]{0,19}", v)
                    for v in identity.values()), "invalid repository identity")
    verifier = re.match(r"gh version (\d+)\.(\d+)\.(\d+)(?: |$)", value["verifier"])
    require(verifier and tuple(map(int, verifier.groups())) >= (2, 108, 0), "unsupported audit verifier")
    assets = value["assets"]
    rows = [{"name": name, "state": "uploaded", "size": row["bytes"],
             "digest": "sha256:" + row["sha256"],
             "browser_download_url": origin.URL + "/releases/download/" + tag + "/" + name}
            for name, row in assets.items()]
    require(origin.asset_inventory(rows, version) == assets, "invalid audit asset inventory")
    return version, sources, assets


def trial(value, target, revision, family=None):
    report = read_report(json.dumps(value, separators=(",", ":")).encode("utf-8"))
    expected_os = "windows" if target == "x86_64-pc-windows-msvc" else "linux"
    expected_arch = "aarch64" if target.startswith("aarch64") else "x86_64"
    require(report["passed"] is True and report["cleaned"] is True and report["stopped_at"] is None
            and report["source_revision"] == revision and report["family"] in {"IPv4", "IPv6"}
            and (family is None or report["family"] == family)
            and report["os"] == expected_os and report["arch"] == expected_arch
            and report["physical_hosts"] == report["operators"] == 1 and report["voters"] == 3
            and report["portal_required"] is False and report["public_reachability_tested"] is False,
            "incomplete or misplaced target trial")
    return {"family": report["family"], "checks": len(report["checks"]),
            "duration_ms": report["duration_ms"]}


def target_report(report, expected, programs, web):
    remote = expected["target"] != "x86_64-pc-windows-msvc"
    keys = {"schema", "source", "host_test", "input", "result", "tested_utc", "verifier_sha256"}
    require(set(report) == keys | ({"private_directory_cleaned"} if remote else set())
            and report["schema"] == "wrp-target-lab/1" and report["source"] == "hosted"
            and report["host_test"] == "loopback"
            and (not remote or report["private_directory_cleaned"] is True)
            and report["input"] == expected, "target report does not bind the audited archive")
    date = datetime.fromisoformat(report["tested_utc"])
    require(date.utcoffset() is not None, "target timestamp needs a timezone")
    verifier = report["verifier_sha256"]
    require(set(verifier) == VERIFIERS and all(isinstance(v, str) and re.fullmatch("[a-f0-9]{64}", v)
                                              for v in verifier.values()), "invalid target verifier inventory")
    result = report["result"]
    combined = web is not None
    require(set(result) == {"schema", "check", "trials", "web"} | ({"play", "suite"} if combined else set())
            and result["schema"] == "wrp-target-check/1" and result["web"] == web,
            "unexpected target result or website")
    checked = result["check"]
    target, revision = expected["target"], expected["revision"]
    require(set(checked) == {"schema", "integrity", "signed", "smoke", "programs", "revision", "target", "trial"}
            and checked["schema"] == "wrp-preview-check/1" and checked["integrity"] is True
            and checked["smoke"] is True and checked["signed"] is False
            and type(checked["programs"]) is int and checked["programs"] == len(programs)
            and checked["target"] == target and checked["revision"] == revision,
            "incomplete executable inventory or source binding")
    trial(checked["trial"], target, revision)
    require(set(result["trials"]) == {"IPv4", "IPv6"}, "missing address-family trial")
    trials = {family: trial(row, target, revision, family) for family, row in result["trials"].items()}
    if combined:
        require(result["play"] == {"cleaned": True, "routes": 6, "services": 1, "sessions": 2}
                and result["suite"] == {"asset_conservation": True, "cleaned": True,
                                        "routes": 6, "services": 5, "sessions": 10},
                "incomplete bundled website or asset trial")
        require(all(type(v) is int for k, v in result["suite"].items()
                    if k not in {"asset_conservation", "cleaned"})
                and all(type(v) is int for k, v in result["play"].items() if k != "cleaned")
                and result["play"]["cleaned"] is True and result["suite"]["cleaned"] is True
                and result["suite"]["asset_conservation"] is True, "invalid suite counters")
    return {"target": target, "variant": "combined" if combined else "native",
            "archive_sha256": expected["digest"], "tested_utc": report["tested_utc"],
            "programs": len(programs), "trials": trials, "bundled_site_tested": combined,
            "remote_temporary_directory_removed": True if remote else None,
            "trial_temporary_directories_removed": True}


def review(audit_root, reports, native, local_path, physical_path):
    raw_audit = bounded(audit_root / "audit.json", 131072)
    receipt = decode(raw_audit)
    version, sources, assets = audit_receipt(receipt)
    folder = audit_root / "assets"
    require(origin.physical(folder, directory=True) and set(scan(folder)) == set(assets), "changed audit files")
    require(all(origin.matches(folder / name, row) for name, row in assets.items()), "audited asset bytes changed")
    origin.verify_catalog(folder, version, sources)
    _, programs, revisions = catalog(folder, version)
    require(revisions == sources, "mixed source pair")
    expected_reports = {}
    targets = []
    verifiers = None
    for target, suffix in TARGETS.items():
        for variant in ("", "-native"):
            name = f"WRP-{version}-controlled-preview-unsigned-{suffix}{variant}.zip"
            info, hashes = archive_inventory(folder / name)
            expected = {"digest": assets[name]["sha256"], "revision": sources["WRP"], "target": target,
                        "version": version, "web": None if variant else sources["WRP-Platform"]}
            report_name = Path(name).stem + ".physical.json"
            raw = bounded(reports / report_name)
            report = decode(raw)
            targets.append(target_report(report, expected, programs[target], info["web"]))
            expected_reports[report_name] = sha(raw)
            if verifiers is None:
                verifiers = report["verifier_sha256"]
            require(report["verifier_sha256"] == verifiers, "mixed target verifiers")
            if variant:
                extracted = native / ("windows" if target == "x86_64-pc-windows-msvc" else target)
                require(sha(bounded(extracted / "preview.json")) == hashes["preview.json"],
                        "extracted manifest differs from the audited ZIP")
    require({p.name for p in reports.iterdir()} == set(expected_reports), "unexpected or missing target report")
    for name in ("catalog.py", "check_preview.py", "verify_target.py"):
        blob = subprocess.check_output(["git", "show", sources["WRP"] + ":tools/release/" + name], cwd=ROOT)
        require(sha(blob) == verifiers[name], "target verifier differs from the reviewed source revision")
    joint = {}
    for label, path, local in (("local", local_path, True), ("physical", physical_path, False)):
        raw = bounded(path)
        expected_inputs = inputs(native.resolve(strict=True), sources["WRP"], local)
        require(expected_inputs["programs"] == ({"x86_64-pc-windows-msvc": programs["x86_64-pc-windows-msvc"]}
                                                if local else programs), "different joint-trial binaries")
        report = decode(raw)
        require(report["revision"] == sources["WRP"], "joint source revision differs")
        joint[label] = {"report_sha256": sha(raw), **concurrency(report, local, expected_inputs)}
    require(bounded(audit_root / "audit.json", 131072) == raw_audit
            and all(sha(bounded(reports / name)) == value for name, value in expected_reports.items())
            and all(origin.matches(folder / name, row) for name, row in assets.items()),
            "audit or target inputs changed during comparison")
    return {"schema": "wrp-hosted-preview-evidence/1", "release": receipt["release"], "sources": sources,
            "audit_receipt_sha256": sha(raw_audit), "origin_audit": receipt,
            "target_report_sha256": expected_reports, "target_verifier_sha256": verifiers,
            "targets": targets, "joint_trials": joint, "application_signed": False,
            "public_network": False, "independent_operators": False, "release_acceptance": False,
            "scope": "Trusted lab controller. Six exact hosted archives on three enrolled target machines. "
                     "Per-target dual-stack loopback is separate from the 21-voter private IPv4 joint trial. "
                     "Three tracked verifier digests match the reviewed Git source. The external target_check helper is "
                     "bound by the same recorded digest on all six reports, but its source is not in this repository. "
                     "This report trusts the prior GitHub audit and controller. It does not attest machine identity, "
                     "prove global reachability or grant production acceptance."}


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    for name in ("audit-root", "reports", "native", "local", "physical", "output"):
        cli.add_argument("--" + name, type=Path, required=True)
    args = cli.parse_args()
    try:
        result = review(args.audit_root, args.reports, args.native, args.local, args.physical)
        with args.output.open("x", encoding="utf-8", newline="\n") as stream:
            json.dump(result, stream, indent=2, sort_keys=True)
            stream.write("\n")
    except (OSError, ValueError, KeyError, TypeError):
        cli.error("Expected unchanged audited archives, six complete target reports and two complete joint trials.")
    print("PASS six hosted target archives, matched 258-case local and private three-host joint trials")


if __name__ == "__main__":
    main()
