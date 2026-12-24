"""Offline preview inventory verification. Verify a trusted outer ZIP digest first.

This checks internal consistency only. Executing programs is opt-in. Never use
scripts or programs from an untrusted ZIP as a way to establish its origin.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import subprocess

BASIC = {"LICENSE", "NOTICE", "README.md", "THIRD-PARTY-NOTICES.txt", "sbom.spdx.json",
         "trial-report-v1.json", "check_preview.py"}
META = {"preview.json", "SHA256SUMS.txt"}
TARGETS = {"x86_64-pc-windows-msvc": "win-x64", "x86_64-unknown-linux-musl": "linux-x64",
           "aarch64-unknown-linux-musl": "linux-arm64"}
TRIAL_PROFILES = ["wrp-local-trial/1", "wrp-local-suite/2"]
SUITE_PROGRAMS = {f"wrp-{service}-{role}" for service in ("world", "alpine", "account", "account-assets", "social")
                  for role in ("client", "replica")} | {"wrp-trial"}
SUITE_PAGES = {"world/helios/index.html", "world/alpine/index.html", "world/pelagos/index.html",
               "inbox/index.html", "assets/index.html"}
WEB_FILES = {"index.html", "404.html", "site.webmanifest", "robots.txt", "sitemap.xml",
             "wrp-192.png", "wrp-512.png", "wrp.svg", "_headers", "CNAME",
             "THIRD-PARTY-NOTICES.txt", "sbom.cdx.json"}


def require(ok, message):
    if not ok:
        raise ValueError(message)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def digest_reader(reader, maximum):
    """Bound memory and count the bytes actually observed, even on a short read."""
    value = hashlib.sha256()
    size = 0
    while block := reader.read(256 * 1024):
        size += len(block)
        require(size <= maximum, "file exceeds verification limit")
        value.update(block)
    return size, value.hexdigest()


def file_digest(path, maximum=128 * 1024**2):
    with path.open("rb") as reader:
        return digest_reader(reader, maximum)


def decode(data):
    def unique(pairs):
        result = dict(pairs)
        require(len(pairs) == len(result), "duplicate key")
        return result
    return json.loads(data.decode("utf-8"), object_pairs_hook=unique)


def safe_name(name):
    return (isinstance(name, str) and 0 < len(name) <= 200 and
            all(re.fullmatch(r"[a-zA-Z0-9_-][a-zA-Z0-9._-]{0,95}", part)
                and not part.endswith(".")
                and not re.fullmatch(r"(?i:con|prn|aux|nul|com\d|lpt\d)(?:\..*)?", part)
                for part in name.split("/")))


def scan(root):
    """List physical files before opening any path named inside a manifest."""
    paths, names = {}, set()
    pending = [root]
    while pending:
        current = pending.pop()
        for path in current.iterdir():
            name = path.relative_to(root).as_posix()
            info = path.lstat()
            require(safe_name(name) and name.lower() not in names, "invalid or ambiguous path")
            require(not (getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT),
                    "reparse point")
            names.add(name.lower())
            require(len(names) <= 512, "too many files")
            if stat.S_ISDIR(info.st_mode):
                pending.append(path)
            else:
                require(stat.S_ISREG(info.st_mode) and info.st_size <= 128 * 1024**2,
                        "unsupported file or size")
                paths[name] = path
    return paths


def valid_revision(value):
    return isinstance(value, str) and re.fullmatch("[0-9a-f]{40}", value) is not None


def validate_web(paths, revision):
    manifest = decode(paths["release-manifest.json"].read_bytes())
    sources = manifest["sources"]
    require(manifest["schema"] == "wrp-static-web-release/1" and manifest["signed"] is False,
            "unsupported web build")
    require(manifest["sourceState"] == {"WRP": "clean", "WRP-Platform": "clean"}
            and sources["WRP"] == revision and valid_revision(sources["WRP-Platform"]),
            "web source mismatch or modified checkout")
    require(re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+(?:-[0-9a-z.-]+)?", manifest["version"]),
            "invalid web version")
    names = set()
    for item in manifest["files"]:
        name = item["path"]
        require(name in paths and name not in names and safe_name(name) and (
            name in WEB_FILES or re.fullmatch(r"static/[\w.-]+-[\w-]{8,}\.(?:js|css)", name)
            or re.fullmatch(r"(?:[a-z0-9-]+/){1,2}index\.html", name)), "unexpected web file")
        size, checksum = file_digest(paths[name], 2 * 1024**2)
        require(size == item["bytes"] and checksum == item["sha256"], "web digest mismatch")
        names.add(name)
    require({"index.html", "404.html", "world/helios/index.html", "THIRD-PARTY-NOTICES.txt",
             "sbom.cdx.json"} <= names and set(paths) == names | {"release-manifest.json"},
            "web inventory mismatch")
    result = {"revision": sources["WRP-Platform"], "version": manifest["version"]}
    if "trialProfiles" in manifest:
        require(manifest["trialProfiles"] == TRIAL_PROFILES and SUITE_PAGES <= names,
                "incompatible trial website")
        result["trial_profiles"] = TRIAL_PROFILES
    return result


def check(root, smoke=False):
    paths = scan(root.resolve(strict=True))
    require(META | BASIC <= set(paths), "incomplete preview")
    manifest = decode(paths["preview.json"].read_bytes())
    require(manifest["schema"] == "wrp-preview/1" and manifest["signed"] is False
            and manifest["channel"] == "controlled-preview" and valid_revision(manifest["revision"])
            and manifest["target"] in TARGETS, "unsupported preview")
    windows = TARGETS[manifest["target"]] == "win-x64"
    programs = manifest["programs"]
    require(sorted(set(programs)) == programs and all(re.fullmatch("wrp-[a-z0-9-]+", x) for x in programs)
            and {"wrp-trial", "wrp-world-client", "wrp-world-replica"} <= set(programs),
            "invalid program list")
    binaries = ["bin/" + x + (".exe" if windows else "") for x in programs]
    expected = BASIC | META | set(binaries)
    if windows:
        expected |= {"Check.cmd", "Verify.ps1"}
        if manifest["web"] is not None:
            expected.add("Play.cmd")
            if manifest["web"].get("trial_profiles") == TRIAL_PROFILES:
                expected.add("Suite.cmd")
    if manifest["web"] is not None:
        if manifest["web"].get("trial_profiles") == TRIAL_PROFILES:
            require(SUITE_PROGRAMS <= set(programs), "missing suite programs")
        web = {k[4:]: v for k, v in paths.items() if k.startswith("web/")}
        require(validate_web(web, manifest["revision"]) == manifest["web"], "web build mismatch")
        expected.update("web/" + k for k in web)
    require(set(paths) == expected, "file set mismatch")
    lines = paths["SHA256SUMS.txt"].read_text(encoding="ascii").splitlines()
    inventory = []
    entries = []
    for name in sorted(expected - {"SHA256SUMS.txt"}):
        size, checksum = file_digest(paths[name])
        entries.append(checksum + "  " + name)
        if name != "preview.json":
            inventory.append({"path": name, "bytes": size, "sha256": checksum})
    require(entries == lines and manifest["files"] == inventory, "content mismatch")
    report = {"schema": "wrp-preview-check/1", "integrity": True, "signed": False,
              "revision": manifest["revision"], "target": manifest["target"],
              "programs": len(programs), "smoke": False}
    if smoke:
        require(windows == (os.name == "nt"), "host and target mismatch")
        for binary in binaries:
            result = subprocess.run([str(paths[binary]), "--help"], stdin=subprocess.DEVNULL,
                                    capture_output=True, timeout=30)
            require(result.returncode == 0 and bool((result.stdout + result.stderr).strip()),
                    "help check failed for " + binary)
        trial = paths["bin/wrp-trial" + (".exe" if windows else "")]
        result = subprocess.run([str(trial), "check"], stdin=subprocess.DEVNULL,
                                capture_output=True, check=True, timeout=210)
        run = decode(result.stdout)
        schema = decode(paths["trial-report-v1.json"].read_bytes())
        steps = [row["const"] for row in schema["properties"]["checks"]["prefixItems"]]
        require(run["passed"] is True and run["cleaned"] is True and run["checks"] == steps
                and run["source_revision"] == manifest["revision"] and run["scope"] == "loopback"
                and run["public_reachability_tested"] is False, "trial mismatch")
        report.update(smoke=True, trial=run)
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path)
    parser.add_argument("--smoke", action="store_true", help="Run all help checks and a local trial after verification")
    args = parser.parse_args()
    try:
        result = check(args.directory, args.smoke)
    except (OSError, ValueError, KeyError, TypeError, RecursionError, subprocess.SubprocessError) as error:
        parser.error("Preview verification stopped (" + type(error).__name__ + ").")
    print(json.dumps(result, sort_keys=True))


if __name__ == "__main__":
    main()
