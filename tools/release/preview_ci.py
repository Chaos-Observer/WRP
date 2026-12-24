"""Read-only build gates for the explicitly tagged controlled preview."""
import argparse
import json
import os
from pathlib import Path
import re
from zipfile import ZipFile

from catalog import audit, catalog
from check_preview import TARGETS, decode, file_digest, require, valid_revision
from preview import VERSION, git, host_target
from verify_target import exercise


def parse_tag(name, raw, head, branch):
    require(name == "wrp-preview-v" + VERSION, "tag differs from the reviewed build version")
    require(valid_revision(head) and head == branch, "expected the tip of wrp-v1-alpha")
    headers, separator, body = raw.partition("\n\n")
    require(separator and headers.splitlines()[:3] == ["object " + head, "type commit", "tag " + name],
            "expected an annotated tag pointing directly at this commit")
    match = re.fullmatch(r"WRP-Platform ([0-9a-f]{40})\n?", body)
    require(match, "expected exactly one pinned portal commit")
    return match[1]


def tag():
    name = os.environ["GITHUB_REF_NAME"]
    require(os.environ["GITHUB_REF_TYPE"] == "tag" and os.environ["GITHUB_EVENT_NAME"] == "push"
            and os.environ["GITHUB_REPOSITORY"] == "Chaos-Observer/WRP", "unexpected trigger")
    require(name == "wrp-preview-v" + VERSION, "wrong preview tag")
    head = git("rev-parse", "--verify", "HEAD")
    require(head == os.environ["GITHUB_SHA"], "checkout changed")
    web = parse_tag(name, git("cat-file", "tag", "refs/tags/" + name), head,
                    git("rev-parse", "--verify", "refs/remotes/origin/wrp-v1-alpha"))
    with Path(os.environ["GITHUB_OUTPUT"]).open("a", encoding="ascii") as dest:
        dest.write(f"portal={web}\nversion={VERSION}\n")


def sources():
    pair = {"WRP": git("rev-parse", "--verify", "HEAD"), "WRP-Platform": os.environ["PORTAL_REVISION"]}
    require(all(valid_revision(v) for v in pair.values()) and pair["WRP"] == os.environ["GITHUB_SHA"],
            "invalid build revisions")
    return pair


def unpack(archive, directory):
    _, digest = file_digest(archive, 768 * 1024**2)
    require(archive.with_suffix(".zip.sha256").read_text("ascii").split() == [digest, archive.name],
            "archive digest mismatch")
    info, _ = audit(archive)
    directory.mkdir()
    with ZipFile(archive) as zipped:
        zipped.extractall(directory)
    if os.name != "nt" and info["schema"] == "wrp-preview/1":
        for binary in (directory / "bin").iterdir():
            binary.chmod(0o755)
    return info


def web(folder, dest):
    site, = folder.glob("*-unsigned-web.zip")
    info = unpack(site, dest)
    require(info["schema"] == "wrp-static-web-release/1" and info["sources"] == sources(),
            "wrong portal input")


def smoke(folder, dest):
    target = host_target()
    stem = f"WRP-{VERSION}-controlled-preview-unsigned-{TARGETS[target]}"
    archive = folder / (stem + ".zip")
    info = unpack(archive, dest)
    require(info["schema"] == "wrp-preview/1" and info["target"] == target
            and info["revision"] == sources()["WRP"]
            and info["web"]["revision"] == sources()["WRP-Platform"], "wrong target or source")
    report = exercise(dest)
    require(report["suite"]["sessions"] == 10 and report["play"]["sessions"] == 2,
            "wrong number of synthetic sessions")
    require(report["suite"].get("asset_conservation") is True, "missing account asset round trip")
    for variant in (stem, stem + "-native"):
        data = decode((folder / (variant + ".check.json")).read_bytes())
        require(data["integrity"] is True and data["smoke"] is True and data["trial"]["passed"] is True
                and data["trial"]["cleaned"] is True and data["target"] == target
                and data["archive_sha256"] == file_digest(folder / (variant + ".zip"), 768 * 1024**2)[1],
                "missing native smoke result")
    print("PASS", target, report["check"]["programs"], "programs, IPv4 + IPv6 loopback, play, suite, cleanup")


def collect(folder):
    entries, programs, revisions = catalog(folder, VERSION)
    require(revisions == sources() and len(entries) == 7, "wrong release inputs")
    names = [sorted(name.removesuffix(".exe") for name in items) for items in programs.values()]
    require(all(row == names[0] for row in names), "different program names across platforms")
    require(set(folder.iterdir()) == {folder / (name + suffix) for name in entries for suffix in ("", ".sha256")},
            "expected only archives and adjacent digests")
    require(all(Path(name).name == name for name in entries), "expected flat release files")
    with (folder / "SHA256SUMS.txt").open("x", encoding="ascii", newline="\n") as dest:
        dest.writelines(digest + "  " + name + "\n" for name, digest in sorted(entries.items()))
    result = {
        "schema": "wrp-preview-build/1", "version": VERSION, "sources": revisions,
        "scope": "per-target-loopback", "application_signed": False, "public_reachability_tested": False,
        "physical_network_tested": False, "programs_per_target": names[0], "archives": entries,
        "targets": sorted(programs), "checks": ["inventory", "help", "ipv4-loopback", "ipv6-loopback",
                                                  "play", "suite", "account-asset-conservation",
                                                  "shutdown", "web-and-program-parity"],
    }
    with (folder / "verification.json").open("x", encoding="ascii", newline="\n") as dest:
        json.dump(result, dest, indent=2, sort_keys=True)
        dest.write("\n")
    print(f"PASS {len(entries)} ZIPs, {sum(map(len, programs.values()))} matching executable pairs")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    modes = parser.add_subparsers(dest="mode", required=True)
    modes.add_parser("tag")
    for mode in ["web", "smoke", "collect"]:
        sub = modes.add_parser(mode)
        sub.add_argument("directory", type=Path)
        if mode != "collect":
            sub.add_argument("destination", type=Path)
    args = parser.parse_args()
    if args.mode == "tag":
        tag()
    elif args.mode == "collect":
        collect(args.directory.resolve(strict=True))
    else:
        (web if args.mode == "web" else smoke)(args.directory.resolve(strict=True), args.destination.resolve())
