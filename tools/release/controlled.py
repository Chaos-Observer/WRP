"""Verify the offline controlled-preview/3 directory, without extracting or running it."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
import re
import stat

from .catalog import audit
from .check_preview import (
    BASIC, META, SUITE_PROGRAMS, TARGETS, TRIAL_PROFILES, WEB_FILES,
    decode, file_digest, require, scan, valid_revision,
)

ALPHA = re.compile(r"0\.1\.0-alpha\.(0|[1-9][0-9]{0,8})")
WORLDS = ("helios", "alpine", "pelagos", "orbital-city")
ROUTES = ("/", "/worlds", *("/world/" + world for world in WORLDS),
          "/account", "/assets", "/community", "/inbox", "/studio", "/console", "/download")
PAGES = {route.lstrip("/") + ("/" if route != "/" else "") + "index.html" for route in ROUTES}


@dataclass(frozen=True)
class Preview:
    version: str
    native_version: str
    native_commit: str
    web_core_commit: str
    web_commit: str
    files: int

    def require_current(self, core: str, platform: str, version: str) -> None:
        require(self.version == self.native_version == version,
                "portal, native payload and checked-out platform versions differ")
        require(self.native_commit == self.web_core_commit == core and self.web_commit == platform,
                "preview source revisions differ from the checked-out commits")


def select_directory(parent: Path) -> Path:
    require(parent.is_dir(), "requested release directory does not exist")
    if ALPHA.fullmatch(parent.name):
        root = parent
    else:
        versions = [p for p in parent.iterdir() if ALPHA.fullmatch(p.name)]
        require(versions, "no controlled preview directory found")
        # A newer incomplete release must not silently fall back to a passing one.
        root = max(versions, key=lambda path: int(path.name.rsplit(".", 1)[1]))
    info = root.lstat()
    require(stat.S_ISDIR(info.st_mode) and not
            (getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT),
            "expected a physical preview directory")
    return root


def verify_inventory(root: Path):
    paths = scan(root)
    require({"verification.json", "SHA256SUMS.txt"} <= paths.keys(), "missing outer metadata")
    for name in ("verification.json", "SHA256SUMS.txt"):
        require(paths[name].stat().st_size <= 1024**2, "oversized outer metadata")
    manifest = decode(paths["verification.json"].read_bytes().removeprefix(b"\xef\xbb\xbf"))
    require(isinstance(manifest, dict) and manifest.get("schema") == "wrp-controlled-preview/3"
            and manifest.get("version") == root.name, "unexpected preview schema or version")
    for key in ("signed", "production_ready", "public_reachability_tested", "independent_operators"):
        require(manifest.get(key) is False, f"{key} must be explicitly false")

    portal, native = manifest["portal"], manifest["native_payload"]
    version = native["version"]
    require(isinstance(version, str) and ALPHA.fullmatch(version), "invalid native version")
    site = f"web/WRP-Platform-{root.name}-controlled-preview-unsigned-web.zip"
    require(portal["archive"] == site and portal["source_version"] == root.name
            and portal["source_repository"] == "WRP-Platform" and portal["built_from_dist"] is True,
            "wrong web archive binding")
    archives = {
        f"native/WRP-{version}-controlled-preview-unsigned-{name}-native.zip": target
        for target, name in TARGETS.items()
    }
    expected = {"README.md", "release-notes.md", "native/README.md", site, *archives}
    require(set(paths) == expected | {"verification.json", "SHA256SUMS.txt"},
            "missing or extra release files")
    rows = manifest.get("files")
    require(isinstance(rows, list) and len(rows) == len(expected), "incomplete release inventory")
    hashes = {}
    for item in rows:
        path = item["path"]
        require(path in expected and path not in hashes, "unexpected or repeated release path")
        size, digest = file_digest(paths[path])
        require(type(item["bytes"]) is int and size == item["bytes"] > 0
                and digest == item["sha256"], f"release digest mismatch: {path}")
        hashes[path] = digest
    hashes["verification.json"] = file_digest(paths["verification.json"])[1]
    require(sorted(paths["SHA256SUMS.txt"].read_text("ascii").splitlines()) ==
            sorted(f"{digest}  {name}" for name, digest in hashes.items()),
            "outer checksum list differs from verified files")
    return manifest, paths, archives, site


def check_release(parent: Path) -> Preview:
    root = select_directory(parent)
    manifest, paths, archives, site = verify_inventory(root)
    portal = manifest["portal"]
    web, web_files = audit(paths[site])
    sources = web["sources"]
    require(web["schema"] == "wrp-static-web-release/1" and web["version"] == root.name
            and web["trialProfiles"] == TRIAL_PROFILES
            and web["sourceState"] == {"WRP": "clean", "WRP-Platform": "clean"}
            and portal["source_commits"] == sources
            and all(valid_revision(sources[repo]) for repo in ("WRP", "WRP-Platform")),
            "web source or profile mismatch")
    pages = {name for name in web_files if name == "index.html" or name.endswith("/index.html")}
    require(WEB_FILES <= web_files.keys() and PAGES <= pages and len(pages) == portal["routes"],
            "incomplete web routes or site inventory")
    version = manifest["native_payload"]["version"]
    revisions, locks = set(), set()
    for path, target in archives.items():
        native, files = audit(paths[path])
        require(native["schema"] == "wrp-preview/1" and native["version"] == version
                and native["profile"] == "release" and native["channel"] == "controlled-preview"
                and native["target"] == target and native["web"] is None
                and native["public_reachability_tested"] is False
                and valid_revision(native["revision"]), f"incorrect native binding: {path}")
        programs = native["programs"]
        require(SUITE_PROGRAMS <= set(programs) and sorted(set(programs)) == programs
                and all(re.fullmatch(r"wrp-[a-z0-9-]+", name) for name in programs),
                "incorrect native program list")
        windows = TARGETS[target] == "win-x64"
        expected = BASIC | META | {f"bin/{name}" + (".exe" if windows else "") for name in programs}
        if windows:
            expected.update({"Check.cmd", "Verify.ps1"})
        require(set(files) == expected, "native programs or notices differ from inventory")
        revisions.add(native["revision"])
        require(re.fullmatch("[a-f0-9]{64}", native["cargo_lock_sha256"]), "invalid lock digest")
        locks.add(native["cargo_lock_sha256"])
    require(len(revisions) == len(locks) == 1, "inconsistent native sources across targets")
    return Preview(root.name, version, revisions.pop(), sources["WRP"], sources["WRP-Platform"],
                   len(manifest["files"]))
