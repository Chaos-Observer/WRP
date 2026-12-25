"""Audit a complete three-target preview without extracting or executing programs."""
import argparse
from pathlib import Path
import re
import stat
from zipfile import ZipFile

if __package__:
    from .check_preview import (
        SUITE_PROGRAMS, TARGETS, TRIAL_PROFILES, decode, digest_reader,
        file_digest, require, safe_name, sha, valid_revision,
    )
else:
    from check_preview import (
        SUITE_PROGRAMS, TARGETS, TRIAL_PROFILES, decode, digest_reader,
        file_digest, require, safe_name, sha, valid_revision,
    )


def audit(path):
    """Read all members, including the compressed content CRC, with fixed limits."""
    hashes, files, info, sums_file = {}, [], None, None
    total = 0
    with ZipFile(path) as archive:
        members = archive.infolist()
        require(0 < len(members) <= 512, "invalid member count")
        seen = set()
        for item in members:
            name = item.filename
            total += item.file_size
            require(safe_name(name) and name.lower() not in seen
                    and item.orig_filename == name and stat.S_ISREG(item.external_attr >> 16),
                    "invalid archive entry")
            seen.add(name.lower())
            require(0 < item.file_size <= 128 * 1024**2 and total <= 768 * 1024**2, "invalid size")
            if name in ("preview.json", "release-manifest.json", "SHA256SUMS.txt"):
                require(item.file_size <= 1024**2, "oversized metadata")
                data = archive.read(item)
                require(len(data) == item.file_size, "metadata length mismatch")
                hashes[name] = sha(data)
                if name == "SHA256SUMS.txt":
                    sums_file = data.decode("ascii").splitlines()
                else:
                    require(info is None, "unexpected manifest")
                    info = decode(data)
            else:
                with archive.open(item) as reader:
                    size, hashes[name] = digest_reader(reader, item.file_size)
                require(size == item.file_size, "ZIP length mismatch")
                files.append({"path": name, "sha256": hashes[name], "bytes": size})
        require(isinstance(info, dict) and info["signed"] is False, "missing unsigned manifest")
        require(info["schema"] in ("wrp-preview/1", "wrp-static-web-release/1"), "unexpected schema")
        require(sorted(info["files"], key=lambda row: row["path"])
                == sorted(files, key=lambda row: row["path"]), "ZIP member mismatch")
        if info["schema"] == "wrp-preview/1":
            require("preview.json" in hashes, "missing preview manifest")
            sums = [hashes[k] + "  " + k for k in sorted(hashes) if k != "SHA256SUMS.txt"]
            require(sums_file == sums, "incorrect inner checksums")
        else:
            require("release-manifest.json" in hashes and "SHA256SUMS.txt" not in hashes,
                    "unexpected site inventory")
    return info, hashes


def compare_pair(native, combined, site, target, version):
    """The app and raw program kits must differ only in the website and launchers."""
    native_info, bare = native
    app_info, app = combined
    web_info, web = site
    require(web_info["schema"] == "wrp-static-web-release/1"
            and web_info["sourceState"] == {"WRP": "clean", "WRP-Platform": "clean"}
            and all(valid_revision(web_info["sources"][repo]) for repo in ("WRP", "WRP-Platform")),
            "unbound website")
    require(native_info["schema"] == "wrp-preview/1"
            and native_info["revision"] == web_info["sources"]["WRP"]
            and native_info["version"] == version and native_info["target"] == target
            and native_info["profile"] == "release" and native_info["web"] is None
            and native_info["channel"] == "controlled-preview"
            and native_info["public_reachability_tested"] is False, "unexpected native preview")
    expected = {"revision": web_info["sources"]["WRP-Platform"], "version": web_info["version"]}
    if "trialProfiles" in web_info:
        require(web_info["trialProfiles"] == TRIAL_PROFILES, "unsupported website features")
        require(SUITE_PROGRAMS <= set(native_info["programs"]), "missing suite programs")
        expected["trial_profiles"] = TRIAL_PROFILES
    require(app_info == {**native_info, "files": app_info["files"], "web": expected},
            "core source or website binding differs")
    require(web == {k[4:]: v for k, v in app.items() if k.startswith("web/")}, "website bytes differ")
    common = {"preview.json", "SHA256SUMS.txt"}
    windows = TARGETS[target] == "win-x64"
    launchers = {"Play.cmd"} if windows else set()
    if windows and "trial_profiles" in expected:
        launchers.add("Suite.cmd")
    require(launchers <= app.keys() and not launchers.intersection(bare), "incorrect launcher set")
    require({k: v for k, v in bare.items() if k not in common} ==
            {k: v for k, v in app.items() if k not in common | launchers and not k.startswith("web/")},
            "mismatched native files")
    binaries = {k[4:]: v for k, v in bare.items() if k.startswith("bin/")}
    suffix = ".exe" if windows else ""
    require(binaries and sorted(binaries) == sorted(n + suffix for n in native_info["programs"]),
            "mismatched executable list")
    return binaries


def catalog(folder, version):
    require(re.fullmatch(r"0\.\d+\.\d+-alpha\.\d+", version), "invalid version")
    archives = sorted(folder.rglob("*.zip"))
    sites = [path for path in archives if path.name.endswith("-unsigned-web.zip")]
    require(len(archives) == 2 * len(TARGETS) + 1 and len(sites) == 1, "incomplete release set")
    entries = {}
    for path in archives:
        name = path.relative_to(folder).as_posix()
        require(safe_name(name) and not path.is_symlink(), "unsafe archive path")
        _, digest = file_digest(path, 768 * 1024**2)
        require(path.with_suffix(".zip.sha256").read_text("ascii").split() == [digest, path.name],
                "outer checksum mismatch")
        entries[name] = digest

    def select(name):
        matches = [path for path in archives if path.name == name]
        require(len(matches) == 1, "expected exactly one " + name)
        return audit(matches[0])

    site = audit(sites[0])
    require(sites[0].name == f"WRP-Platform-{site[0]['version']}-controlled-preview-unsigned-web.zip",
            "site file name does not match version")
    programs = {}
    for target, suffix in TARGETS.items():
        stem = f"WRP-{version}-controlled-preview-unsigned-{suffix}"
        programs[target] = compare_pair(select(stem + "-native.zip"), select(stem + ".zip"),
                                        site, target, version)
    return entries, programs, site[0]["sources"]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path)
    parser.add_argument("--version", required=True)
    parser.add_argument("--write", action="store_true", help="Create SHA256SUMS.txt only if absent")
    args = parser.parse_args()
    root = args.directory.resolve(strict=True)
    entries, programs, sources = catalog(root, args.version)
    output = root / "SHA256SUMS.txt"
    expected = "".join(digest + "  " + name + "\n" for name, digest in sorted(entries.items()))
    if args.write:
        with output.open("x", encoding="ascii", newline="\n") as stream:
            stream.write(expected)
    require(output.read_text("ascii") == expected, "release set checksum mismatch")
    print(f"PASS {len(entries)} archives, {sum(map(len, programs.values()))} matching program pairs")
    for repo, revision in sources.items():
        print(repo, revision)


if __name__ == "__main__":
    main()
