"""Build an unsigned controlled preview from the exact current commit.

Build tools run outside the checkout, so untracked local configuration and
previously staged programs cannot enter the archive by directory copying.
"""
import argparse
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import platform
import re
import shutil
import subprocess
import tempfile
from zipfile import ZipFile, ZipInfo, ZIP_DEFLATED

from check_preview import TARGETS, TRIAL_PROFILES, check, file_digest, require, scan, sha, valid_revision, validate_web
from native_inventory import inventory, programs

ROOT = Path(__file__).resolve().parents[2]
VERSION = "0.1.0-alpha.13"
TOOLCHAIN = "1.89.0"
CARGO = ["cargo", "+" + TOOLCHAIN]


def command(args, cwd=ROOT):
    return subprocess.check_output(args, cwd=cwd).decode("utf-8").strip()


def git(*args):
    return command(["git", *args])


def clean_source():
    revision = git("rev-parse", "--verify", "HEAD")
    require(valid_revision(revision), "invalid HEAD")
    require(not git("status", "--porcelain=v1", "--untracked-files=all"),
            "commit or remove local changes before packaging")
    return revision


def encode(value):
    return (json.dumps(value, indent=2, sort_keys=True) + "\n").encode()


def host_target():
    arch = platform.machine().lower()
    if os.name == "nt" and arch in ("amd64", "x86_64"):
        return "x86_64-pc-windows-msvc"
    if platform.system() == "Linux" and arch in ("x86_64", "aarch64"):
        return arch + "-unknown-linux-musl"
    return None


def build_paths(root, cache, env):
    """rustc uses the last matching prefix. Keep the specific mappings last."""
    home = Path.home().resolve()
    cargo = (root / env.get("CARGO_HOME", home / ".cargo")).resolve()
    target = cache or env.get("CARGO_TARGET_DIR") or root / "target"
    target = Path(target).resolve() if cache else (root / target).resolve()
    mapping = {home: "/wrp/home", cargo: "/wrp/cargo", ROOT.resolve(): "/wrp/checkout",
               target: "/wrp/target", root.resolve(): "/wrp/source"}
    require(all(path.parent != path and "\x1f" not in str(path) for path in mapping),
            "expected dedicated build and home directories")
    return sorted(mapping.items(), key=lambda pair: len(str(pair[0])))


def remap_flags(env, paths):
    """Preserve Cargo's flag precedence and argument boundaries, including spaces."""
    if "CARGO_ENCODED_RUSTFLAGS" in env:
        flags = env["CARGO_ENCODED_RUSTFLAGS"].split("\x1f")
    else:
        flags = env.get("RUSTFLAGS", "").split()
    flags = [flag for flag in flags if flag]
    for path, virtual in paths:
        flags.append(f"--remap-path-prefix={path}={virtual}")
    env.pop("RUSTFLAGS", None)
    env["CARGO_ENCODED_RUSTFLAGS"] = "\x1f".join(flags)


def check_build_paths(data, paths, filename):
    # Check both rustc's UTF-8 diagnostics and Windows wide paths. C objects
    # and cached dependencies can still contain paths after compiler remapping.
    normalized = data.replace(b"\\", b"/").lower()
    for path, _ in paths:
        prefix = path.as_posix().rstrip("/") + "/"
        for encoding in ("utf-8", "utf-16le"):
            require(prefix.encode(encoding).lower() not in normalized,
                    "private build path found in " + filename)


def compile_native(root, target, revision, cache):
    if cache is not None:
        require(cache.resolve() not in (root.resolve(), ROOT.resolve()), "expected a dedicated Cargo cache")
    env = dict(os.environ, WRP_SOURCE_REVISION=revision)
    env.setdefault("CARGO_BUILD_JOBS", "2")
    paths = build_paths(root, cache, env)
    remap_flags(env, paths)
    args = [*CARGO, "build", "--locked", "--release", "--workspace", "--bins"]
    if target != "x86_64-pc-windows-msvc":
        args += ["--target", target]
    if cache is not None:
        args += ["--target-dir", str(cache.resolve())]
    subprocess.run(args, check=True, cwd=root, env=env)
    meta = json.loads(command([*CARGO, "metadata", "--locked", "--filter-platform", target,
                               "--format-version", "1"], root))
    base = cache.resolve() if cache is not None else Path(meta["target_directory"])
    if target != "x86_64-pc-windows-msvc":
        base = base / target
    return base / "release", meta, paths


def launcher(mode):
    text = [
        "@echo off", "setlocal", 'pushd "%~dp0" || exit /b 1',
        '"%SystemRoot%\\System32\\WindowsPowerShell\\v1.0\\powershell.exe" -NoProfile -File "%~dp0Verify.ps1" -Mode ' + mode,
        'set "result=%errorlevel%"', "popd", "pause", "exit /b %result%", "",
    ]
    return "\r\n".join(text).encode("ascii")


def pack(files, config, created, destination):
    config["files"] = [{"path": name, "bytes": len(data), "sha256": sha(data)}
                       for name, data in sorted(files.items())]
    files = {**files, "preview.json": encode(config)}
    files["SHA256SUMS.txt"] = "".join(sha(data) + "  " + name + "\n"
                                     for name, data in sorted(files.items())).encode("ascii")
    with ZipFile(destination, "x", compression=ZIP_DEFLATED, compresslevel=6) as archive:
        for name, data in sorted(files.items()):
            item = ZipInfo(name, created.timetuple()[:6])
            item.create_system = 3
            item.external_attr = (0o100755 if name.startswith("bin/") else 0o100644) << 16
            archive.writestr(item, data, compress_type=ZIP_DEFLATED, compresslevel=6)


def variants(output, version, target, web, with_native):
    """Check every output name before building. Never accept loose executable inputs."""
    require(not with_native or web is not None, "--with-native requires --web")
    stem = f"WRP-{version}-controlled-preview-unsigned-{TARGETS[target]}"
    planned = []
    for includes_web in ([True, False] if with_native else [web is not None]):
        name = stem if includes_web else stem + "-native"
        destinations = [output / (name + suffix) for suffix in (".zip", ".zip.sha256", ".check.json")]
        require(not any(p.exists() or p.is_symlink() for p in destinations),
                "choose a new output directory or version")
        planned.append((includes_web, destinations))
    return planned


def prepare_variant(temp, destinations, created, files, config, website):
    """Round-trip every variant before publishing any of them."""
    archive = temp / destinations[0].name
    if website:
        files = {**files, **website}
        if config["target"] == "x86_64-pc-windows-msvc":
            files["Play.cmd"] = launcher("Play")
            if config["web"].get("trial_profiles") == TRIAL_PROFILES:
                files["Suite.cmd"] = launcher("Suite")
    pack(files, config, created, archive)
    unpacked = temp / ("verify-web" if website else "verify-native")
    unpacked.mkdir()
    if os.name == "nt":
        subprocess.run(["tar", "-xf", str(archive), "-C", str(unpacked)], check=True)
    else:
        # GNU tar does not read ZIP. This archive contains only local build outputs.
        with ZipFile(archive) as zipped:
            zipped.extractall(unpacked)
        for binary in (unpacked / "bin").iterdir():
            binary.chmod(0o755)
    result = check(unpacked, smoke=(host_target() == config["target"]))
    require(all((unpacked / name).read_bytes() == data for name, data in files.items()),
            "extracted bytes differ from build inputs")
    result["archive_sha256"] = file_digest(archive, 768 * 1024**2)[1]
    return destinations, archive, result


def publish(destinations, archive, result):
    digest = result["archive_sha256"]
    with destinations[0].open("xb") as dest, archive.open("rb") as src:
        shutil.copyfileobj(src, dest)
    require(file_digest(destinations[0], 768 * 1024**2)[1] == digest, "published archive mismatch")
    with destinations[1].open("xb") as dest:
        dest.write((digest + "  " + archive.name + "\n").encode("ascii"))
    with destinations[2].open("xb") as dest:
        dest.write(encode(result))
    print(json.dumps({"archive": str(destinations[0]), **result}))


def build(args):
    revision = clean_source()
    created = datetime.fromtimestamp(int(git("show", "-s", "--format=%ct", revision)), timezone.utc)
    target = args.target
    require(target in TARGETS, "supply a supported --target")
    windows = target == "x86_64-pc-windows-msvc"
    require(not windows or target == host_target(), "build Windows binaries on a Windows x64 host")
    output = args.output.resolve()
    require(ROOT != output and ROOT not in output.parents, "use a release directory outside the source checkout")
    planned = variants(output, args.version, target, args.web, args.with_native)
    output.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="wrp-build-", dir=output) as stage:
        temp = Path(stage)
        root = temp / "source"
        root.mkdir()
        source = temp / "source.tar"
        subprocess.run(["git", "archive", "--format=tar", "-o", str(source), revision], check=True, cwd=ROOT)
        subprocess.run(["tar", "-xf", str(source), "-C", str(root)], check=True)
        files = {name: (root / name).read_bytes() for name in ("LICENSE", "NOTICE")}
        web_info, website = None, {}
        if args.web:
            paths = scan(args.web.resolve(strict=True))
            web_info = validate_web(paths, revision)
            require(web_info.get("trial_profiles") == TRIAL_PROFILES, "website lacks multi-service trial support")
            website = {"web/" + name: path.read_bytes() for name, path in paths.items()}
        tools = root / "tools/release"
        if windows:
            files.update({"Check.cmd": launcher("Check"), "Verify.ps1": (tools / "verify_pilot_release.ps1").read_bytes()})
        files["trial-report-v1.json"] = (root / "specs/validation/trial-report-v1.json").read_bytes()
        files["check_preview.py"] = (tools / "check_preview.py").read_bytes()
        files["README.md"] = (tools / "preview-readme.md").read_bytes()
        binaries, meta, private_paths = compile_native(root, target, revision, args.target_dir)
        names = programs(meta)
        for program in names:
            filename = program + (".exe" if windows else "")
            data = (binaries / filename).read_bytes()
            require(data.startswith(b"MZ" if windows else b"\x7fELF"), "invalid binary " + filename)
            if not windows:
                machine = 183 if target.startswith("aarch64") else 62
                require(int.from_bytes(data[18:20], "little") == machine, "wrong ELF architecture")
            check_build_paths(data, private_paths, filename)
            files["bin/" + filename] = data
        lock = sha((root / "Cargo.lock").read_bytes())
        files.update(inventory(meta, target, revision, created.isoformat().replace("+00:00", "Z"), lock))
        config = {
            "schema": "wrp-preview/1", "version": args.version, "channel": "controlled-preview",
            "signed": False, "target": target, "revision": revision, "cargo_lock_sha256": lock,
            "source_tar_sha256": file_digest(source, 768 * 1024**2)[1], "web": web_info, "programs": names,
            "toolchain": TOOLCHAIN, "profile": "release", "public_reachability_tested": False,
        }
        verified = [
            prepare_variant(temp, destinations, created, files,
                            {**config, "web": web_info if includes_web else None},
                            website if includes_web else {})
            for includes_web, destinations in planned
        ]
        require(revision == clean_source(), "source moved during build")
        for entry in verified:
            publish(*entry)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--target", choices=sorted(TARGETS), default=host_target())
    parser.add_argument("--target-dir", type=Path, help="Optional Cargo build cache. Release compilation is mandatory.")
    parser.add_argument("--version", default=VERSION)
    parser.add_argument("--web", type=Path, help="Verified clean WRP-Platform dist directory")
    parser.add_argument("--with-native", action="store_true",
                        help="Also package and recheck the same executables without the website")
    args = parser.parse_args()
    if not re.fullmatch(r"0\.\d+\.\d+-alpha\.\d+", args.version):
        parser.error("expected an alpha preview version")
    build(args)


if __name__ == "__main__":
    main()
