"""Check a public GitHub controlled preview without executing any delivered program.

Requires GitHub CLI 2.108+ with attestation support. Public metadata and bundles
are fetched without credentials. Supply the two reviewed source revisions
explicitly. The output is local verification evidence, not a publisher signature.
"""
import argparse
import json
import io
import os
from pathlib import Path
import re
import stat
import subprocess
import tempfile
import urllib.parse
import urllib.request

from catalog import catalog
from check_preview import TARGETS, decode, file_digest, require, safe_name, scan, valid_revision

REPO = "Chaos-Observer/WRP"
URL = "https://github.com/" + REPO
WORKFLOW = REPO + "/.github/workflows/preview.yml"
ALPHA = r"0\.\d{1,5}\.\d{1,5}-alpha\.\d{1,5}"
LIMIT = 128 * 1024 ** 2


API = "https://api.github.com/repos/" + REPO
METADATA_LIMIT = 4 * 1024 ** 2
ISSUER = "https://token.actions.githubusercontent.com"
PREDICATE = "https://slsa.dev/provenance/v1"


def allowed_url(url):
    parsed = urllib.parse.urlsplit(url)
    return (parsed.scheme == "https" and parsed.hostname in {
        "api.github.com", "github.com", "release-assets.githubusercontent.com"}
        and parsed.port in (None, 443) and parsed.username is None and parsed.password is None
        and not parsed.fragment)


class ReleaseRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, request, response, code, message, headers, url):
        require(allowed_url(url), "download redirected outside GitHub HTTPS")
        return super().redirect_request(request, response, code, message, headers, url)


def download(url, output, maximum):
    """Use no stored GitHub credentials and apply the bound to observed bytes."""
    require(allowed_url(url), "unsupported download URL")
    request = urllib.request.Request(url, headers={
        "User-Agent": "WRP-preview-audit/1", "Accept": "application/vnd.github+json",
        "X-GitHub-Api-Version": "2022-11-28", "Accept-Encoding": "identity"})
    opener = urllib.request.build_opener(ReleaseRedirect())
    with opener.open(request, timeout=120) as response:
        require(allowed_url(response.url) and response.status == 200, "unexpected HTTP response")
        size = 0
        while block := response.read(256 * 1024):
            size += len(block)
            require(size <= maximum, "download exceeds verification limit")
            output.write(block)
        require(size > 0, "empty download")


def github(*args):
    # A .bin temporary stream also works on extension-sensitive encryption layers.
    with tempfile.TemporaryFile(suffix=".bin") as output:
        subprocess.run(["gh", *args], stdin=subprocess.DEVNULL, stdout=output, check=True,
                       env=dict(os.environ, GH_HOST="github.com", GH_PROMPT_DISABLED="1"),
                       timeout=600)
        output.seek(0)
        data = output.read(METADATA_LIMIT + 1)
    require(0 < len(data) <= METADATA_LIMIT, "unexpected GitHub CLI output size")
    return data


def api(path=""):
    output = io.BytesIO()
    download(API + ("/" + path if path else ""), output, METADATA_LIMIT)
    return decode(output.getvalue())


def identity():
    data = api()
    owner = data["owner"]
    require(data["full_name"] == REPO and data["html_url"] == URL and data["private"] is False
            and type(data["id"]) is int and data["id"] > 0
            and owner["login"] == REPO.split("/")[0] and type(owner["id"]) is int and owner["id"] > 0,
            "unexpected repository identity")
    return {"repository_id": str(data["id"]), "owner_id": str(owner["id"])}


def tag_object(tag, sources):
    ref = api("git/ref/tags/" + tag)
    obj = ref["object"]
    require(ref["ref"] == "refs/tags/" + tag and obj["type"] == "tag" and valid_revision(obj["sha"]),
            "expected an annotated preview tag")
    data = api("git/tags/" + obj["sha"])
    require(data["sha"] == obj["sha"] and data["tag"] == tag and data["object"]["type"] == "commit"
            and data["object"]["sha"] == sources["WRP"]
            and data["message"].removesuffix("\n") == "WRP-Platform " + sources["WRP-Platform"],
            "the tag does not bind both reviewed revisions")
    return obj["sha"]


def inventory(release, version):
    tag = "wrp-preview-v" + version
    require(release["draft"] is False and release["prerelease"] is True
            and release["tag_name"] == tag and release["html_url"] == URL + "/releases/tag/" + tag
            and release["published_at"], "unexpected release state")
    return asset_inventory(release["assets"], version)


def asset_inventory(rows, version):
    tag = "wrp-preview-v" + version
    require(len(rows) == 16, "expected sixteen assets")
    sites = [a["name"] for a in rows
             if re.fullmatch("WRP-Platform-" + ALPHA + r"-controlled-preview-unsigned-web\.zip", a["name"])]
    require(len(sites) == 1, "expected one independently packaged portal")
    archives = {f"WRP-{version}-controlled-preview-unsigned-{target}{variant}.zip"
                for target in TARGETS.values() for variant in ("", "-native")} | set(sites)
    names = archives | {name + ".sha256" for name in archives} | {"SHA256SUMS.txt", "verification.json"}
    require(names == {r["name"] for r in rows}, "unexpected asset names")
    assets = {}
    for row in rows:
        name = row["name"]
        digest = row["digest"]
        require(safe_name(name) and row["state"] == "uploaded"
                and row["browser_download_url"] == URL + "/releases/download/" + tag + "/" + name
                and type(row["size"]) is int and 0 < row["size"] <= (LIMIT if name in archives else 131072)
                and isinstance(digest, str) and re.fullmatch("sha256:[a-f0-9]{64}", digest),
                "invalid asset metadata")
        assets[name] = {"bytes": row["size"], "sha256": digest[7:]}
    return assets


def physical(path, directory=False):
    info = path.lstat()
    return (not getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT
            and (stat.S_ISDIR(info.st_mode) if directory else stat.S_ISREG(info.st_mode)))


def matches(path, metadata):
    # Logical bytes are authoritative on transparent file encryption filesystems.
    return physical(path) and file_digest(path, LIMIT) == (metadata["bytes"], metadata["sha256"])


def fetch(folder, tag, assets):
    folder.mkdir(exist_ok=True)
    require(physical(folder, directory=True) and set(scan(folder)) <= set(assets),
            "choose an audit directory with no unrelated files")
    for name, row in sorted(assets.items()):
        path = folder / name
        if not path.exists():
            with tempfile.TemporaryDirectory(dir=folder.parent) as scratch:
                tmp = Path(scratch) / name
                with tmp.open("xb") as output:
                    download(URL + "/releases/download/" + tag + "/" + name, output, row["bytes"])
                require(matches(tmp, row), "download integrity failure for " + name)
                require(not path.exists() and not path.is_symlink(), "destination already exists")
                tmp.rename(path)
        require(matches(path, row), "local file and GitHub metadata differ for " + name)
        print("Checked", name, flush=True)


def certificate_policy(results, name, row, tag, core, repository):
    """Inspect the official verifier's authenticated certificate output only."""
    signer = "https://github.com/" + WORKFLOW + "@refs/tags/" + tag
    expected = {
        "issuer": ISSUER, "subjectAlternativeName": signer,
        "buildSignerURI": signer, "buildSignerDigest": core,
        "runnerEnvironment": "github-hosted", "sourceRepositoryURI": URL,
        "sourceRepositoryDigest": core, "sourceRepositoryRef": "refs/tags/" + tag,
        "sourceRepositoryIdentifier": repository["repository_id"],
        "sourceRepositoryOwnerURI": "https://github.com/" + REPO.split("/")[0],
        "sourceRepositoryOwnerIdentifier": repository["owner_id"],
        "sourceRepositoryVisibilityAtSigning": "public",
    }
    require(isinstance(results, list) and 0 < len(results) <= 30, "no verified attestation")
    for result in results:
        verified = result["verificationResult"]
        cert = verified["signature"]["certificate"]
        require(all(cert.get(key) == value for key, value in expected.items()),
                "attestation certificate does not match the current repository and reviewed build")
        require(verified["verifiedTimestamps"], "missing authenticated signing timestamp")
        statement = verified["statement"]
        require(statement["predicateType"] == PREDICATE and any(
            subject.get("name") == name and subject.get("digest", {}).get("sha256") == row["sha256"]
            for subject in statement["subject"]), "verified statement does not name this asset")


def logical_copy(source, destination, row):
    """Give external verifiers the same bytes Python hashed, using a neutral suffix."""
    with source.open("rb") as reader, destination.open("xb") as output:
        size = 0
        while block := reader.read(256 * 1024):
            size += len(block)
            require(size <= row["bytes"], "asset changed during staging")
            output.write(block)
    require(matches(destination, row), "staged logical asset differs")


def verify_sources(folder, assets, tag, core, repository):
    require(set(scan(folder)) == set(assets), "local files changed")
    for name, row in sorted(assets.items()):
        path = folder / name
        require(matches(path, row), "asset changed before verification")
        response = api("attestations/sha256:" + row["sha256"] + "?per_page=30")
        attestations = response["attestations"]
        require(isinstance(attestations, list) and 0 < len(attestations) <= 30,
                "no public GitHub provenance bundle for " + name)
        with tempfile.TemporaryDirectory(prefix="wrp-provenance-") as scratch:
            artifact = Path(scratch) / "artifact.bin"
            bundle = Path(scratch) / "bundle.jsonl"
            logical_copy(path, artifact, row)
            with bundle.open("x", encoding="utf8", newline="\n") as stream:
                for item in attestations:
                    stream.write(json.dumps(item["bundle"], separators=(",", ":")) + "\n")
            result = github("attestation", "verify", str(artifact), "--bundle", str(bundle),
                            "--repo", REPO, "--source-digest", core, "--source-ref", "refs/tags/" + tag,
                            "--signer-workflow", WORKFLOW, "--signer-digest", core,
                            "--cert-oidc-issuer", ISSUER, "--deny-self-hosted-runners",
                            "--predicate-type", PREDICATE, "--format", "json")
            certificate_policy(decode(result), name, row, tag, core, repository)
            require(matches(artifact, row), "staged asset changed during verification")
        require(matches(path, row), "asset changed during verification")
        print("Attested", name, flush=True)


def verify_catalog(folder, version, sources):
    entries, programs, revisions = catalog(folder, version)
    require(revisions == sources, "archive source pair mismatch")
    sums = "".join(value + "  " + name + "\n" for name, value in sorted(entries.items()))
    require((folder / "SHA256SUMS.txt").read_bytes() == sums.encode("ascii"), "outer checksum list mismatch")
    result = decode((folder / "verification.json").read_bytes())
    require(result["schema"] == "wrp-preview-build/1" and result["archives"] == entries
            and result["version"] == version and result["sources"] == sources
            and result["application_signed"] is False and result["scope"] == "per-target-loopback"
            and result["public_reachability_tested"] is False and result["physical_network_tested"] is False
            and result["targets"] == sorted(TARGETS)
            and all(result["programs_per_target"] == sorted(p.removesuffix(".exe") for p in binaries)
                    for binaries in programs.values())
            and {"inventory", "help", "ipv4-loopback", "ipv6-loopback", "play", "suite",
                 "account-asset-conservation", "shutdown", "web-and-program-parity"} <= set(result["checks"]),
            "invalid verification summary")


def audit(root, version, sources):
    require(re.fullmatch(ALPHA, version) and all(valid_revision(sources[k]) for k in ("WRP", "WRP-Platform")),
            "expected an alpha version and two reviewed commits")
    root.mkdir(parents=True, exist_ok=True)
    require(physical(root, directory=True) and not (root / "audit.json").exists()
            and not (root / "audit.json").is_symlink(), "choose a fresh audit location")
    folder = root / "assets"
    tag = "wrp-preview-v" + version
    repository = identity()
    cli = github("--version").decode("utf8").splitlines()[0]
    version_match = re.match(r"gh version (\d+)\.(\d+)\.(\d+)(?: |$)", cli)
    require(version_match and tuple(map(int, version_match.groups())) >= (2, 108, 0),
            "GitHub CLI 2.108.0 or later is required")
    oid = tag_object(tag, sources)
    release = api("releases/tags/" + tag)
    assets = inventory(release, version)
    fetch(folder, tag, assets)
    verify_sources(folder, assets, tag, sources["WRP"], repository)
    verify_catalog(folder, version, sources)
    final = api("releases/tags/" + tag)
    require(repository == identity() and oid == tag_object(tag, sources) and release["id"] == final["id"]
            and assets == inventory(final, version) and set(scan(folder)) == set(assets)
            and all(matches(folder / name, row) for name, row in assets.items()),
            "tag, release or local files changed during verification")
    evidence = {"schema": "wrp-github-preview-audit/1", "version": version, "tag": tag, "tag_object": oid,
                "release": release["html_url"], "workflow": WORKFLOW, "github_build_provenance": True,
                "application_signed": False, "sources": sources, "assets": assets,
                "repository_identity": repository, "verifier": cli}
    with (root / "audit.json").open("x", encoding="utf8", newline="\n") as out:
        json.dump(evidence, out, indent=2, sort_keys=True)
        out.write("\n")
    print("PASS", tag, len(assets), "GitHub attestations, source pair and package inventory")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path)
    parser.add_argument("--version", required=True)
    parser.add_argument("--core", required=True)
    parser.add_argument("--portal", required=True)
    args = parser.parse_args()
    audit(args.directory.absolute(), args.version, {"WRP": args.core, "WRP-Platform": args.portal})
