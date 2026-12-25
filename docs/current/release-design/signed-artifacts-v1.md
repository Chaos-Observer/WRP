# WRP signed release manifests

`wrp.release.signature/1.0.0` is the first release-evidence profile for WRP
artifacts. It is deliberately independent of GitHub, `openwrp.space`, a portal
operator, or a package registry.

## Signed material

The publisher signs canonical UTF-8 JSON containing the profile, release name,
source commit, build epoch, publisher public key, and a sorted inventory of
every file under the release directory. Each inventory entry binds a relative
path, exact byte length, and SHA-256 digest. The signature field itself is
excluded from the signed bytes.

The implementation is [`tools/release/sign_manifest.py`](../../../tools/release/sign_manifest.py).
It accepts an Ed25519 private key supplied through a file outside the
repository. The key may be raw 32-byte material, hex, or base64. No private key
is committed to WRP.

## Verification boundary

Verification is offline and fail-closed. It rejects an unknown profile, a
publisher key mismatch, invalid Ed25519 proof, inventory drift, unsafe relative
path, empty release, or a manifest over 16 MiB. A successful check proves that
the inspected directory matches the signed inventory. It does not prove that
the build is secure, that the publisher key is trustworthy, or that the
artifact passed an independent audit.

## Preview and production

The current controlled preview remains unsigned because a production publisher
key, reproducible native build record, independent SBOM review, and rollback
catalog have not been established. The tool closes the local implementation
gap and supplies the exact procedure for a future signed release. It does not
change the release gate from `partial-local` to production-ready.
