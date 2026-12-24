# Controlled preview build and verification

Each archive identifies its source commit, target, locked Cargo resolution and executable set. A combined preview also binds the exact static portal and both source revisions. The package version labels a distribution. Each crate and wire profile keeps its own version.

## 1. Verify inputs

Use clean, sibling `WRP` and `WRP-Platform` Git checkouts. Keep keys, machine logs, build caches and release outputs outside both repositories. Use Rust 1.89.0, Python 3.10+, Git, tar, Node.js 24 and pnpm 11. Start in WRP with a Python virtual environment active.

```powershell
python -m pip install ".[test]"
cargo +1.89.0 fmt --all -- --check
cargo +1.89.0 clippy --workspace --all-targets --locked -- -D warnings
cargo +1.89.0 test --workspace --locked
python tools/verify_architecture.py
python tools/verify.py --jobs 1
cargo +1.89.0 build --workspace --bins --locked
Set-Location ../WRP-Platform
pnpm install --frozen-lockfile
$env:WRP_REQUIRE_CLEAN = '1'
pnpm verify:stack
pnpm verify:trial
pnpm verify:suite
Set-Location ../WRP
```

Stop on any failing step. Follow the portal repository's browser setup instructions. Each component may be tested separately. Include web checks when shipping the portal.

## 2. Produce a fresh archive

```powershell
python -B tools/release/preview.py --output ../WRP-Pilot-Release --web ../WRP-Platform/dist --with-native
```

The [builder](../../../tools/release/preview.py) exports HEAD to a disposable source directory, builds every binary with Cargo's locked release profile, and reads the executable targets from Cargo metadata. A custom `--target-dir` selects a build cache. The [PowerShell wrapper](../../../tools/release/build_pilot_release.ps1) accepts `-OutputRoot`, `-WebDirectory`, `-TargetDirectory`, `-Version` and `-WithNative`. Omit both website switches for a native-only build.

With `--web` and `--with-native`, the two ZIPs share one locked compilation. The builder verifies both extracted variants against the same in-memory executables before writing any output. Rust source, user home, Cargo and target paths use virtual prefixes. Residual private build paths block packaging.

The default artifact is `WRP-0.1.0-alpha.13-controlled-preview-unsigned-win-x64.zip` on Windows x64 with the portal. Linux targets are `x86_64-unknown-linux-musl` and `aarch64-unknown-linux-musl`. Supply the matching Rust target and C compiler when cross-compiling, then pass `--target`. A cross-build records `smoke: false` until the archive is independently exercised on its target. Keep per-target observations separate.

When all three pairs and one independently packaged website are available, collect exactly those seven ZIPs and their adjacent `.zip.sha256` files under a new version directory. Subdirectories are allowed. From the WRP checkout, run the [catalog verifier](../../../tools/release/catalog.py) to compare every pair, every embedded web file, and both revisions. The first invocation creates a checksum list exclusively. Omit `--write` on subsequent checks.

```powershell
python -B tools/release/catalog.py ../WRP-Pilot-Release/0.1.0-alpha.13 --version 0.1.0-alpha.13 --write
```

## 3. Check the extracted artifact

Obtain the expected ZIP digest through a trusted independent channel. Compare it before extracting a new copy. A matching digest from the same untrusted source gives no publisher authentication. On the target, run the verifier from a trusted checkout against that copy. Its default mode only reads files. Execution requires explicit selection.

```powershell
python -B tools/release/check_preview.py ../extracted --smoke
powershell -NoProfile -File tools/release/verify_pilot_release.ps1 -ReleaseDirectory ../extracted -Mode Smoke -OutputPath ../trial-run-01.json
```

The second command applies to Windows. Both checkers verify the inventory before executing help checks and the synthetic three-voter trial. Any unexpected file, missing program, changed byte or startup failure blocks acceptance. Keep reports outside the extracted directory. To test the exact combined build, set the portal's `WRP_NODE_BIN_DIR` to its `bin/` and `WRP_TRIAL_SITE` to its `web/` before running `pnpm verify:trial` and `pnpm verify:suite`. The latter starts five independent groups, three voters each, on one machine.

The [native target check](../../../tools/release/verify_target.py) performs the same inventory and help checks, then exercises both loopback families and each available launcher. It uses a fresh temporary directory and checks session separation and normal shutdown. On each combined target, the two synthetic devices must demonstrate issuer restrictions, one ten-unit issuance, a four-unit transfer, exact read-only recovery, reservation and release. Both inventories must end at the same revision with six and four available units. On a trusted extracted build, run `python -B tools/release/verify_target.py ../extracted --execute`.

The exact alpha.13 Windows, Linux x64 and Linux ARM64 combined and native archives were also checked on their matching physical machines. Each retained inventory, smoke, IPv4-loopback and IPv6-loopback results. The three combined packages also passed local browser play and five-service suite checks. A separate matched run started seven service groups together, each with three voters, both on one Windows host and across Windows plus the two enrolled Linux hosts. The private run used fixed private IPv4 paths and recorded 258 ordered scenarios. It did not test public reachability, independent operators, Byzantine behavior, power loss or throughput. See the [scoped hosted-package evidence](../../../specs/validation/runs/hosted-preview-alpha13-20261224.json). Rebuild the public summary from a trusted checkout and the retained private reports with `python -B tools/release/hosted_evidence.py --audit-root AUDIT --reports TARGET_REPORTS --native EXTRACTED_NATIVE --local LOCAL_JOINT_REPORT --physical THREE_HOST_JOINT_REPORT --output NEW_SUMMARY.json`. It rechecks the previously verified audit and exact package bytes. The target-machine `target_check.py` helper is not part of this repository, so its recorded digest is compared across all six reports while the three tracked verifier files are checked against the reviewed source commit.

## 4. Publish a controlled prerelease

The tag workflow runs only for a newly created annotated tag named `wrp-preview-v<VERSION>` that points directly at the current `wrp-v1-alpha` commit. The annotation must contain exactly `WRP-Platform <40-character SHA>`. The portal's verified integration workflow must pin that same runtime commit. Branch pushes, pull requests, moved tags and manual verification runs cannot publish.

Before tagging, review the two source revisions, local release set, native three-host results and the successful CI run in each repository. A tag push requests a public GitHub **prerelease** for controlled testing. It leaves the latest stable release unchanged. Never reuse a tag or overwrite a published asset.

The read-only build jobs run the normal protocol and Rust suites, build the pinned portal once, compile on three native runners and verify seven ZIPs. The Linux x64 combined ZIP also runs both browser trials. A separate job downloads the verified artifact by ID, checks the tag and hashes, attests the files and creates the prerelease. Verify downloaded files with `gh attestation verify FILE --repo Chaos-Observer/WRP` and compare the release checksums. GitHub provenance identifies the build workflow. The programs lack platform code signatures. Local builds and hosted builds require separate digests and physical-host evidence.

### Verify the hosted release before running it

Install GitHub CLI 2.108.0 or later with attestation support. Public release metadata and provenance bundles are fetched over HTTPS without a GitHub account or token. From a trusted checkout, enter the two **previously reviewed** commit IDs. Obtain these values through your source review before checking a delivered file.

```powershell
python -B tools/release/audit_github.py ../WRP-hosted-audit --version 0.1.0-alpha.13 --core $ReviewedCore --portal $ReviewedPortal
```

The [audit](../../../tools/release/audit_github.py) checks the annotated tag and the prerelease, downloads the 16 named assets, delegates bundle verification to GitHub CLI, and rechecks the seven archives and verification report. Verification binds the exact workflow, source ref, source revision and hosted runner policy. The authenticated certificate must also identify the current repository and owner by their immutable GitHub IDs. Downloaded bytes are read with bounded memory. On a transparent file encryption filesystem, logical byte counts and hashes are used, and a temporary copy gives the external verifier the same logical bytes. It writes `audit.json` only after a final inventory comparison. Interrupted downloads can resume in the same directory if every retained file still matches. A failed check, changed tag or changed file stops the audit. Use a fresh directory to audit again after success. Only after the audit succeeds should operators execute the native target checks on the downloaded packages.

## 5. Collect evidence and decide scope

- [Tester instructions](../../../tools/release/preview-readme.md) cover local startup, shutdown, data retention and rollback to another folder. The native launcher initializes disposable identities and never migrates a persistent domain.
- [Local reports](../../../specs/validation/trial-report-v1.json) are opt-in, unsigned and have no host identifier. Aggregate reviewed reports with `python tools/evidence/trial.py ../feedback --output ../summary.json`. Counts represent distinct content. They cannot establish a unique user count or public reachability.
- Run the [multi-host trials](../../../tools/multihost/README.md) from immutable extracted programs away from Cargo build outputs. Retain the input digests, host and operator counts, path, failures, cleanup status and original operation checks. Distribute only reviewed summaries.
- The ZIP includes `preview.json`, `SHA256SUMS.txt`, a Cargo SPDX 2.3 inventory and license texts. The application inventory includes build and test dependencies. The combined build adds the portal's CycloneDX inventory and license notices. Review declared terms, transitive components and any crates lacking standalone license files before wider distribution.
- A controlled preview has no publisher signature. Public promotion requires a reviewed tag, signed artifacts and provenance, independent network and operator measurements, revocation, upgrade and recovery drills, production key management, reviewed message encryption and a security response process. Track each gate in the [release plan](../../../specs/release/v1-design-plan.json).
