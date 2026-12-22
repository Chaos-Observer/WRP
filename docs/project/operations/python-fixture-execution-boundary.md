# Python fixture execution boundary

## Observed state on 2026-12-21

The Rust browser alpha currently provisions temporary host and replica configurations through Python fixture files in `WRP/tools`. The Playwright integration tests invoke these files as UTF-8 Python source. The shared runner in `WRP-Platform/browser-tests/python-fixture.ts` reads the file as UTF-8 and compiles it. A file that is distributed in an encrypted or otherwise non-source form cannot pass this interface unless a supported runtime loader is explicitly part of the tested product.

The `alpha-assets-service-v2-20261221` report records two development-browser failures. `connected-world` could not execute `create_browser_node_fixture.py` because Python rejected its bytes as non-UTF-8 source. `connected-alpine` waited for the page `load` event until the test's 240-second timeout. The same report records the production-build browser group as passing 12 of 12. These results must remain separate. A passing production browser group does not cancel the failed development group.

At the subsequent local inspection, 292 of the 332 files ending in `.py` under `WRP` failed strict UTF-8 decoding through PowerShell. This was a read-path observation, not proof that the normal runtime could not read the files. Node.js and Python were then used as the product tools. Both browser fixture files now read as ordinary UTF-8 through Python and compile successfully. No decryption, rewriting, or recovery from a guessed format was attempted. The working `WRP` directory has no Git metadata. The public repository head available during review is an older, materially different project tree, so it is not a valid restoration source for these files.

The browser specifications route fixture calls through the shared UTF-8 runner and use `domcontentloaded` for scene startup. Development browser tests have since passed against the current Rust binaries, including alpine, asset, social, and world replicated scenarios. Production browser verification remains a separate check. The fixture runner still fails closed on a decode error and does not repair or decrypt source.

## Release gate

A release-candidate audit still requires the following evidence for every accepted browser run:

1. A documented, authorized way for the test runner to provision the required fixtures, with no embedded private keys or production credentials.
2. A source or executable inventory captured immediately before and after the run, including hashes for every fixture and the TypeScript specifications. The current full Rust run records `source_unchanged: true` for its own source manifest.
3. A focused rerun of the Alpine and Helios single-host scenarios, followed by the complete development and production browser suites against that same inventory. The current development suite passed 11 of 11 and production suite passed 12 of 12, with separate logs under `WRP/artifacts/web-browser-*`.
4. Confirmation that fixture processes and temporary credentials are cleaned up after both success and failure.

Use a trusted project-controlled build or fixture-generation path. Do not infer a decryption method from file bytes, and do not restore from an unrelated historical repository revision. The Rust conformance and service tests, Web type checks, Web unit tests, and production build can still be evaluated independently. Their results do not substitute for the connected browser gate.

## Evidence for this review

- Full-stack report（本地 `artifacts/alpha-assets-service-v2-20261221/verification.json`）
- Development browser log（本地 `artifacts/alpha-assets-service-v2-20261221/web-browser.log`）
- Production browser log（本地 `artifacts/alpha-assets-service-v2-20261221/web-browser-production.log`）
- [Shared fixture runner](https://github.com/Chaos-Observer/WRP-Platform/blob/main/browser-tests/python-fixture.ts)
- [World browser scenario](https://github.com/Chaos-Observer/WRP-Platform/blob/main/browser-tests/connected-world.spec.ts)
- [Alpine browser scenario](https://github.com/Chaos-Observer/WRP-Platform/blob/main/browser-tests/connected-alpine.spec.ts)
