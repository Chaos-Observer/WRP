# WRP v1 runtime implementation status

This note separates protocol design from code that has executable state-machine or replication tests. It is an engineering status snapshot, not a release claim.

## Implemented in the Rust workspace

| Capability | Code | Current evidence | Boundary |
| --- | --- | --- | --- |
| Fungible balances and reservations | `wrp-core::WorldState`, `wrp-replication::assets` | deterministic replay, competing writers, persisted history, QUIC cluster tests | static trusted voter profile, no public admission service |
| Account control epoch, devices and recovery | `wrp-core::account`, `wrp-replication::accounts`, `wrp-node::account_region` | idempotency, threshold recovery, durable restore, three-process QUIC account region, companion scope and re-enrollment fencing | cryptographic signature verification, cross-service admission and multi-operator federation remain host/protocol responsibilities |
| Unique item instance and container location | `wrp-core::asset_instance`, `wrp-replication::instances` | transfer, owner checks, bounded container capacity, exclusive equipment slots, tombstones, cycle rejection, replay validation and durable restore tests | world-authority claims, ownership independent of location and cross-domain escrow remain incomplete |
| Delegated AI task lifecycle | `wrp-core::agent`, `wrp-replication::agent` | capability bounds, budget, call sequencing, revoke and restore tests | this records task authorization and results. It does not execute tools or grant direct state access |
| Peer announcements | `wrp-protocol::SignedPeerAdvertisement`, `AdvertisementStore` | deterministic CBOR signing bytes, Ed25519 verification, key-to-node binding, address-family, expiry, monotonic sequence, IPv6 preference, bounded authenticated checkpoint restore and an independent Node.js public-vector check | the cache now has a bounded signed checkpoint and durable high-water marks. Revocation distribution, Sybil resistance, transport binding and admission policy remain before public discovery use |
| World and social applications | `wrp-replication::application` and existing stores | existing deterministic, multi-process and current browser tests | formal MLS profile and public account-to-social authorization remain incomplete |
| Source-final transfer coordinator | `wrp-core::transfer`, `wrp-replication::transfers`, `wrp-protocol::transfer_proof` | bounded ordering/replay model, signed checkpoint-bound receipt envelope, capacity saturation checks and separate source/target three-voter loopback tests | internal coordinator only. Domain enrollment, independent proof vectors and atomic inventory/capacity integration remain incomplete. See [integration boundary](runtime/rust-transfer-coordinator.md) |
| Bounded content manifest | `wrp_protocol::content` | deterministic CBOR manifest digest, path and Windows-device-name rejection, file/package budgets, entry/type checks, package byte verification, Rust tests and independent Node vector verifier | content integrity only. Publisher authentication, license provenance, archive and parser sandbox, revocation and production distribution remain incomplete |

## Work required before first public distribution

1. Extend canonical CBOR signing-byte profiles to the remaining signed protocol objects. The peer-advertisement profile has an implementation and a cross-language vector in `specs/p2p/`.
2. Bind `AccountState.control_epoch` and device capabilities to world, asset, social and node admission at the service boundary. No service should accept an account claim supplied only in an unsigned request body.
3. Finish unique-instance ownership independent of location, parent-container reservations, authority-owned world pickup and recoverable cross-domain escrow.
4. Finish AI delegation ancestry, delegated sub-grant restrictions, durable tool-call receipts and explicit user confirmation classes.
5. Add account, instance and agent applications to the supported multi-process node orchestration surface, health/status output and operator documentation.
6. Preserve the completed Rust, account-process, Web, development browser and production browser evidence in the candidate release record. Python fixture integrity remains an input check, with normal Python source parsing now verified.
7. Run three independent Windows nodes over globally routable IPv6 and WRP QUIC UDP. Local loopback or private LAN evidence cannot satisfy this gate.
8. Produce signed checksums, reproducible release artifacts, upgrade/rollback instructions and a clean data-directory recovery drill.
9. Implement the candidate real-machine diagnostics interfaces and use `tools/collect_real_machine_preflight.ps1` to create a signed, privacy-reviewed bundle for each external host.

## Safety interpretation

The new state machines are deterministic building blocks. They do not independently provide account authentication, Byzantine fault tolerance, a public identity registry, NAT traversal, MLS interoperability, global peer discovery or operational key custody. Those functions require explicit protocol integration and multi-node evidence before release claims are made.

The package profiles currently use the experimental fixed-membership Raft/QUIC alpha. Its crash-fault and mutually trusted voter assumptions remain part of the deployment contract.

## Verification evidence completed 2026-12-21

- Account region process acceptance latest scoped evidence: `artifacts/account-region-process-20261221-v1/verification.json`. It covers three Rust replicas, two accounts, concurrent write exclusion, leader failover, recovery, device revocation, quorum loss, genesis tamper rejection, restart, offline replay, companion scope and re-enrollment fencing. The scope is one Windows host with IPv6 loopback transport.

- Source-final transfer coordinator latest scoped evidence: `artifacts/release-design-20261221-transfer-verified/verification.json`. It adds 6 core transition/model checks, 2 capacity and adapter checks, 2 three-voter loopback domain checks with actual snapshot restore, regression/truncation rejection and database reopen. This does not authenticate remote receipts or atomically modify an asset ledger.

- Full WRP verification: `artifacts/runtime-foundations-20261221-123747-0d2551ee/verification.json` reports `passed: true` and `source_unchanged: true`. It ran formatting, workspace Clippy with warnings denied, the locked full workspace test suite, and the independent Node peer-vector verifier.
- Development browser suite: `WRP-Platform/artifacts/web-browser-20261221-122045/development.log`, 11 of 11 passed. This includes single-host and replicated Helios, alpine, assets and social flows, portal exit and local renderer behavior.
- Production browser suite: `WRP-Platform/artifacts/web-browser-production-20261221-122517/production.log`, 12 of 12 passed. It adds production security headers and remote/inline execution restrictions.
- Web production build: `pnpm build` passed. Vite emitted two removable third-party zod `@__PURE__` comment-position warnings.
- Node announcement verifier passed its independent CBOR reconstruction, key binding, Ed25519 signature and changed-message rejection checks.
- Content manifest verifier passed its independent CBOR reconstruction, SHA-256 digest, resource byte matching and 9 negative mutation checks. The fixed vector is `specs/content/manifest-v1-vectors.json` and the verifier is `tools/verify_content_manifest_v1.mjs`.
- Three new WRP applications were exercised through three independent QUIC endpoints and SQLite stores on IPv6 loopback, including reopen and recovery. This is single-machine process evidence.

These checks support an engineering alpha milestone. They do not establish a globally reachable deployment, independent-host or independent-operator operation, hostile-majority security, a finished real-scale 3D universe, or a public first release.


### 内容清单与门户校验器

`wrp_protocol::content` 和 `WRP-Platform/src/content/manifest.ts` 已冻结同一个 `wrp-content-manifest/1` 候选 profile。Rust、独立 Node verifier 和门户 TypeScript 测试共同重建向量摘要。门户的 `ContentStudio` 只做本地字节完整性检查，无法替代发布者签名、许可证明、解析器沙箱、内容撤销或生产分发服务。

最新 Rust 证据位于 `artifacts/release-design-20261221-content-final/verification.json`，记录 workspace fmt、Clippy、locked tests、内容 Node 向量和发布设计结构检查均通过。最新 Web 浏览器证据位于 `WRP-Platform/artifacts/web-nonpublic-20261221-152006-content-browser/verification.json`，开发和生产套件均通过。两份证据都属于单台主机范围。
