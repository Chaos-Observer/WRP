# WRP v1 alpha release readiness

## Current evidence checkpoint

The replicated-world local report（本地 `artifacts/alpha-replication-final-20261221/verification.json`） passes all nine command groups. The physical replication report（本地 `artifacts/three-physical-replicas-final-20261221/verification.json`） passes 25 checks on three devices with unchanged source inventories and successful temporary-directory cleanup. Its scope is private IPv4, static trusted CFT voters under one trust administration. Public IPv6 and independent operators remain open gates. These inventories predate the following social-browser changes.

The social browser candidate adds authenticated service description, private outgoing relationship and own-room-role projections, a separate loopback companion, strict TypeScript schemas, original-key recovery and actual portal operations. UI message submission is restricted to a fixed synthetic envelope while mature E2EE remains absent. It includes two-browser consent, lost-acknowledgement recovery, membership revocation, mobile-layout and portal-independent native lookup coverage. The social-browser combined report（本地 `artifacts/alpha-social-browser-final-20261221/verification.json`） records an 8/9 result. Its only failed command group contains two stale placeholder-page assertions. Those assertions have been updated and the focused Web suite now passes 36 tests. Keep the failed report. The next frozen candidate will use `artifacts/alpha-social-policy-v2-20261221/verification.json`, whose existence and result must be checked independently. Current counts and older reports below retain their historical revision scope.

No public distributed v1 or new distribution package is accepted. Identity recovery, social replication/E2EE, dynamic policy changes, long-running history, dynamic membership, WAN/relay operation, multi-operator interoperability, portable assets and multiple complete realistic worlds remain delivery blockers.

This checkpoint separates executable alpha services, experimental reference behavior and public-network acceptance. The official portal is replaceable. A single-authority world and local social journal do not establish the intended globally decentralized runtime.

| Area | Implemented alpha boundary | Public distributed v1 gate |
| --- | --- | --- |
| Assets | Deterministic quantities, transfers, reservations and local SQLite replay | Production actor authorization, common identity, canonical interoperability and portable assets |
| Shared world | Single-host profile plus experimental static OpenRaft world replicas, quorum reads and ordered writes | Physical/WAN failover, safe member replacement, region ownership, physics, incremental events and scalable history |
| World storage | Bounded snapshot, semantic replay, concurrency and actual process-exit recovery | Long-running receipt retirement, incremental persistence, schema migration, disk exhaustion and backup restore |
| QUIC | Real IPv6 UDP locally, mutual TLS, explicit certificate pins, bounded streams and request binding | Public IPv6 across operators, relays/NAT, address change, revocation and long-running measurements |
| Wire | Bounded versioned JSON frames and typed browser contract | Frozen canonical wire profile, cross-language golden vectors, stable identity and handshake lifecycle |
| Social | Consent, blocks, invitations, scoped mailbox, SQLite journal and independent static-enrollment QUIC service | Replication, retention, federation, stable accounts and mature multi-device E2EE |
| Portal | React 19, strict TypeScript, responsive static directory and explicit local/connected modes | Production identity and discovery, CSP deployment, accessible recovery and operator capability integration |
| Browser world | Real Rust companion, shared projection, serialized original-key recovery and full playable loop | Public and multi-host browser acceptance, mobile connectivity and replicated authority |
| Historical runtime | Separate Python/Node conformance and private multihost experiments | Rust parity and version-bound independent implementation interoperability |
| Security and operations | Bounds, local transactions, explicit enrollment, expiry and lifecycle tests | External review, stable accounts, revocation ordering, reproducible builds and upgrade/backup drills |

## Evidence interpretation

Use the source inventories and exit codes in the current combined verification directory（本地 `artifacts/alpha-mailbox-production/verification.json`）. That runner builds node binaries, tests the workspace, checks Clippy and formatting, performs TypeScript and production builds, runs Web unit tests, development browser scenarios and the built portal with production security headers. A report represents its recorded source hashes. Older passing reports retain their historical scope.

The Rust workspace contains ten alpha crates. Social persistence has a 4096-operation, 1024-message and 4 MiB envelope payload budget. Helios stops accepting new writes at 4096 accepted commands. Its 48 m square and 64-player limit are test configuration values. They are not measured global capacities. The legacy social scan helper still reveals aggregate local queue progress. The new mailbox API returns only scoped positions and rejects outdated membership generations. Authentication, network federation and retention are still pending.

The two-browser test uses actual Rust host and companion processes and completes join, all resource gathers, return and beacon construction. It discards an acknowledged gather response before the browser receives it, reloads and resolves the original key. Both clients observe conservation and one beacon. Three other browser scenarios cover local desktop, local mobile and WebGL fallback behavior.

The earlier three-device Rust report（本地 `artifacts/rust-quic-three-host-20261221/verification.json`） covers private IPv4 clients and one host, with source-bound hashes. It predates the browser companion and social journal. The new three-device report（本地 `artifacts/rust-connected-social-three-host/verification.json`） includes the nine-crate workspace on ARM64 and x86_64 and another real private-IPv4 QUIC world run. Both temporary deployments were removed. It does not exercise browsers across devices. The original SSH trust pins were not confirmed through an independent channel.

The current work remains suitable for review and controlled experiments. Public distributed v1 is not accepted. No new distribution package or external publication is authorized by this checkpoint.

The initial combined run（本地 `artifacts/alpha-connected-social-complete/verification.json`） passed seven of eight command groups. Its browser group failed with a Chrome GPU-process exit and a context-close timeout. The browser harness now uses one worker and independent native-fixture cleanup. A successful serial rerun is local correctness evidence and cannot establish production concurrency capacity.

## Latest native mailbox and built Web increment

The scoped social mailbox API and SQLite wrapper now pass six additional tests, for 87 active Rust tests in this source revision. Web has 21 unit tests. Four development browser scenarios and five production-build scenarios are executed separately. The production group includes explicit browser enforcement of CSP and the real connected-world loop. Caddy deployment and public HTTPS-to-loopback browser access are unverified. See [production policy](https://github.com/Chaos-Observer/WRP-Platform/blob/main/docs/production-web-security.md). The nine-command combined report records exact versions and hashes. Earlier passing and failing reports are preserved.

## Replicated world candidate

The separate `helios-raft-host/1` process now integrates OpenRaft 0.10.2, SQLite and replica-only mutual TLS QUIC. User commands use a distinct statically enrolled listener and the existing independent native client. Snapshot and Lookup require fresh quorum read-index and applied progress. Three independent process tests cover two concurrent conditional writers, forced leader exit, majority continuation, minority refusal, retained-database full restart and original-key lookup. The replica library also passes the upstream storage/application suites and local IPv6 snapshot catch-up. These are local correctness results, with no implied public-network acceptance.

The [operator guide](operations/rust-replication-operator-guide.md) records explicit one-time initialization, separate identities, bounded work and unsupported recovery paths. The dependency report（本地 `artifacts/dependency-audits-replication-v1/verification.json`） covers the newly locked manifest set with zero matched known advisories and warnings. Full-stack and physical-host evidence are generated independently with exact source inventories. Inspect their actual result fields before extending the accepted scope.

Release blockers remain production identity/recovery, dynamic policy binding and revocation, permanent rejected receipts, long-running state retention, replica membership and upgrade/backup drills, IM replication and mature E2EE, interoperable wire fixtures, realistic 3D instances, public IPv6 and independent operators. Static trusted CFT voters do not provide Byzantine fault tolerance or permissionless consensus. No public WRP v1 package is accepted by this increment.

## Static authorization policy candidate

The replication RPC profile is explicitly `wrp-raft-quic-alpha/2`. Sorted voter identities/certificates, application profile and client-certificate-to-actor enrollment are bound to requests, replies and durable SQLite context. Changed mappings, removed clients and replaced voter certificates refuse retained-database startup. Address changes preserve the authorization digest. Historical databases without the binding are preserved and refused. No migration utility exists. Focused replication tests and the subprocess restart test pass, while the next complete local, physical and dependency checks remain separate pending reports. See [the enrollment contract](runtime/rust-replication-enrollment.md). Static binding does not supply live revocation or dynamic membership.

## Social and static-policy evidence checkpoint

The combined report（本地 `artifacts/alpha-social-policy-v2-20261221/verification.json`） passes 9/9 with 133 active Rust tests, 36 Web unit tests, seven development browser scenarios and eight production browser scenarios. The physical report（本地 `artifacts/three-physical-replicas-policy-v2-20261221/verification.json`） passes 27 checks with matching policy digests, retained-database restart and successful cleanup on all three devices. Both inventories remain unchanged. The dependency audit（本地 `artifacts/dependency-audits-social-policy-v2-20261221/verification.json`） records no matched known advisories or warnings. These inventories predate the next checked world-client routing increment. Physical scope remains private IPv4, trusted static CFT voters and one trust administration.

## Checked replica-client acceptance

The optional pinned replica_group and per-request enrolled-actor checks have focused process and real-browser coverage. The browser scenario loses a gather acknowledgement, terminates its replica leader, retains the same companions/configuration, resolves the original key, and continues to beacon construction. A first focused browser fixture handoff failed before any business operation and remains recorded separately. Final results belong to the routing combined report（本地 `artifacts/alpha-world-routing-v1-20261221/verification.json`） and routing physical report（本地 `artifacts/three-physical-replicas-routing-v1-20261221/verification.json`）. Check their actual result fields and inventories. These reports do not authorize a public v1 release. Read-only probing adds overhead, business writes are sent once, and unknown outcomes require explicit original-key resolution.

## Fixture execution boundary

The latest asset-service full-stack report（本地 `artifacts/alpha-assets-service-v2-20261221/verification.json`） passes the Rust, TypeScript, unit and build groups, but its development-browser group fails two scenarios. The Alpine scenario times out waiting for page load. The Helios single-host scenario cannot execute a fixture file as UTF-8 Python source. Its production-build browser group passes 12/12. A later local inspection found protected non-source Python files and no trusted matching restoration source. See the [fixture execution boundary review](operations/python-fixture-execution-boundary.md). Until a supported fixture provisioner and one stable source-bound browser run are available, connected browser acceptance remains open and the full-stack report must not be summarized as passing.
