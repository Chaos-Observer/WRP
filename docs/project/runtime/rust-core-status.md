# Rust core boundary and migration plan

## Current implementation

The Rust workspace currently contains ten alpha crates. `wrp-core` is a deterministic in-memory state-transition library for identity-scoped item quantities, reservations, operation-key replay, optimistic revisions, and supply conservation. `wrp-store` adds a local SQLite journal and the operator-only `wrp-local` command. `wrp-social` provides a bounded consent, room and opaque-envelope reference model. `wrp-social-store` adds a transactional operator-local SQLite journal and admission-based room history boundaries. `wrp-protocol` defines transport-independent version, peer advertisement and frame validation primitives. `wrp-world` and `wrp-world-store` add a persistent local exploration profile. `wrp-transport-quic` provides mutual TLS and explicit certificate pins over real QUIC. `wrp-node` supplies an independently runnable, statically enrolled single-authority world host, native clients and separate world/social loopback browser companions. The social companion exposes actor-private projections, consent, membership and synthetic-envelope mailbox workflows through the portal. Social remains single-host with no E2EE. Those original hosts retain their single-authority alpha profile. The separate tenth crate `wrp-replication` adds experimental OpenRaft storage and explicit-enrollment QUIC replica RPCs, connected to the `wrp-world-replica` binary. Its world-client interface uses quorum read barriers and ordered writes. Neither profile supplies production accounts, online key rotation or public-network acceptance. The protocol crate itself performs no authentication or encryption. Rust is the intended long-lived runtime implementation. The Python and JavaScript code remain executable reference models, compatibility fixtures, and research tools until the Rust runtime passes equivalent conformance and operational gates.

The in-memory `WorldState::apply` clones a candidate state and commits it only after the transition and invariant checks pass. This gives atomic error behavior inside one process. A production storage adapter must atomically commit the state, operation key, decision, and event position. The current clone strategy is appropriate for a small correctness model and is not a scalability claim.

## Runtime decomposition

The planned workspace is split by responsibility so independent implementations can use the protocol without depending on the official portal.

| Crate | Responsibility | Release gate |
| --- | --- | --- |
| `wrp-core` | Deterministic domain transitions, limits, canonical domain types | Cross-language vectors, property tests, fuzzing, documented error semantics |
| `wrp-protocol` | Versioned envelopes, bounded JSON framing, endpoint and feature capability validation | Canonical CBOR profile, golden byte vectors, signature binding and rejection corpus |
| `wrp-crypto` | Adapters to reviewed signature, hashing, key and group messaging libraries | Threat review, algorithm agility, no custom primitives |
| `wrp-store` | Local SQLite journal, transactional append, startup replay, recovery and operator CLI | Bounded/incremental replay, crash matrix, disk exhaustion, backup and restore tests |
| `wrp-world` | Fixed-step exploration, movement, unique resources and construction, connected through the single-host node | Replicated authority, scalable retained history, regions, physics and production multiplayer |
| `wrp-social-store` | Durable local consent, membership and opaque-envelope journal | Authenticated service, network mailbox contract, retention, federation and mature E2EE |
| `wrp-authz` | Identity/device generations, scoped capabilities, revocation ordering | Stale, concurrent and offline revocation scenarios |
| `wrp-replication` | Experimental OpenRaft CFT, SQLite durability, static QUIC members and world replica service | Physical/WAN failure tests, policy binding, dynamic membership, backup, upgrade and independent operators |
| `wrp-transport-quic` | Explicit-enrollment QUIC with mutual TLS, certificate pins, bounded frames and request bindings | WAN, address change, NAT, relay and resource-exhaustion tests |
| `wrp-node` | Configured runnable node and operator lifecycle | Clean install, service stop, upgrade, backup and recovery |
| `wrp-sdk` | Client API and generated bindings | Browser, native and third-party implementation conformance |

The implemented alpha subset is `wrp-core`, `wrp-store`, `wrp-social`, `wrp-social-store`, `wrp-protocol`, `wrp-world`, `wrp-world-store`, `wrp-transport-quic` `wrp-node` and `wrp-replication`. The protocol crate uses bounded JSON bytes and a SHA-256 payload digest. The world crate shares movement test vectors with the browser prototype. The separate node service exposes an actual shared single-host world. The protocol primitives remain alpha and do not freeze a cross-language wire encoding or define a new signature scheme.

Crates are added only when there is a protocol contract and an executable test profile for their boundary. This avoids presenting crate names as implemented functionality.

## State authority and multi-writer model

WRP partitions state by a declared authority scope such as a world, region, social room, or asset ledger. Concurrent clients submit uniquely keyed intents against a declared revision or causal precondition. The scope's selected runtime profile orders valid writes and emits a durable decision. A conflicting or stale intent is rejected with enough state information for the client to refresh and make a new user-visible choice. Retrying an identical operation key returns the original decision. A changed payload under the same key is rejected.

Cross-scope actions use a prepare, lock or escrow, and receipt protocol. A global lockstep clock is not assumed. Each scope advances on its own logical sequence, and cross-scope causality is explicit. CRDTs may serve collaborative documents, presence and convergent annotations when the data type admits a merge rule. They do not silently authorize scarce asset transfers, combat outcomes, access revocation, or other mutually exclusive state.

## Migration acceptance

The reference implementation remains supported until all of these are met.

1. Rust and reference implementations consume the same versioned canonical test vectors, including malformed encodings and error cases.
2. Rust state, operation idempotency, authorization, storage, and event decision survive injected process termination at every commit boundary.
3. A fresh machine can install and run a node from a reproducible, pinned build without the Python source tree or official portal.
4. IPv6-capable peers can authenticate and exchange protocol messages across real networks, with relays and transport fallbacks retaining the same identity and authorization semantics.
5. Independent operators can configure and rotate membership, recover from unavailable peers, and verify checkpoints without a shared administrator secret.
6. Web, 3D, messaging, social and creator workflows use the same node contracts and preserve clear pending, committed, rejected and unknown outcomes.

Passing Rust unit tests alone does not satisfy these gates. Until the gates pass, documentation and release notes must call Rust the target core and the existing Python runtime an experimental implementation.


## 依赖审查更新

2026-12-19 使用 Rust 1.89 基线重新锁定 `rusqlite 0.41.0`、`quinn 0.11.12`、`quinn-proto 0.11.19`、`quinn-udp 0.5.16` 和 `time 0.3.47`。移除停止维护的 `bincode 1.3.3`，世界快照改为有界 `postcard 1.1.3` 编码，并保留完整语义校验。`artifacts/dependency-audits-remediated-v2/verification.json` 记录 pnpm audit 与 cargo-audit 均为零已知公告和零警告。该结果是锁定依赖在审查时刻的已知公告检查，不构成完整安全证明。


### 2026-12-20 social service and three-device update

The standalone Rust social host/client and bounded SQLite schema 2 service-domain binding are covered by the current workspace tests. Windows and ARM64 clients completed a real QUIC private-IPv4 session against the x86_64 host. Synthetic messages covered consent, both directions, original-key recovery, maximum-envelope paging, room admission boundaries, leave and blocking. See [the operator guide](../operations/rust-social-service-operator-guide.md), the three-device report（本地 `artifacts/three-host-world-social-20261220-rerun/verification.json`） and the dependency audit（本地 `artifacts/dependency-audits-social-v1/verification.json`）. The service remains single-operator with no federation, replication, account recovery, dynamic revocation or E2EE. Schema 1 is retained and rejected. There is no migration tool. Public IPv6, independent operators and replica failover remain unverified.

## Checked world-client routing candidate

World Describe now includes the TLS-enrolled actor and, for replicated hosts, the durable static enrollment policy. The browser companion checks identity on every request. The optional replica_group config binds a world, actor, policy and up to eight individually pinned endpoints. Browser companions and the opted-in native CLI share bounded read-only selection and send each business request once. Single-endpoint native CLI behavior remains available for direct protocol diagnostics. Social explicitly rejects this world-only option. See [the contract](rust-world-client-routing.md). New process and cancellation tests pass, while final combined and physical evidence must be regenerated for these sources.
