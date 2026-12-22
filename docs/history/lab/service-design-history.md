> 早期设计资料。服务归属以[去中心化运行边界](../../v0.6/decentralization.md)为准。

# WRP Platform architecture

## Architectural objective

Build a federated service and runtime system that allows a person and their authorized AI agents to create and experience persistent worlds across independently operated nodes. The protocol repository defines interoperable contracts. This repository defines how complete services, clients, and operators compose those contracts into a usable platform.

## System context

```text
People and authorized AI agents
        |
First-party Web: public site / account workspace / creator studio / social and messaging / 2D-3D world client
Optional clients: desktop / mobile / XR / accessible text
        |
Platform edge: session, API, realtime gateway, discovery
        |
Capability services: identity | social | messaging | creation | assets | AI tools
        |
World services: directory | region runtime | authority | checkpoint | archive
        |
Federated operators and peers over IPv6-capable transports
        |
Storage and compute: local durable state, replicated logs, object content, caches
```

Each service has an explicit owner, data boundary, protocol profile, authority model, and recovery procedure. A gateway may route requests and optimize delivery. It does not silently become the authority for all world state.

## Logical planes

### Identity and permission plane

- Resolve portable identity references to authenticated keys and account recovery policy.
- Separate authentication, delegation, world membership, moderation, and asset custody.
- Scope AI-agent credentials to principal, tools, world or region, action class, budget, expiry, and revocation source.
- Keep revocation and key rotation observable to services that rely on them.

### Social and communication plane

- Model follows, groups, membership, presence, inbox delivery, and live sessions as separate capabilities.
- Support federation between operators with explicit consent, blocking, visibility, retention, and abuse handling.
- Separate durable messages from ephemeral presence and transient media streams.
- Do not make social graph data an implicit global directory.

### Creation and content plane

- Package worlds, rules, assets, stories, and AI-agent definitions with stable identifiers, versions, provenance, declared dependencies, and resource limits.
- Support draft, private, shared, published, forked, and archived states through explicit access rules.
- Keep large immutable content separate from frequently changing authoritative state.
- Permit portable export and independently verifiable manifests.

### World runtime plane

- Treat worlds as collections of authority-bounded regions with explicit simulation and persistence profiles.
- Define region ownership, leases or terms, event ordering, checkpoint cadence, migration, archive, and recovery per profile.
- Allow multiple runtime implementations behind conformance-tested adapters.
- Make capacity a declared and measured profile, not a protocol-wide fixed maximum.

### Asset and resource plane

- Represent digital objects, rights, resource inventories, custody, location, and transfers with explicit types and authority.
- Define replay protection, concurrency, conservation constraints where applicable, and reversible versus irreversible operations.
- Keep external settlement, legal ownership, and physical-world claims outside a basic digital custody guarantee unless a dedicated trust profile is adopted.

### Transport and distribution plane

- Use globally routable IPv6 as a primary connectivity path where available.
- Support QUIC and authenticated fallback transports through capability negotiation.
- Use relays when direct connections fail, with end-to-end authentication and clear metadata exposure.
- Permit local unicast, multicast, or broadcast acceleration only after peer and scope validation. Local discovery cannot substitute for global identity or authorization.
- Treat caches and fanout nodes as replaceable delivery infrastructure. Signed content and authoritative checkpoints remain verifiable at the consumer.

### Web product and client plane

- Treat the browser experience as the primary discovery and participation entry point, including a public site, authenticated account workspace, creator studio, social and messaging views, and a browser-based world client.
- Render world state and action affordances from protocol-backed projections.
- Keep camera, UI, input mappings, accessibility tools, and device-specific behavior out of canonical state unless a world profile explicitly makes them authoritative.
- Support text-first and low-bandwidth interaction as an operational and accessibility path.
- Use feature detection and progressive enhancement for WebGPU, WebGL, audio, and realtime browser capabilities. Provide a usable 2D or text path when advanced graphics are unavailable.
- Treat service-worker caches as delivery optimizations. They do not grant authority or replace server-verified state.
- Permit immersive clients to improve without changing durable identity, social graph, assets, or world history formats.

## State and authority boundaries

Every durable mutation should identify:

- The authority scope and configuration version
- The authenticated actor and applicable delegation
- A stable operation key and canonical operation digest
- The precondition or observed state position
- The resulting decision and durable state position
- The evidence a later node needs to verify or safely refuse recovery

A service should not claim a mutation is committed until its declared durability and authority threshold have been met. A lost response produces an unknown outcome. Retrying the same operation key must return the existing decision or require history recovery. It must not silently create a second effect.

## Failure and consistency profiles

Services declare their failure model instead of assuming one global consistency level. Profiles should state member configuration, quorum or authority threshold, crash and Byzantine assumptions, persistence requirements, partition behavior, stale-client behavior, recovery floor, and behavior when history is missing.

A component may provide local transactional atomicity without providing replicated consensus. A replica group may provide crash-fault recovery without tolerating malicious quorums. The platform must preserve these distinctions in APIs and operator status.

## Evolution and compatibility

- Version protocol profiles, storage schemas, world packages, rule modules, and client capabilities independently.
- Require explicit capability negotiation and deterministic handling of unknown required fields.
- Publish a compatibility window and migration procedure for persisted state.
- Require old and new implementations to pass shared fixtures before rollout.
- Use staged deployment, canaries, checkpoint validation, rollback points, and auditable operator actions.
- Keep optional experimental features out of stable profiles until their failure behavior and interoperability tests are specified.

## Deployment topology

The architecture supports a single-user local node, a small community operator, and a multi-region federation. These are deployment profiles over shared contracts, not separate protocol dialects. Small deployments may consolidate processes while retaining logical trust boundaries. Larger deployments can split services and regions by load, geography, or governance.

Initial deployments must state whether nodes share a host, power domain, storage system, or operator. Replicas on one machine improve process isolation and test recovery paths but do not provide independent-site disaster recovery.

## Evidence required for claims

1. Unit and state-machine tests for local invariants.
2. Process-separated tests for restart, lost acknowledgement, and quorum behavior.
3. Cross-language or independently implemented vectors for wire interoperability.
4. Network-fault tests for delay, loss, duplication, reordering, partition, relay, and rejoin.
5. Public-network tests across independent operators and access networks before claiming global deployment readiness.
6. Security review, dependency review, key recovery exercises, and operator incident drills before production claims.

The current repository is architecture-only. No deployment level in this list is yet established by the new platform repository.
