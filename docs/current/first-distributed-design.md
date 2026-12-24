# First distributed design baseline

This document is the single design baseline for the first WRP distributed preview. It defines the boundary that implementations must preserve while individual domains and user experiences evolve.

## System model

A WRP deployment consists of independent domains. Each domain owns a state machine, an admission policy, a durable decision log and a set of transport endpoints. A user account can authorize devices and services across domains. A web portal, directory or relay may help a client find a node, but it cannot become the domain authority by convention.

## Operation lifecycle

1. The client canonicalizes an intent and persists its operation key before sending it.
2. The domain authenticates the actor, checks the capability and validates the expected state version.
3. The authority orders one decision or one deterministic rejection. Replicas install that decision in the same order.
4. The result is persisted before it is returned. Events are emitted from the installed decision.
5. If the response is lost, the client queries the original key. It never changes the key to guess whether a write happened.

## Network lifecycle

Authenticated IPv6 QUIC is the preferred global path. A user-owned relay, an authorized IPv4 path or a local path can be selected when the preferred path is unavailable. Discovery records are signed, expire, can be withdrawn and are never treated as account identity. Local multicast and broadcast are hints for nearby discovery only.

## Trust profiles

The first preview uses explicit profiles. A fixed-member crash-fault group can provide ordered quorum decisions and snapshots. A single-host profile can provide a local authoritative world without replication. A profile that claims dynamic membership, independent operators or Byzantine resistance must define and test those properties separately.

## Domain composition

Accounts, assets, social messages, AI delegations and worlds are separate authorities. Cross-domain actions use a prepare, proof and finalization contract. A timeout leaves the transfer unresolved until either side can present the original proof. Personal asset indexes may cache ownership proofs, but cannot create spending authority.

## Portal independence

The portal can render bundled content and offline evidence without a node. When connected, it talks to a user-owned companion over an explicit browser boundary. Closing the portal must not delete an operation, revoke an account or prevent an independent client from recovering the authoritative result.

## Local integration boundary

The optional `wrp-local-suite/2` launcher runs independent three-voter groups for Helios, Alpine, Pelagos accounts, account assets and social delivery. Two synthetic actors keep the same actor numbers across the groups. Each group creates fresh device credentials and a separate enrollment policy. Reusing an actor number confers no cross-domain authority. The Pelagos controller grants only the survey capability. Separate asset controllers grant both pilots read and spend access. Only the first pilot can issue test items. The inventory companion pins the original authorization and allows exact read-only lookups after a device change through a newly authorized session. Suite version 1 pages cannot negotiate this device grant and must be rejected. The standalone static asset client remains compatible with its own service. The social client only handles synthetic test envelopes.

The launcher reserves the enrolled UDP ports across all five groups, releases each port immediately before starting its voter, and checks the reported replica address. A busy port on restart must fail without changing the enrollment. Each service must demonstrate a successful quorum read before the launcher exposes any session. Each browser request selects one service and one actor on the exact local site origin. Domain-specific clients verify the returned actor. Closing the portal leaves all five groups running until the launcher stops. Loss of the parent pipe stops supervised voters. A separate owner removes its own disposable directory. A power failure or terminating the whole process tree can still leave temporary files.

Acceptance includes two independently selected actors, conserved transfers, consent before delivery, account-bound survey recovery after switching pages, and teardown after abrupt launcher exit. This exercise has one machine and one operator. Physical placement, Internet routing and operator independence require separate evidence.

## Evolution

Wire profiles are versioned. A compatible extension preserves canonical encoding, error semantics and idempotency. A breaking change receives a new profile identifier, migration rule and conformance vectors. Product experiences can evolve faster than the protocol as long as they do not change an authority or silently weaken a safety invariant.
