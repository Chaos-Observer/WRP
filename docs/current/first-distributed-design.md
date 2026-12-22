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

## Evolution

Wire profiles are versioned. A compatible extension preserves canonical encoding, error semantics and idempotency. A breaking change receives a new profile identifier, migration rule and conformance vectors. Product experiences can evolve faster than the protocol as long as they do not change an authority or silently weaken a safety invariant.
