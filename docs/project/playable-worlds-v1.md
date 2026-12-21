# Playable 3D worlds first-release design

## Product goal

The first playable WRP world is a persistent, shared 3D environment with a recognizable place, a meaningful task loop, portable identity and possessions, visible social presence, and recoverable state. A procedural planet or orbital city is a representative workload for the same runtime contracts used by simulation, digital twins and collaborative environments. The renderer is a client. It never becomes world authority.

## Representative instances

| Instance | Primary proof | Shared interaction loop |
| --- | --- | --- |
| Aurora Ring City | Dense, readable social space and region handoff | Meet, talk, accept a co-op task, gather, craft and trade |
| Pelagos living planet | Large procedural terrain, weather and ecology scopes | Explore a biome, sample materials, restore a habitat and publish a discovery |
| Helios frontier | Survival and multi-user contention | Claim a short-lived work reservation, defend equipment, repair an outpost and recover after disconnect |
| Star Archive | User-generated narrative with AI-NPC collaborators | Co-author a story, review agent proposals, branch an instance and publish a provenance-linked episode |

These are four content profiles on shared identity, asset, social, event, storage and runtime interfaces. They are not four separate networking stacks.

## Runtime and simulation

The world package has an immutable manifest, schema and profile identifiers, version, seed commitments, region graph, asset digests, content policy, procedure references, simulation step definition, authority scopes, migration rules, resource budgets and upgrade path. Renderer and generation code are untrusted content and execute in a sandbox with declared capabilities.

Persistent state is partitioned by region or logical scope. High-frequency transform updates use bounded interest sets and short-lived leases. Inventory, crafting, construction, access, quest completion and scarce-resource decisions use durable ordered intents. Region borders declare authority ownership, transfer protocol and behavior during lost connectivity. Large-scale changes use checkpoints and content-addressed region deltas.

Simulation separates deterministic authoritative inputs from cosmetic interpolation. Randomness is derived from a committed seed and event position, with versioned algorithms. If a profile allows nondeterministic components such as AI dialogue, their proposals are recorded as inputs with model identity, tool permissions, budget, result digest and human review state. Model output does not directly alter authoritative state without a normal authorized intent.

## Procedural world generation

Generation is an offline or explicitly versioned content pipeline. It produces deterministic region descriptors from a world seed, generator identifier and parameters. Each output includes a manifest, content digest, validation profile, biome and navigation metadata, spawn safety checks and accessibility alternatives.

Use hierarchical generation. A low-cost planetary field selects tectonics, climate bands and ocean/land distribution. Regional fields select drainage, biome and points of interest. Local generators create navigation meshes, structures and material placement. All stages have bounded time, memory and output budgets. A region can be regenerated from its versioned seed and generator, while user modifications are represented as separate deltas.

Procedural output is a candidate until validators confirm coordinate bounds, navigation reachability, collision safety, content policy, resource quotas and compatibility. Generated content does not earn ownership or value solely because it is unique.

## Player-facing interaction

On a world entry, the client first shows operator, runtime profile, connection and authority health. It loads a text or 2D map immediately, then a low-detail 3D scene, and upgrades geometry and textures as resources permit. A keyboard, pointer, touch, screen reader and gamepad can navigate core tasks. Graphics can fall back from WebGPU to WebGL and 2D.

The first task loop is `discover -> travel -> observe -> gather or create -> reserve or submit -> receive a durable result -> share or trade -> continue`. Every state-changing action shows a stable operation identifier and a clear pending, committed, rejected, or unknown state. Locally predicted motion is visibly distinct from authoritative interactions. When a region is unreachable, users may inspect cached public data and draft actions, but scarce resources cannot be silently committed offline.

AI-NPCs have stable world-scoped identity, versioned behavior manifest, explicit memory scope, tool list, rate and spend budgets, owner or operator, and revocation state. Their speech and proposals are attributed. An AI action uses the same authorization, reservation, event and audit pipeline as a user action.

## Cross-world movement and asset loop

An avatar identity remains stable across worlds while each world may render a local appearance. Items retain issuer, definition digest, custody and transfer history. Transfer locks or escrows the source item, validates the destination's accepted item schema and policy, then records linked source and destination decisions. If one side is unavailable, the item remains locked or the operation remains unresolved. No duplicate usable copy appears.

World portals show destination operator and compatibility before travel. A cross-world event is a pair of linked receipts with source checkpoint proof. The destination does not replay another world or treat its checkpoint as a universal title registry.

## Capacity and degradation

There is no fixed global number of players per world. Capacity follows tested workload, authority profile, region partitioning, network fanout, storage, interest management and operator resources. Each world publishes measured per-region limits, join limits, interaction budget and overload behavior. New joins can enter another region or queue. Non-essential animation, NPC activity and distant updates degrade first. State commits retain explicit fairness and safety rules under overload.

## Release gates

1. Three or more users across independent processes can enter the same region, see reconciled movement, perform a contested shared action, disconnect, rejoin and receive the same durable outcome.
2. Two adjacent regions migrate an entity across their boundary without duplicate authority or lost inventory.
3. Procedural generation reproduces exact declared outputs for fixed versions and seeds and rejects malformed or over-budget regions.
4. World packages load only through verified manifests and content hashes, with untrusted code isolated from the account and portal origin.
5. A fresh browser can perform the core quest on WebGL and 2D fallback, including keyboard navigation, reduced motion and weak-network behavior.
6. Avatar, asset, social message, quest and AI proposals all use the common node authorization and operation-decision model.
7. Sustained load, region split, disk exhaustion, host crash and operator handoff tests provide measurable envelopes before a world declares public capacity.

The Helios alpha now has a deterministic local gather-return-build scenario in Rust and a walkable Three.js coast preview. SQLite restart and two-connection conflict tests cover local persistence and revision ordering. A shared JSON movement-vector file is consumed by both Rust and TypeScript tests. The browser exercise uses keyboard and touch controls and reports local outcomes explicitly. This does not yet satisfy replication, shared production state, independent public operators, robust collision, cross-region handoff, full safety, or the release gates above.
