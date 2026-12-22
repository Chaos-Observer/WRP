# Rust world alpha status

`crates/wrp-world` is the first shared simulation seam for a representative 3D world. It keeps authoritative rules separate from rendering.

## Implemented profile

- Profile identifier `helios-local/1`.
- Integer millimetre coordinates, 100 ms host ticks and a bounded 48 m square.
- At most 64 players and 4096 idempotent operations in the reference state.
- Cardinal movement is 250 mm per accepted tick. Diagonal movement is 176 mm per axis.
- A player can gather each of three fixed resources once within 1.5 m.
- A beacon consumes exactly three materials at the origin outpost.
- A repeated operation returns its original decision. A competing gather of the same scarce resource loses atomically.
- Rust and the Web preview consume `specs/examples/helios-movement-1.json` for movement vectors.

The browser offers explicit local preview and connected modes. Connected mode uses the Rust companion and host-confirmed snapshots and decisions. The host owns ticks, actor enrollment and write ordering. Terrain, lighting, vegetation and the outpost are visual adapters. Neither mode supplies transferable ledger assets.

## Evidence and limits

Rust world tests cover the complete gather-return-build loop, invalid movement, distance rejection, same-tick movement rejection, scarce-resource contention, replay and shared movement vectors. Web tests cover the local loop at desktop and mobile widths plus a WebGL initialization failure fallback. A real two-context browser test also completes the shared Rust-host loop, including a lost acknowledgement, reload and original-key lookup.

The `wrp-world` simulation library has no network replication, account binding, collision mesh, server-side interest management, authoritative NPCs, asset-ledger integration or cross-region handoff. The separate `wrp-world-store` adapter persists and validates a bounded local SQLite snapshot. It does not provide network replication, authenticated writes or rollback-proof storage. Those remain release gates from [playable worlds v1](../worlds/playable-worlds-v1.md).

## Continuous operation gate

The 4096 accepted-operation limit is a hard stop for new writes, including movement. Existing snapshots and exact retries remain readable. The snapshot adapter rewrites the state on ticks and accepted commands and fully replays the retained accepted history on recovery. Increasing the budget does not establish sustainable operation. Incremental persistence, bounded receipts and explicit retirement rules must be specified and validated before a long-running public world claim.
