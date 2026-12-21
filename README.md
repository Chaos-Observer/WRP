# WRP

WRP is an experimental Rust workspace for a persistent, replayable world runtime. This repository explores a specific backend foundation: deterministic state transitions, auditable event history, region lifecycle, checkpoint verification, and a peer-to-peer transport path.

The current code is an early protocol/runtime research implementation. It is useful for local conformance and failure-mode experiments. It is not a production-ready global decentralized platform, and it does not yet provide a complete user account, asset, social, messaging, creator, or 3D client stack.

## Current scope

- Deterministic state and event encoding, replay, Merkle commitments, and inclusion proofs.
- A WASM rules kernel with fuel limits and a native comparison path.
- Region runtime primitives for AOI, lifecycle, splitting, merging, migration, snapshots, and recovery.
- Checkpoints, root leases, threshold-signature experiments, challenge auditing, and local settlement/DA components.
- A Rust CLI used to exercise conformance cases and a small external settlement example.
- A libp2p transport experiment for checkpoint and challenge messages.

The transport currently demonstrates local multi-process communication. DHT discovery, relay operation, NAT traversal, robust peer management, and public-WAN interoperability are not complete or verified. Data-availability replicas and settlement state are local implementations, not global replicated services. See the implementation notes for the exact boundaries of each component.

## Workspace layout

| Path | Responsibility |
| --- | --- |
| `crates/wrp-spec` | Canonical protocol types, identifiers, topics, and encodings |
| `crates/wrp-kernel` | Deterministic world rules and WASM execution |
| `crates/wrp-log`, `wrp-crypto`, `wrp-seq` | Event history, cryptographic primitives, and ordering |
| `crates/wrp-world`, `wrp-region`, `wrp-root`, `wrp-threshold` | World/region runtime, root authority, leases, and threshold-signature experiments |
| `crates/wrp-p2p`, `wrp-net`, `wrp-da` | Message transport, topic/network planning, and data availability |
| `crates/wrp-verify`, `wrp-observer`, `wrp-settle`, `wrp-obs` | Auditing, observation, settlement prototype, and metrics |
| `crates/wrp-sdk` | Integration boundary for example worlds |
| `crates/wrp-cli` | Developer and conformance commands |
| `examples/settlement` | External-style SDK integration example |
| `docs/` | Overview, architecture, technology choices, and implementation limits |
| `scripts/verify.sh` | One-command verification suite |

## Getting started

Install the Rust toolchain required by `rust-toolchain.toml`, then from the repository root run:

```sh
cargo test --workspace --locked
cargo run -p wrp-cli -- vector
cargo run -p wrp-cli -- replay
cargo run -p wrp-cli -- wasm
cargo run -p wrp-cli -- checkpoint
cargo run -p wrp-example-settlement
```

For the complete scripted checks, including CLI acceptance cases and fixed-vector comparison, run:

```sh
bash scripts/verify.sh
```

For performance measurements, use a release build:

```sh
cargo run --release -p wrp-cli -- bench
```

A local two-process transport smoke test can be run in two terminals. Start the listener first, then pass its printed multiaddress to the sender:

```sh
cargo run -p wrp-cli -- p2p listen --port 0
cargo run -p wrp-cli -- p2p send --addr <listener-multiaddress>
```

This is a local transport exercise, not public-Internet connectivity validation.

Debug-build timings are not suitable for capacity claims. The full command catalogue and expected success markers are maintained in `scripts/verify.sh` and `docs/03-implementation.md`.

## Documentation

1. [Overview](docs/00-overview.md) — problem statement, verification approach, and non-goals.
2. [Architecture](docs/01-architecture.md) — decisions, components, trust boundaries, and capacity assumptions.
3. [Technology choices](docs/02-tech-stack.md) — selected dependencies, alternatives, and constraints.
4. [Implementation notes](docs/03-implementation.md) — implementation details, tests, limitations, and measured performance.
5. [OASIS technical proposal](OASIS-技术方案与框架规范-v1.md) — historical baseline and design record.

## Design and security boundaries

- IPv6 is an addressing option, not a dependency on Internet-wide multicast.
- Deterministic replay depends on canonical inputs and deterministic rules. Native rules identify themselves by declaration; cryptographic rule binding is available only where a module hash is used.
- A valid signature proves control of a key, not that the signer is honest or that a checkpoint is globally unique. Auditing is limited to the evidence provided.
- Threshold key setup and membership changes still require operational protocols. DKG experiments do not by themselves provide authenticated global coordination.
- The current networking and storage prototypes do not establish production WAN availability, censorship resistance, or geographically independent durability.

Read the limits in `docs/03-implementation.md` before interpreting a demo as a production guarantee. In particular, the repository's local test results do not constitute multi-machine public-Internet validation.

## Contributing

Keep protocol decisions, implementation evidence, and release claims aligned. Add a reproducible test for behavioral changes, update the relevant design note, and run the verification script before proposing a change. Avoid presenting simulations or local-process tests as evidence of global decentralization.

The workspace manifests currently declare `Apache-2.0 OR MIT`. Check the repository's license files and project policy before redistributing binaries.
