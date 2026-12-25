# WRP · World Runtime Protocol

[简体中文](README.zh-CN.md) · [Architecture](docs/README.md) · [Protocol profiles](specs/README.md) · [Operator guide](docs/current/operations/node-guide.md) · [Release checks](docs/current/release-design/artifact-procedure.md)

WRP is an open protocol and Rust reference runtime for **decentralized, continuously running worlds**. A world can be a game, a social space, an AI-agent workspace, a digital twin, a simulation, or a composition of all of them. The protocol defines how independent nodes identify participants, authorize actions, order conflicting writes, replicate state, exchange content and recover after failures.

The official web portal is [`WRP-Platform`](https://github.com/Chaos-Observer/WRP-Platform). It is a replaceable client and directory, never the authority for identity, assets, permissions or world state. A user must be able to close the portal and continue with an independent client connected to the selected WRP nodes.

> **Release status** — controlled alpha / first distributed preview. Rust workspace checks, protocol vectors, local multi-process runs and a three-host crash-fault replication profile are available. Public IPv6, open federation, Byzantine operators, production key management and a production-scale 3D universe remain outside this release.

## Try a world

**Using a verified preview ZIP** · Extract it to a new folder. Run `Check.cmd` for a crash recovery exercise. In a combined build, choose `Play.cmd` for Helios or `Suite.cmd` for three worlds, device-authorized inventory and social messaging across five concurrent replica groups. On Linux use `./bin/wrp-trial check`, `play` or `suite`. Open the printed loopback URL in two tabs and choose a different pilot in each. Press Enter in the terminal to end the session. All identities are disposable. Read the [tester guide](tools/release/preview-readme.md) before running an unsigned build.

**Building from source** · With Rust 1.89.0, run these commands in this repository. The client and all three voters run as independent processes on one machine. No portal, SSH access or local network configuration is needed.

```sh
cargo +1.89.0 build --workspace --bins --locked
./target/debug/wrp-trial check --report ../wrp-trial-01.json
```

**Build the five-service site from source.** In the sibling `WRP-Platform` checkout, run `pnpm install --frozen-lockfile`, `pnpm build` and `pnpm release:manifest` in order. From WRP, run `./target/debug/wrp-trial suite ../WRP-Platform/dist`. The launcher checks the file inventory and requires `wrp-local-suite/2`. Each pilot has a separate account device in the inventory group. Only pilot one can issue test alloy.

The trial check races two writers at one revision, interrupts the leader, fences the minority and verifies the original operation after a restart. A report is optional, never uploaded and never overwritten. See the [multi-host procedure](tools/multihost/README.md) for a separate experiment with three physical machines.

## Repository map

| Area | Purpose |
| --- | --- |
| [`crates/`](crates/) | Rust protocol, storage, replication, node services and representative world implementations |
| [`specs/`](specs/) | Normative wire profiles, schemas, vectors and release manifests |
| [`conformance/`](conformance/) | Cross-language conformance checks and deterministic protocol fixtures |
| [`tools/`](tools/) | Verification, packaging, multi-host orchestration and evidence tooling |
| [`docs/current/`](docs/current/) | Current architecture, domain contracts, runtime guides and release criteria |
| [`conformance/python/`](conformance/python/) | Python model oracles and fixtures used only by validation tooling |
| [`experiments/`](experiments/) | Isolated Link and replay experiments. They are not the production runtime |

The current design is indexed in [`docs/README.md`](docs/README.md). Start with the [first-release readiness](docs/current/architecture/first-release-readiness.md), then read the [protocol boundary](docs/current/architecture/protocol.md), [distributed write semantics](docs/current/runtime/distributed-write-semantics-v1.md), and [release criteria](docs/current/release-design/README.md).

The [experimental encrypted mailbox](specs/im/README.md) has a separate interoperation test against OpenMLS. The social service in the alpha preview still accepts synthetic messages only. Do not send private correspondence.

## Verify a checkout

Use Rust 1.89.0, Python 3.11+ and Node.js 24. Run Python tools in a virtual environment. The optional web project additionally uses pnpm 11.

```sh
cargo +1.89.0 fmt --all -- --check
cargo +1.89.0 clippy --workspace --all-targets --locked -- -D warnings
cargo +1.89.0 test --workspace --all-targets --locked
python -m pip install ".[test]"
python -m pytest -q
python tools/verify_architecture.py
python tools/verify.py --jobs 1
```

See the [artifact procedure](docs/current/release-design/artifact-procedure.md) to build and verify a native or combined preview from clean commits. The [portal repository](https://github.com/Chaos-Observer/WRP-Platform) explains how to host the browser client independently.

## Architecture in one page
The normative boundary is defined by [WRP 1.0 standard baseline](specs/standards/WRP-1.0-baseline.md). The [extension registry](specs/standards/WRP-1.0-extension-registry.json) is machine-checked before release.


- **Identity** is a stable account and device key. Network addresses are transport hints, never identities.
- **Operations** carry an idempotency key, actor proof, capability context and canonical payload. A timeout leaves the original operation unresolved and must be recovered with the same key.
- **State** is owned by a domain authority. Replication provides ordered decisions, quorum reads, snapshots and recovery inside an explicitly declared trust profile.
- **Connectivity** prefers authenticated IPv6 QUIC, then an authorized relay or local path. Local broadcast and multicast are discovery accelerators only.
- **Assets and social data** remain in their owning domains. Personal indexes can cache proofs, but cannot mint or spend authority.
- **The web** is a client surface. It holds no node private keys and does not replace domain admission, consensus or custody.

[WRP specifications](specs/README.md) define interoperability. The optional [Rust framework](crates/wrp-framework/src/lib.rs) resolves module roles and bindings. [WRP Node](crates/wrp-node/README.md) is the reference program. Each node instance has a local runtime, while each domain controls its own membership and decisions across nodes. Third parties can implement the specifications independently.

From a current source build, run `./target/debug/wrp-trial plan --list`, `plan world-and-community` or `plan --module IM` to inspect a template or a module. The planner operates offline and starts no services. See the [architecture](docs/current/architecture/modules.md), [role and operation catalog](docs/current/architecture/module-functions.md), [composition guide](docs/current/architecture/implementation-composition.md) and [implementation evidence](docs/current/architecture/module-index.md).

Use `wrp-trial plan --architecture` to see how the parts fit together and `plan --gaps` to inspect missing scenarios and acceptance criteria. The [`wrp-trial create 42 --quorum-ipv6` example](docs/current/architecture/implementation-composition.md#用一条创作链验证组合) exercises a creation grant, worker reassignment, a leader change and world publication. It runs nine loopback replicas in three domains on one host, with synthetic authorities and in-process admission between domains.

Compare `plan --services` with `plan --applications` to see which replicated applications have native launchers. `plan --workflow region-handoff` traces both participants and their remaining acceptance criteria. Run [`wrp-trial cross --quorum-ipv6`](docs/current/architecture/implementation-composition.md#两个区域交接一个化身) to cancel a crossing, recover a later export after leader loss and activate one avatar in its destination. The two groups run on one host. Use `--quorum-ipv4` for IPv4 loopback.

## Evidence and limits

[Acceptance criteria](docs/current/acceptance.md) distinguish loopback, private multi-host trials and independent networks. [Machine-readable records](specs/validation/) identify the inputs and scope of each observation. Evidence is always scoped to its transport, membership, operator and failure model. A passing local test does not establish public Internet reachability, multi-operator trust, Byzantine tolerance or production security.

The current distribution is an **unsigned controlled technical preview**. Before calling it a production release we still require signed artifacts and SBOMs, upgrade and cold-recovery drills, dynamic membership and revocation, a reviewed end-to-end encryption profile, public IPv6 and relay measurements, and an operational security response process. The release matrix is in [`specs/release/v1-design-plan.json`](specs/release/v1-design-plan.json).

## Contributing

Read [`CONTRIBUTING.md`](CONTRIBUTING.md) and the repository constraints in [`AGENTS.md`](AGENTS.md). Changes that affect a wire profile must update the normative spec, vectors, conformance checks and compatibility notes in the same change. New services must document their authority boundary and prove that the portal can be shut down without losing the user's ability to inspect or recover state.

## License

WRP-authored code and documentation are licensed under [Apache License 2.0](LICENSE). Dependencies retain their own licenses. Release tooling can generate a dependency license inventory and SBOM for each artifact.
