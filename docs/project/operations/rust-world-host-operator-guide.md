# Rust world host alpha operator guide

## What runs

`wrp-world-host` provides one explicitly enrolled authoritative world over QUIC. `wrp-world-client` is a portal-independent client. `wrp-browser-companion` is an optional user-owned browser adapter. Each accepted command commits to the host's SQLite snapshot. This profile has no replication, host election, online enrollment changes, person-account recovery, Internet discovery or high-value asset transfer.

Use operator-private configuration and data directories. Supply TLS certificates in DER and private keys in unencrypted PKCS#8 DER, protected by operating-system file permissions. Each certificate needs the proper TLS role and a DNS SAN matching the configured `server_name`. The alpha test tool creates temporary self-signed identities. It is a test fixture and does not provision real user accounts or long-term keys.

## Configuration

Paths resolve relative to the configuration file. `world` and `actor` use explicit 32-byte arrays. The example below requires replacing `<32 bytes>` with a JSON array of exactly 32 integers between 0 and 255. These placeholders are not executable JSON.

```json
{
  "bind": "[::]:4433",
  "world": "<32 bytes>",
  "database": "world.sqlite",
  "certificate": "host.cert.der",
  "private_key": "host.key.der",
  "peers": [
    { "certificate": "alice.cert.der", "actor": "<32 bytes>" }
  ]
}
```

Client configuration contains an address, a TLS name and the exact host certificate

```json
{
  "bind": "[::]:0",
  "server_address": "[2001:db8::1]:4433",
  "server_name": "world.example",
  "actor": "<32 bytes>",
  "world": "<32 bytes>",
  "certificate": "alice.cert.der",
  "private_key": "alice.key.der",
  "server_certificate": "host.cert.der"
}
```

`2001:db8::1` is a documentation address. Replace it with the actual authorized host. Public IPv6 requires reachable routing and a permitted UDP port. A private IPv4 address may be configured explicitly for authorized local tests. Transport fallback is never automatic and does not relax identity verification.

## Build and run

From the Rust workspace

```powershell
cargo build -p wrp-node --locked
cargo run -p wrp-node --bin wrp-world-host --locked -- C:\WRPData\host.json
```

The host emits one readiness JSON line and advances a logical tick at most once per observed 100 ms interval. Stop with Ctrl+C. Keep the database and WAL together. Backups, disk-exhaustion handling, bounded history compaction and rolling upgrades remain release work.

Prepare a request file with a 16-byte operation key and a `WorldRequest`. The snapshot request shape is `{"operation":"<16 bytes>","request":"Snapshot"}`. Replace the operation placeholder with a 16-integer JSON array before sending.

```powershell
Get-Content -Raw C:\WRPData\request.json | cargo run -p wrp-node --bin wrp-world-client --locked -- C:\WRPData\client.json
```

For `Submit`, the inner intent operation must equal the outer operation, its actor must match enrollment, and expected revision must match the currently committed revision. Submit fields follow `wrp_world::Intent`. On a timeout or `Unavailable`, retain the original bytes and operation key. Query `Lookup` for that actor and key. The client never automatically generates another business key or silently resubmits a different action.

## Evidence and remaining boundary

The local CLI integration test runs both executables from a directory outside the repository, kills the host process, reopens its SQLite state and recovers the same operation. The three-device report（本地 `artifacts/rust-quic-three-host-20261221/verification.json`） records real Windows and ARM64 clients against the x86_64 host over private IPv4 QUIC. IPv6 is tested through real local UDP sockets. There is no public IPv6, independent-operator or replica-consensus acceptance claim.

## Optional browser companion

The client configuration must include `actor` matching the host enrollment. Build the node binaries and launch the companion with the exact permitted Web origin.

```powershell
cargo build -p wrp-node --bins --locked
cargo run -p wrp-node --bin wrp-browser-companion --locked -- C:\WRPData\client.json http://127.0.0.1:4180
```

The process prints its numeric loopback address and one short-lived capability. Treat that output as a secret. Do not redirect it into logs, screenshots, issue reports or telemetry. Open the Helios route in your chosen compatible portal, expand the Rust client connection form and enter the loopback URL and capability. The browser can submit only actions for the actor and world selected in the local configuration. It cannot change the remote destination. Global connectivity is provided by the companion's QUIC connection, with the configured host's reachable address. The loopback browser hop does not establish public Internet reachability.

The capability expires after 30 minutes. Restart the companion to obtain another capability and reconnect explicitly. Original pending operations are saved in the current tab's sessionStorage with world and actor bindings. Reloading requires capability re-entry. Resolve an unknown outcome through the original-key controls before creating another mutation. Closing the tab can remove this recovery record. This is not an account recovery or credential backup system.

## Alpha operation budget

The host stops accepting new operations at 4096 accepted commands. The 64-player bound is a reference configuration limit and has no public-network load-test claim. Schema 3 persists idle ticks in its clock column without rewriting the application snapshot BLOB. It still fully validates retained history during reads and ticks. Sustained operation, incremental history, pruning, replicated authority and production capacity remain release blockers. Social persistence is a separate operator-local library and is not exposed by this world host or browser companion.


## Explicit world database upgrade

New world databases use schema 3, described in [the clock storage contract](../runtime/rust-world-clock-storage-design.md). Normal startup rejects earlier versions without changing their history. A schema 2 postcard database can be upgraded explicitly, after making a consistent backup and stopping all old writers.

```powershell
cargo run -p wrp-world-store --bin wrp-world-local --locked -- C:\WRPData\world.sqlite migrate-schema-2
```

The migration checks the complete existing history and schema, retains the postcard BLOB byte-for-byte, and commits both version fields in one SQLite transaction. Failed migration rolls back. Missing files are not created. Schema 1 and unknown versions remain unsupported. There is no in-place downgrade. Restart only current software against the upgraded database. Clock separation does not remove the 4096-operation limit or provide bounded replay, replication or continuous-operation acceptance.


## Explicit execution-time action admission

An optional alpha request named `Admit` executes a command against the state held by the host's immediate SQLite transaction. It derives actor from TLS enrollment. The complete input shape is `{"operation":[16 bytes],"request":{"Admit":{"operation":[same 16 bytes],"command":{"Move":{"x":1,"z":0}}}}}`. Replace the bracketed byte descriptions with actual integer arrays. Retain the exact key and command after an unknown result. Repeating the same command under the same actor/key returns its original decision. Changing a recorded command under the same key returns Conflict.

Different players can choose this interface for movement without a stale global revision. Scarce-resource checks still occur at execution time and yield one winner. A single actor remains limited to one movement per logical tick. `Submit` keeps its original explicit revision checks. Clients must choose which semantics they need. Existing browser pending records still use Submit. Do not silently translate a pending Submit into Admit. See [the admission contract](../runtime/rust-world-action-admission-design.md) for the exact scope. This profile still has no replica consensus or durable rejection certificate.
