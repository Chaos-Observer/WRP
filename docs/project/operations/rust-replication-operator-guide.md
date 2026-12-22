# Replicated world alpha operator guide

## Runtime and trust

`wrp-world-replica` runs one OpenRaft 0.10.2 voter and one separate world-client listener. Each voter owns a separate SQLite WAL/FULL database. This is crash-fault consensus among enrolled trusted operators. Three voters require two available members to confirm writes and read-index queries. It does not tolerate malicious voters or admit arbitrary public peers. The portal has no role in the authority group.

Build with Rust 1.89 or newer using `cargo build -p wrp-node --bins --locked`. Configuration, certificates and PKCS#8 DER private keys must be protected by the operating system. Do not copy one member's private key or live database to another voter. The alpha accepts static enrollment. Rotation and member replacement require a future verified workflow.

## Configuration

Each member receives JSON with these fields.

| Field | Meaning |
| --- | --- |
| `member` | Nonzero enrolled logical member id |
| `world` | 32-byte world id array, also the replica cluster scope |
| `replica_bind` | Local UDP socket, for example `[::]:7441` |
| `client_bind` | Distinct local UDP socket, for example `[::]:7442` |
| `database` | Exclusive local replica SQLite path |
| `certificate`, `private_key` | This member's DER identity paths |
| `members` | 3–64 entries with id, certificate path, advertised address and TLS server name |
| `clients` | 1–64 entries binding certificate path to 32-byte actor id |

Paths resolve beside the configuration file. Use reachable public IPv6 addresses in `members[].address` where available. An IPv6 literal includes brackets and a port. Wildcard, multicast and zero-port advertised addresses are rejected. Private IPv4 and IPv6 loopback may be used for explicitly labelled experiments. Binding a global address does not establish firewall reachability, discovery, NAT traversal or independent-operator acceptance.

Every member needs the same voter and user trust policy. The process verifies its certificate against its enrolled member id, rejects duplicate identities and addresses, and requires user and voter certificate sets to be disjoint. It checks trust configuration before opening the database. The current alpha durably binds the entire static authorization enrollment and carries its digest on replica RPCs. Implicit certificate, member or actor-map changes are rejected on restart. Dynamic revocation and authorized policy-generation changes are not implemented.

## First start and restart

Start the higher-numbered members with `wrp-world-replica CONFIG.json`. On the lowest enrolled member, run `wrp-world-replica CONFIG.json --initialize` once. An existing initialized group rejects reinitialization. Listener readiness only reports bound sockets. A successful Snapshot through the world client demonstrates current read availability.

Ordinary restarts omit `--initialize` on every member and retain their databases. An old logical member id must never be reintroduced with an empty database into an existing group. The alpha has no safe replacement command. If a database is lost, stop the affected member and preserve surviving evidence for a future supported recovery procedure.

The database permanently binds world and member on first use. An older nonempty unbound replica database is rejected. Existing `wrp-world-host` databases use a different format and are retained and rejected. There is no implicit single-host migration.

## Independent client

Use the existing `wrp-world-client CONFIG.json` and its bounded stdin contract, or the browser companion with an explicit server address. Its server certificate must identify the selected member and `server_address` must target that member's **client** listener. The replica listener does not accept user commands. User certificates grant no voting access.

The alpha requires selecting a leader endpoint. It returns `Unavailable` on followers and when a quorum cannot be confirmed. Snapshot and Lookup run a fresh quorum read-index barrier. It never presents a follower projection as authoritative. There is no automatic redirect or mutation retry. A user-triggered lookup or retry waits for any active background Snapshot before it runs. The browser checks each outcome and keeps the original pending bytes until it receives a definitive decision. For an unknown write outcome, keep the original actor, world, operation and payload, choose another enrolled endpoint, and query or retry exactly that operation. Accepted keys survive leader replacement and retained-database restarts. Rejected attempts do not yet have permanent lookup receipts.

Only the operator clock task proposes ticks, and only a leader can commit them. Clients cannot submit TickTo. Pauses do not jump logical time to a wall-clock estimate. Clock progress remains subject to quorum and disk availability.

## Limits and stop behavior

The world has 64 players and 4096 accepted operations. This is a bounded correctness workload. Every replicated tick currently encodes and validates the whole bounded projection. Snapshot RPCs are whole-message JSON capped at 16 MiB, stored metadata at 8 MiB, and appends at 64 entries. There is no snapshot resumable transfer. Each RPC currently establishes its own QUIC connection. No throughput or WAN performance target has passed acceptance.

Use Ctrl+C for orderly shutdown. Forced process exit is exercised by the integration tests, with SQLite recovery on restart. Backup consistency, disk exhaustion, in-flight upgrade, permanent rejected receipts, policy version binding, automated leader discovery and public-network operation remain release gates. Do not distribute this service as a completed public WRP v1.

## Verification

Run `cargo test -p wrp-replication --locked` for upstream storage/application suites, snapshots, recovery, authenticated negative requests and network catch-up. Run `cargo test -p wrp-node --test replica_cli --locked` for three independent host processes and a native client. The latter checks competing conditional writes, actor/key binding, leader termination, minority refusal, full restart and original-key lookup without a portal. Both run on one machine. Physical-host and public-network reports must identify their transport and failure domains separately.

## Browser companion and service profile

`wrp-browser-companion CONFIG.json ORIGIN` runs beside the user's configured world-service endpoint. For a replica, its client config targets that replica's **client listener**. The companion performs an authenticated `Describe` over QUIC before reporting a session. It verifies the configured world and simulation, then identifies `helios-raft-host/1` and its trusted crash-fault and quorum-read policy. The description does not prove quorum availability. Later Snapshot and Lookup can still return Unavailable until the endpoint has leadership and a fresh quorum read. The companion does not redirect or fail over. Users can configure and select a companion for another enrolled member, while keeping the same user certificate, world and original pending operation bytes. Select another enrolled replica through another explicitly configured companion. The browser must preserve any unresolved operation byte-for-byte across a switch.

## 静态登记兼容性边界

复制 RPC 当前使用 `wrp-raft-quic-alpha/2`，请求和响应绑定应用、voter 证书及用户主体映射的策略摘要。数据库在 Raft 启动前固定同一摘要，重启时隐式换证、增减登记或更改主体映射会被拒绝。地址变化只调整路径，不能改变权限。原 `/1` 复制进程与本版不互通。

已有实验历史但缺少 policy 绑定的数据库会保留并拒绝启动，当前没有迁移器。不要删除旧库后在已组成的集群里复用同一 member 编号。已有历史的升级、换成员和丢库恢复仍需后续显式方案。完整契约见[静态复制授权配置绑定](../runtime/rust-replication-enrollment.md)。

## Explicit world replica routing increment

See [checked world-client routing](../runtime/rust-world-client-routing.md) for the optional pinned replica list, actor and policy checks, read-only quorum probes, and original-key recovery. Social services reject this world-only option. It supplies no account recovery, social replication or public-network acceptance. A business request is sent once per call, including when its acknowledgement is lost.
