# Rust world replication candidate

## Scope and trust

Use OpenRaft 0.10.2 for ordered crash-fault consensus among explicitly enrolled voters. A three-voter group needs two durable copies for progress. A minority cannot confirm writes. Raft does not tolerate malicious voters and does not grant arbitrary public nodes voting rights. Independent worlds choose their own member groups. The portal has no authority role.

The initial adapter is a separate Rust crate. Existing single-host services retain their declared profile. Adding this crate does not change the existing single-host listeners. The replica-only QUIC adapter binds the explicit profile, cluster, member certificate, destination, request and candidate identity before dispatch. User actor authorization belongs to a separate service listener before proposing a request.

## Deterministic execution

Replicate authenticated submit/admit commands and leader-owned absolute logical ticks. Followers never derive business time from their wall clocks. Apply every committed record in order, including deterministic rejections and membership changes. Original actor/operation keys remain in the world snapshot so identical retries after failover retain the original decision. Distinct accepted Raft indices and world business revisions are recorded separately.

## Durable boundary

Persist votes, contiguous logs, applied index, applied membership and complete bounded world state using SQLite WAL/FULL. Blocking storage work runs outside async runtime workers. Respond after durable application. Snapshot build and installation select metadata and contents in one transaction. Validate metadata agreement and semantic world replay before installation. Reject rollback, gaps, invalid envelopes and unknown schema. Snapshot bytes are version-bound local JSON and postcard, pending interoperable profile design.

The first adapter retains the existing 4096-business-operation bound, 64-player bound and 8 MiB metadata record budget. Log retention has an explicit 65536-record and 64 MiB budget. Exhaustion stops progress and is visible as storage failure. This is not long-running production retention.

## Acceptance work

Run the upstream OpenRaft storage suite on this adapter. Add complete-state batch and restart tests, malformed/truncated snapshot rejection and atomic publication failure injection. The replica QUIC adapter is implemented. Validate it and the separate user service through three independent process groups through leader loss, minority isolation, majority election, old-leader return, dropped responses and restart. Physical-host evidence and public-network evidence remain separate. Read APIs need a successful quorum read barrier before authoritative snapshots. Follower-local projections must be explicitly labelled stale-capable.

The upstream storage and application suites, local network catch-up and three-process failover tests are implemented. Public distributed release remains blocked until physical-host and public-network failover, membership admission, backup/upgrade drills and independent-operator evidence gates pass. Passing local tests alone does not satisfy these gates.

## Runnable service contract

The candidate `helios-raft-host/1` service uses the world id bytes as its cluster id, with one statically enrolled voter group per world. Replica and user traffic have distinct listeners and disjoint certificate enrollments. Each process owns its own SQLite database durably bound to world/member. The local certificate must match that member's enrollment. Runtime configuration is operator-private. No portal is involved in bootstrap, commands, read barriers or recovery.

Bootstrap is an explicit local CLI action on the lowest enrolled member and is rejected on initialized history. Normal restarts never initialize a new group. Loss of a member database requires a future explicit replacement workflow. Reusing the old id with an empty database is unsupported, even if its certificate is retained. Operator enrollment files are a static trust policy and must agree before initialization. Dynamic governance and policy generation binding remain release gates.

The authenticated user listener consumes the existing bounded `WorldRequest` contract. Actor and operation binding, world and kind validation precede Raft admission. Submit and Admit await committed application. Snapshot and Lookup require a fresh quorum read-index barrier and applied progress before reading the local projection. Followers and a minority return Unavailable, with no stale authoritative fallback or automatic mutation retry. Clients retain the exact operation key and payload and may select another enrolled endpoint. Only accepted operations have durable lookup in this alpha. A business rejection is definitive for that attempt, with no permanent rejection receipt.

Only the current leader's host loop proposes absolute logical ticks. Tick proposals are serialized and based on its applied tick, with no catch-up to elapsed wall time after pauses. All request and tick work has deadlines and bounded admission. Timeout after proposal means unknown outcome. Stopping closes both listeners and shuts down Raft. Unexpected replica-listener completion is a host error.

Acceptance must use three independent host processes and an independent native client over IPv6 QUIC. Verify actor and operation rejection, identical-key lookup, leader termination, majority continuation, rejected minority reads/writes, all-process restart on retained databases and convergence. This process test remains single-machine evidence. Physical hosts, public IPv6, independent operators, dynamic membership, upgrade and disk-exhaustion drills remain separate gates.

See [the operator guide](../operations/rust-replication-operator-guide.md) for startup, explicit initialization, client endpoint selection and restart constraints.

## Browser service description

The existing `wrp-browser-companion/1` session calls the authenticated world endpoint with the additive `Describe` request. It verifies world id, simulation profile, workload caps and an exact known profile before exposing a session. Replica descriptions identify the member and state that reads require quorum index. The response is a configured claim and is not a quorum health certificate. It is intentionally part of the existing user-request schema so the owner-operated browser companion can connect to either profile. The portal now understands both single-host and trusted CFT profile names, retains unknown operation state, and explains the authority policy. Both profiles use the same ordinary world request and response schema.

## Pending-operation interaction

The browser companion retains the original write before sending. Explicit recovery actions cannot be dropped when a background projection read owns the request lock. A lookup or exact-byte retry is queued and run first after the current request completes. Network failure retains the record. Missing lookup remains uncertain. Acceptance tests exercise a pending click while a background read is outstanding and two real browser clients in both single-host and replicated modes. The operator must choose another separately enrolled endpoint if the companion is bound to a non-leader, since discovery and redirection are still absent.

## 静态登记兼容性边界

复制 RPC 当前使用 `wrp-raft-quic-alpha/2`，请求和响应绑定应用、voter 证书及用户主体映射的策略摘要。数据库在 Raft 启动前固定同一摘要，重启时隐式换证、增减登记或更改主体映射会被拒绝。地址变化只调整路径，不能改变权限。原 `/1` 复制进程与本版不互通。

已有实验历史但缺少 policy 绑定的数据库会保留并拒绝启动，当前没有迁移器。不要删除旧库后在已组成的集群里复用同一 member 编号。已有历史的升级、换成员和丢库恢复仍需后续显式方案。完整契约见[静态复制授权配置绑定](rust-replication-enrollment.md)。
