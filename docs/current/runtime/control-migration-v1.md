# WRP account control migration v1

`wrp.identity.control-migration/1.0.0` defines a transport-neutral bilateral handoff for one stable `AccountId`. The identity and long-lived asset references remain the same while the authoritative control domain changes.

## State machine

The source domain records `Locked`. The target domain verifies the contract and records `Accepted`. The source then consumes the target receipt as remote evidence and records `Relinquished` against its own local `Locked` record. The target consumes that source receipt and records `Active` against its own local `Accepted` record. The source can record `Cancelled` only before relinquishing.

This local predecessor rule is important. A receipt produced by the other domain is evidence for the next transition, and it never becomes a local state implicitly. It prevents a node from manufacturing a phase by replaying a peer's receipt into the wrong ledger.

## Contract binding

Every transition is bound to the migration operation, `AccountId`, source and target `DomainId`, monotonic generation, controller set, source checkpoint digest and terms digest. A node rejects zero identifiers, equal source and target domains, an invalid generation, empty controllers and empty checkpoint or terms digests. A live migration with an equal or older generation fences a new migration for the same account.

Commands are idempotent by exact command identity. Retrying the same command returns the original receipt and does not advance the local revision. Reusing an operation ID with a changed contract or phase is a conflict. A rejected command leaves the ledger unchanged. `validate()` rebuilds the history and checks the durable state against every receipt.

## Security boundary

The core state machine does not verify network signatures, Merkle inclusion proofs or quorum certificates. A node adapter must authenticate the peer receipt, validate its source checkpoint and policy, and persist the local command and resulting receipt atomically. The adapter must also fence the old control epoch before exposing the target as active. A portal or directory may discover domains but cannot create a migration decision.

## Recovery and failure handling

A source can cancel a locked migration during the pre-relinquish window. Once a source has relinquished, cancellation is rejected and recovery must use the retained source receipt and target acceptance history. If a target never activates, neither side may infer success from a timeout. Operators should restore from the last verified checkpoint and replay the bilateral receipts. Retired or closed accounts remain subject to the account-control domain's tombstone and retention policy.

Machine-readable examples and rejection cases are in [control-migration-v1-vectors.json](../../../specs/identity/control-migration-v1-vectors.json) and [control-migration-v1-negative-vectors.json](../../../specs/identity/control-migration-v1-negative-vectors.json).

## Signed receipt profile

`wrp.identity.control-migration.receipt/1.0.0` wraps a local receipt with an Ed25519 signature, the attesting domain, the node-enrolled public key and the node checkpoint digest. The signature covers a canonical CBOR array. Controller identities are sorted by their protocol order before encoding, so JSON formatting or property order cannot change the signed message.

A receiving adapter must compare the signer, public key and checkpoint with its local trust anchor before it passes the receipt to `ControlMigration::apply`. The envelope rejects phase-domain mismatches, empty controller sets, malformed signatures and unknown JSON properties. The proof is bounded and transport-neutral. It does not replace quorum certificates, membership revocation, checkpoint inclusion proofs or a durable target activation.

Machine-readable signed-receipt cases are in [control-migration-receipt-v1-vectors.json](../../../specs/identity/control-migration-receipt-v1-vectors.json) and [control-migration-receipt-v1-negative-vectors.json](../../../specs/identity/control-migration-receipt-v1-negative-vectors.json).

## Host admission and recovery

The [replication host](../../../crates/wrp-replication/src/control_migration/host.rs) accepts locally authorized lock and cancellation requests. A remote request supplies bounded signed JSON only. A trusted operator supplies the independently approved checkpoint, enrolled signer and complete allowed contract. The two checkpoints have distinct meanings. The contract binds prior account state and the envelope binds the attesting domain's migration journal.

A host signs the current phase only after `ReadIndex` and a read from that same Raft handle's applied SQLite state. Its commitment is SHA-256 over the profile-bound application checkpoint bytes. It never signs the historical receipt returned by replay. A follower, a member without quorum or a host configured for another domain cannot issue a current receipt. A write timeout has an unknown outcome. Re-read the same migration operation before retrying an identical command.

The host accepts up to 32 controllers to stay within the 8 KiB JSON envelope even with large byte values. Repeated controller IDs are invalid. Controllers are sorted before CBOR encoding. Generation and revision are unsigned canonical decimal strings in JSON. The shared [wire examples](../../../specs/identity/control-migration-receipt-v1-vectors.json) cover every exported phase, including integers above the JavaScript safe range, with independent [Python verification](../../../tools/control_receipt_wire.py) and [Rust verification](../../../crates/wrp-protocol/src/control_migration_proof.rs).

### Cancellation and replica upgrades

A verified source `Cancelled` can arrive before or after a target has accepted. The target records a local `Released` tombstone under the original operation. A delayed lock cannot recreate a pending acceptance. A retry of a previously accepted command can return the original historical receipt but cannot make it publishable. The tombstone cannot overwrite an active target. A fresh migration uses a new operation. Local recovery adds no new phase to the signed v1 profile.

The replica RPC profile is `wrp-control-migration-raft-quic-alpha/2`. Upgrade all enrolled replicas of this application together before accepting the new command. A v1 replica cannot replay a release. Retain the pre-upgrade checkpoint and do not roll back a live journal to a reader that cannot interpret its entries. Only the canonical empty state may precede domain initialization.

## Verification boundary

[Two three-voter groups](../../../crates/wrp-replication/tests/control_migration.rs) use real QUIC on IPv6 loopback, independent keys and six SQLite stores. Tests transfer signed JSON through the host API, replay and cancel operations, check loss of quorum, restore fresh snapshots and reopen every database. Inter-domain delivery here is an in-process test call. Account recovery and controller epoch fencing are separate from the migration ledger. End-to-end cross-operator delivery, secure key custody, membership changes and atomic enforcement against account writes remain open. No portal owns a key or authorizes a transition.
