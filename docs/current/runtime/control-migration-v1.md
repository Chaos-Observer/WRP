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

## Current implementation boundary

The Rust core reference state machine and its local unit tests are implemented. The Rust protocol crate also implements the bounded signed-receipt envelope, production signing constructor, checkpoint binding and trust-anchor verification. The replication adapter now exposes `authenticated_apply`, which verifies the receipt and maps the only legal next transition before mutating the candidate state. The profile is still a candidate. Durable replicated decisions, authenticated node transport, a second independent wire implementation and public-network migration drills remain open before this profile can be promoted to stable or used as proof of global account mobility.
