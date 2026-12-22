# Rust social persistence alpha

## Ownership and scope

Each operator can host a local social journal. WRP-Platform remains an optional client. The host authenticates the actor before calling this library and supplies device authorization. This adapter provides local durable consent, membership and opaque-envelope decisions. It provides no federation, replicated authority, delivery receipts, stable identity recovery or end-to-end encryption.

## Journal contract

Use an independent SQLite database with an application ID and schema version. Initialize only an empty database. Schema 2 requires the exact decisions and service_domain table layouts. The optional service_domain row contains a singleton 32-byte domain binding. A network host may bind only a fresh empty journal, or reopen its exact existing domain. Histories without a domain binding cannot be relabelled. Unknown and earlier schema versions are preserved and rejected. This social journal has no schema 1 migration tool. Each accepted operation appends its original intent and computed decision in the same WAL/FULL transaction. Read and write transactions replay bounded history and validate contiguous revisions, command semantics, decision equality and actor-scoped deduplication. Two processes serialize through an immediate SQLite write transaction. No cached state survives a failed transaction. A storage error can leave a commit outcome unknown to a caller, which must query or retry the original intent.

Validate SQLite storage types, individual byte lengths, aggregate byte lengths and row count before allocating record payloads. JSON is a versioned local journal format. It is not a frozen WRP network encoding. Reject unknown JSON fields and semantic corruption. Preserve foreign or future databases. This validation cannot detect a complete, internally consistent historical replacement or rollback without an external trusted checkpoint.

## Membership history

Room membership records the message cursor at admission. A current member can read only room messages posted after their latest admission. Removing or leaving revokes further reads. Rejoining starts a new history boundary. Previously downloaded content cannot be erased. This policy does not implement group key epochs or MLS. Historical accepted intent retries return their original decision and do not create another message or restore membership.

The existing scan cursor traverses the local global queue and exposes aggregate queue progress. It is an internal reference API and must not be exposed as a privacy-preserving federated inbox contract. The separate mailbox API below avoids these offsets. Retention remains a release gate. An authenticated single-host QUIC adapter now exists, described in [the service design](rust-social-service-design.md). It has no federation, replication or E2EE.

## Limits and acceptance

Retain the model limits of 4096 accepted operations, 1024 messages and 4 MiB of envelope payload. Local JSON records have a 270336-byte bound and aggregate history has a 24 MiB bound. History exhaustion returns Capacity and preserves existing reads and exact retries. This is a bounded alpha, with no automatic pruning, compaction, backup policy or long-running inbox claim.

Tests must cover recovery after commit and actual process exit before commit, original-key retry, conflicting payloads, concurrent writers, failed inserts, malformed or oversized records, history gaps and forged decisions. Permission and history checks must still hold after reopening the journal.

## Private mailbox pagination contract

Add a separate scoped API. A cursor binds actor, mailbox scope, membership generation and a mailbox-relative position. Direct mail includes only messages sent or received by that actor. Room mail starts after the current admission and uses a room-local admission generation. A removed member cannot read. Leaving and rejoining invalidates previous room cursors even if no messages arrived between admissions.

Returned mailbox messages carry only mailbox-relative positions. Neither pages nor returned records reveal the global queue cursor or aggregate revision. Unrelated conversations cannot advance a mailbox cursor. Blocked messages inside the selected mailbox may advance its scan position while their envelopes remain omitted. This is delivery filtering and does not erase content previously obtained by a member. Reject actor, scope, generation and out-of-range cursor mismatches. Byte and examined-record budgets apply to each page. The old global-scan helper remains an explicitly local diagnostic API.

This does not encrypt cursor metadata or authenticate a caller. The service adapter must derive the actor from verified identity and keep one mailbox's cursor out of another account's responses. Federation, receipt signatures and retention require their own protocol versions.
