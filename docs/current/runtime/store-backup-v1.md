# WRP local store backup and restore

`wrp.storage.backup/1.0.0` adds a bounded offline backup receipt to the local
SQLite journal. `Journal::backup_to` creates a new destination with SQLite
`VACUUM INTO`, records the current logical revision and maintenance anchor, and
hashes the complete output file with SHA-256. If the source anchor changes
during the copy, the destination is deleted and the operation returns a
`Changed` error.

Before promotion, `Journal::verify_backup` checks the file length and digest,
reopens the database under the current schema, replays every decision, and
compares both the revision and anchor. This catches truncation, replacement,
rollback and logical history edits. Verification is read-only and does not
authorize a node or replace a quorum checkpoint.

The backup receipt does not provide remote durability, encryption, key custody,
or cross-version migration by itself. Operators must store it privately, wrap
it in the selected release or domain signature, and use an explicit migration
profile when the schema changes.
