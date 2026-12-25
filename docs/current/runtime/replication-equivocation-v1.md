# WRP replication equivocation evidence

`wrp.replication.equivocation/1.0.0` defines a portable evidence record for a
replica that signs two different state roots at the same domain, member, term,
log index and configuration. Both Ed25519 signatures and every boundary field
are verified before evidence is accepted.

`EvidenceStore` retains up to 1,024 evidence records, derives a stable evidence
ID, makes retries idempotent, and locally quarantines the implicated member.
Quarantine is deliberately local. The record is not a membership change, does
not elect a replacement, and does not authorize an operator to rewrite history.
Those decisions belong to the governed membership and arbitration profiles.

The profile therefore closes an important safety gap while keeping the fault
model honest. Existing OpenRaft replication remains crash-fault tolerant. A
production deployment must transport evidence to independent operators,
retain it under the domain's evidence policy, and apply a reviewed governance
decision before changing the voter set.
