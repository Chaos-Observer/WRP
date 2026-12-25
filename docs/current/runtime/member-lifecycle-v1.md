# WRP governed member lifecycle

`wrp.replication.member-lifecycle/1.0.0` supplies a small lifecycle ledger for
replica or service members. A proposal is followed by distinct governor
approvals and an activation. Activation advances the domain epoch and records a
reason, timestamp and audit sequence.

The transition table is explicit. Active members can be suspended, revoked or
retired. Suspended members can be reinstated, revoked or retired. Revoked
members can only be retired. Retired members are terminal. A member is accepted
for a current operation only when its status is active and its enrollment epoch
is no newer than the current epoch.

The core does not verify a network signature or replace a quorum certificate.
The node must authenticate each governor approval and persist the resulting
decision. This separation keeps the state machine deterministic while making
old-member messages fail closed after an epoch change.
