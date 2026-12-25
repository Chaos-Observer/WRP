# WRP IM moderation contract

`wrp.im.moderation/1.0.0` provides a bounded abuse-report state machine for IM
and community hosts. A report contains the reporter, target, category, a
short summary and an opaque evidence digest. Cleartext messages, attachments
and MLS keys are never copied into the replicated report state.

The reporter can submit a report. A separately authenticated moderator can
acknowledge it and then resolve or dismiss it. Every transition has a revision
precondition and an operation identity, so retries are idempotent and stale
writes cannot alter a report. Terminal reports cannot be reopened.

This contract records operational decisions. It does not determine legal
judgments, global content policy or the retention period for private evidence.
Those remain explicit operator and governance policies.
