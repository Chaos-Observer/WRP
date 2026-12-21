# Rust world host alpha contract

## Runtime profile

`helios-single-host/1` runs one world scope per operator-local SQLite database. It accepts multiple explicitly enrolled transport peers. Each peer certificate fingerprint maps to one scenario actor. One person may have several separately enrolled certificates mapped to the same actor. This enrollment is an operator configuration reference and does not implement decentralized identity issuance or recovery.

Any operator may run a host with its own world identifier and client configuration. No portal, official account server or global certificate authority participates. The profile has one state authority per world. Replication, consensus, host election and cross-world transfer are separate release gates.

## Application contract

A request is an authenticated QUIC frame whose sender matches the peer certificate and whose world equals the configured world. `submit` contains one Helios intent. Its actor must match enrollment and its operation key must match the frame request. `lookup` queries that actor's operation key. `snapshot` returns the bounded world projection with revision, tick, players, collected resources and beacon. Projection counters use decimal strings so JavaScript never rounds a large integer counter. The JSON alpha contract uses externally tagged enums and strict unknown-field rejection.

Only an enrolled peer may read or submit. Missing enrollment, wrong world, malformed payload, mismatched operation key and actor impersonation return rejection before storage mutation. Scenario rules, optimistic revision and immutable retry apply inside the SQLite writer transaction. A single available resource has one successful gather. An identical retry after timeout or process restart returns its original decision. A different request under that actor and operation key is rejected.

The host controls ticks. No client request advances time. Server process scheduling advances at most one tick per observed 100 ms interval and skips missed timer notifications. A restart resumes the stored logical tick. This profile does not infer elapsed offline time from the wall clock.

## Concurrency and lifecycle

The host uses bounded stream and connection admission. SQLite operations run on a blocking worker behind one local mutex. Authorization is checked before dispatch. This alpha has a static enrollment map. Live revocation and generation-ordered permission changes are unavailable.

A deadline or connection loss can race a committed transaction. It never becomes proof of rejection. Clients retain the original intent and query its actor-scoped operation key. Shutting down the transport does not roll back a previously committed decision. Storage or worker failures return `Unavailable`, which carries an unknown mutation outcome. Clients keep the original intent. The response contains no raw SQL or filesystem detail.

## Acceptance scope

Tests use real IPv6 QUIC sockets, separate authenticated clients, a SQLite journal and the production request handler. They cover shared snapshots, concurrent revision contention, actor/world/key mismatch, restart with original-key recovery and host-owned time. Portal-independent operation is exercised through the Rust library. The `wrp-world-host` and `wrp-world-client` executables additionally run as separate processes. Their integration test kills the host and verifies original-key recovery after restart. Physical-host evidence is recorded separately in the current acceptance report. Public networks, authorization rotation and replicated authority remain unverified.
