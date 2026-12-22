# World service description and browser trust boundary

## Scope

Add a bounded, authenticated Describe request to the alpha world contract. It reports the listener's configured runtime profile, world id, simulation profile, consistency model and existing workload bounds. The response is bound by the established QUIC frame to the selected certificate, world and request. Description is an operator claim from that endpoint, with no proof of actual quorum health or public reachability.

Both single-authority and replicated world services implement it. A follower may answer Description because it reads static service configuration. Snapshot and Lookup keep their existing authority checks, including fresh quorum read-index on the replicated service. Describe cannot initialize membership, read another actor's history, authorize mutations or advance time.

## Browser behavior

The companion queries Describe over its configured authenticated connection when GET /session is requested. It validates world, simulation and recognized service profile before reporting a session. Unreachable, malformed or unsupported endpoints produce a gateway failure. There is no hardcoded single-host fallback. The capability remains browser-memory-only and is never sent to the remote world service.

The portal validates the declared profile and shows single-authority or trusted CFT language accordingly. A successful Description only allows connecting the client. It never changes state-unavailable into confirmed. Unknown mutation outcomes retain their exact original bytes. Selecting another companion for the same actor/world may restore the pending record. Automatic endpoint discovery and redirection remain separate work.

## Acceptance

Check native Describe on both service profiles and on a follower. Assert wrong-world/kind rejection, no state mutation, member id bound to the selected replica, and explicit statement that Description does not attest quorum health. Exercise the real companion against a replica and single-host endpoint. The browser schema rejects unsupported profiles, and connected UI shows the correct authority language. Existing production browser loops, capability/origin protection and original-key recovery must continue to pass.
