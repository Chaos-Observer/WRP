# WRP protocol alpha status

## Implemented executable boundary

`crates/wrp-protocol` contains a transport-independent boundary for the first Rust runtime slice.

- `ProtocolVersion` keeps major compatibility explicit. Peers with different major versions are rejected.
- `PeerAdvertisement` bounds endpoint count, expiry and endpoint text. `QuicIpv6` is an advertised transport capability, not evidence that a socket is reachable from the public Internet.
- `FrameHeader` carries the protocol version, message kind, request operation key, sender node, world scope, hop count and TTL.
- `Frame` rejects oversized payloads, excessive hops, unsupported major versions and encoded frames over one MiB.
- `IntentPayload` bounds the JSON representation of a state-changing intent.
- `payload_digest` gives higher layers a deterministic SHA-256 digest of the payload bytes.

The executable tests cover frame bounds, strict unknown-field rejection, JSON round trips, version rejection, hop exhaustion, advertisement expiry and bounds, intent payload encoding, and symmetric capability intersection. They do not prove identity, authorization, encryption, replay defense, QUIC behavior, NAT traversal, consensus or checkpoint finality.

## Required next protocol work

1. Freeze a canonical CBOR profile with golden byte vectors and an explicit JSON diagnostic profile.
2. Add a signed handshake transcript that binds node identity, world scope, capabilities and freshness. Use an audited library and keep key storage outside this crate.
3. Define request, decision, event-batch and checkpoint payload schemas with independent rejection vectors.
4. Specify replay windows, per-peer quotas, stream separation and close reasons for QUIC and WebTransport adapters.
5. Add at least two independent implementations before calling the wire protocol interoperable.

The current crate is a useful seam for those adapters. It must not be described as a secure network protocol until those gates pass.
