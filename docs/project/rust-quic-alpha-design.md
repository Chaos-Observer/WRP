# Rust QUIC transport alpha design

## Scope and authority

Add an independently usable Rust transport adapter built on Quinn and rustls. Each participant binds an explicitly configured IPv6 or IPv4 address. Official portals, a global CA and a shared central account database are absent from transport setup. Transport authentication identifies a peer certificate. Stable person identity and permission to change a world remain separate application responsibilities.

This alpha sends bounded `wrp-protocol` frames. It makes no consensus, discovery, public reachability, world replication or production authorization claim. No remote-write world service is exposed by this change.

## Trust configuration

An operator supplies its certificate chain and private key, explicit trust anchors, and exact SHA-256 leaf-certificate pins for permitted peers. Certificate validation and the pin must both succeed. TLS 1.3 and an explicit alpha ALPN are required. Server names are validated by rustls. No certificate-verification bypass, automatic trust-on-first-use or plaintext fallback is permitted. No 0-RTT application API is offered. Rotation requires an explicit update of the configured anchors and pins.

## Resource and lifecycle rules

The adapter limits simultaneous bidirectional streams per connection, disallows unidirectional streams and datagrams, sets flow-control windows and an idle timeout, and reads at most one MiB per frame. A single absolute request deadline includes opening a stream, writing a request, receiving a response and decoding it. Incoming requests bind `header.sender` to the authenticated transport certificate fingerprint. Responses also bind the original request key and world. The node above this adapter must bound incoming handshakes and connections, allocate peer quotas, enforce freshness and authorize every operation before mutating state.

## Acceptance

Real local UDP/QUIC tests must show IPv6 authenticated request/response, valid frame binding, untrusted peer rejection, trusted-but-unpinned peer rejection, response request/world mismatch rejection and bounded partial-input timeout. These are loopback transport tests. Physical multi-host tests and public IPv6 tests require separate evidence. A later world host must use the same adapter without silently inheriting trust in any transport-authenticated peer as a person or writer.

## Verified alpha increment

`crates/wrp-transport-quic` uses Quinn 0.11.9 with the Rust-1.82-compatible transitive versions in Cargo.lock. Rustls uses its ring provider. That provider has no post-quantum confidentiality claim and its upstream deprecation warning is narrowly acknowledged in the provider factory. There is no certificate-validation bypass. A future provider change requires build and interoperability verification.

Seven executable checks pass, including six real IPv6 loopback connection scenarios and the enrollment-budget check. Windows required binding the exact requested address family through `UdpSocket` and `Endpoint::new`, because Quinn's dual-stack client convenience path returned socket error 10022 for IPv6 loopback. The adapter preserves IPv6 and certificate checks while changing socket construction.

The adapter is consumed by `wrp-node` for one explicitly enrolled authoritative world. That profile is documented in [the world host contract](rust-node-world-alpha-design.md). Its cross-host report is a separate private-network claim.
