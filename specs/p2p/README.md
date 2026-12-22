# Signed peer advertisement profile

Profile identifier is `wrp-peer-advertisement/1`. The Rust implementation uses `minicbor` for deterministic CBOR encoding and `ring` for Ed25519 verification. A separate Node.js standard-library test independently reconstructs the CBOR bytes and verifies the signature.

## Signing bytes

The signed message is a definite-length CBOR array containing exactly eight elements in this order.

| Position | Type | Meaning |
| --- | --- | --- |
| 0 | text string | `wrp-peer-advertisement/1` |
| 1 | byte string, 32 bytes | node identifier |
| 2 | array of two unsigned integers | protocol major and minor |
| 3 | array | endpoints, each an array of transport code and URI text |
| 4 | array of byte strings | advertised world identifiers, each 32 bytes |
| 5 | unsigned integer | expiry in Unix seconds |
| 6 | unsigned integer | monotonically increasing announcement sequence |
| 7 | byte string, 32 bytes | Ed25519 public key |

The signature itself is excluded from the signing message. Integers and length headers use their shortest representation. Arrays and strings use definite lengths. Maps, floats, tags and indefinite-length items do not occur in this schema. Endpoint and world order are part of the signed message.

Transport codes are `0` for IPv6 QUIC, `1` for IPv4 QUIC, `2` for WebTransport and `3` for local IPC. The transport code numbers are frozen independently of Rust enum layout.

The node identifier is the SHA-256 digest of the 32 public-key bytes. This is an announcement identity and is separate from the certificate identifier used by existing alpha transport enrollment. An integration must explicitly bind the advertised endpoint and announcement identity to the relevant transport enrollment before granting application access.

## Verification and cache rules

An announcement must pass shape, supported-major, endpoint-count, world-count, TTL, key-binding and Ed25519 checks before cache insertion. The cache rejects lower sequence numbers. An identical object at the same sequence is a duplicate. A changed object at the same sequence is a conflict. A higher sequence replaces the object.

New node entries are rejected once the 4,096-entry cache budget is reached. This budget is a local resource limit. It provides no Sybil resistance. Discovery implementations need their own explicit enrollment, quotas and connection policies.

Expired announcements cannot supply a preferred endpoint. Valid IPv6 QUIC endpoints have priority over other candidates. QUIC endpoint checks require a literal address in the declared address family, the `quic` scheme, a valid nonzero port, and an address that is neither unspecified nor multicast. This validation does not establish public reachability. Loopback, private, link-local and documentation addresses remain useful in explicitly local test profiles and must not be relabeled as global evidence.

The Rust cache now exposes a bounded local checkpoint format. `AdvertisementStore::encode_checkpoint` persists every signed announcement, including expired entries, and `decode_checkpoint` verifies the key binding, signature, node-key index, duplicate identities, size budget and canonical bytes before restoring sequence high-water marks. Expired entries remain stored to reject old replays, while they remain unavailable to route selection. Production integration still must decide how revocation is distributed and bind advertisement identities to transport enrollment. Receiving a valid signed object grants no voting, world-control, account or asset authority.

## Public vector and reproducibility

The [public vector](peer-advertisement-v1-vector.json) uses a published deterministic test identity. It must never be deployed as an operator identity. Its IPv6 documentation address is intentionally non-routable.

```powershell
cargo +1.89.0 run -p wrp-protocol --example peer_advertisement_vector --locked
cargo +1.89.0 test -p wrp-protocol --locked
node conformance/node/check_peer_advertisement_v1.mjs
```

This profile freezes announcement signing bytes only. The existing JSON frame transport and other planned v1 signed records require their own explicit encoding and interoperability profiles.
