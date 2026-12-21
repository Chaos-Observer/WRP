# Browser companion alpha design

## Purpose and authority

A browser cannot directly open a native Quinn UDP socket. The implemented alpha adapter is a user-owned loopback companion that owns its existing QUIC client configuration and private key. The portal communicates with it through a narrowly scoped HTTP API. The companion forwards authenticated WRP frames to the world chosen in its private configuration. It neither owns the world nor becomes a required official service. Third-party clients can use the same documented contract.

No browser or portal receives the TLS private key. A browser-local preview remains a separate explicit mode. Connecting to an actual node changes the projection source and visible authority label. The UI must show the configured world, runtime profile, connectivity and unresolved actions.

## Loopback boundary

The companion binds a numeric IPv4 or IPv6 loopback address and an ephemeral port. It requires one explicitly configured allowed web origin and a random, short-lived bearer capability kept only in the browser's memory. The capability is never placed in a URL, cookie, local storage, report, error message or analytics event. A new companion process generates a fresh capability. It is scoped to the configured node client identity and world and expires after a bounded session.

Every request verifies the Host, exact Origin and bearer capability before accepting a body. CORS accepts only the configured origin, required methods and required headers. Preflight never mutates state. Numeric loopback binding plus Host validation rejects DNS-rebinding names. Missing Origin is rejected by this browser-specific API. Native clients retain direct QUIC access.

Request bodies, concurrency, connection lifetimes and responses are bounded. Health cannot expose private configuration. There is no filesystem API, arbitrary remote URL proxy, shell command, directory listing, creator-code execution or general AI tool endpoint. The operator chooses QUIC destinations through local configuration, so web content cannot redirect the companion toward another network target.

## Intent lifecycle

The portal creates an operation key once per user intent and retains the original serialized intent until a definitive outcome is known. Connection errors, invalid replies and `Unavailable` preserve unknown status. An identical retry uses the same key and intent. `Lookup` returning no record is not a final rejection while another request may be in flight. A conflict or stale revision is presented explicitly. Irreversible actions are never silently rebuilt against a new revision.

World snapshots use validated Rust-compatible types, decimal counter strings and bounded actor collections. A client rejects revision regression, duplicate players, fabricated harvested resources, malformed identifiers and inconsistent material totals. Transport validation belongs to the companion. Payload validation alone cannot prove node authenticity.

## Experience and acceptance

The first browser flow connects, joins, renders an actual shared projection, moves on host ticks, gathers a unique resource, returns and builds with authoritative confirmation. Two independent browser contexts must see the same committed result. A lost acknowledgement must leave a pending intent that can be resolved without duplicating an effect. Local mode remains available when no companion is configured.

Tests must start the real Rust world host, the actual companion process and the Web client. They cover wrong Origin, wrong capability, forbidden Host, body budget, absent authorization, credential expiry, restart, network failure, malicious projections and two-client resource contention. Secrets are suppressed from captured test artifacts. Physical multi-host Web tests and public deployment remain separate gates.

## Implemented alpha and remaining gates

The Rust companion and typed browser adapter are implemented. The real two-context Chrome test completes join, movement, all three resource gathers, return and beacon construction. It deliberately discards the first gather acknowledgement after the host response, reloads the page and resolves the saved original operation through lookup. Both contexts observe the final beacon, three harvested resources, zero materials and equal revisions.

Pending records use `wrp-browser-pending/1` with an explicit world and actor binding around the original request bytes. The browser persists them before sending, refuses another write while unresolved, serializes lookup/retry and retains pending state if clearing storage fails. It rejects snapshots older than a decision already acknowledged in this session. The capability is never included in the persisted record. Closing a tab can remove sessionStorage, so this is not durable multi-device account recovery.

Rust tests cover exact origins, duplicate headers, expiry, bounded admission, absolute connection lifetimes, actual HTTP body budget and slow-body deadlines. Physical multi-host browser tests, public origins, browser compatibility, relay paths, independent operators and external review remain separate gates. `helios-single-host/1` has one authoritative host and static actor enrollment. It stops accepting new operations at 4096 and has no history compaction. Neither this adapter nor the portal supplies replica consensus or stable person accounts.
