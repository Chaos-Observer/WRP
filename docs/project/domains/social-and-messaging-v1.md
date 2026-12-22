# Social and messaging first-release design

## Product contract

WRP social functions belong to independent node operators and user devices. The official portal provides one discoverable client. No central WRP account service is authoritative. A user selects identity providers or recovery guardians, can export credentials and public data, and can switch client or operator without receiving a different global account identifier.

Stable identity references identify a subject. Device keys identify current devices and may rotate independently. Profile information, follow edges, community membership, moderation records and message delivery state have explicit hosting and visibility policies. A world operator cannot silently read private conversations or claim authority over relationships hosted elsewhere.

## First-release feature set

| Area | First-release behavior | Authority and privacy rule |
| --- | --- | --- |
| Profile | Display name, biography, avatar reference, links, visibility controls, version history | User-selected profile home; public cache only for fields explicitly marked public |
| Social graph | Follow, unfollow, block, mute, list export and selective visibility | User's social home records the user's outgoing edges. Communities own their membership decisions |
| Community | Public/private discovery, join request, invitation, roles, room list, moderation events and operator identity | Community policy defines roles. Every membership or role change is an ordered, signed event at its authority scope |
| Direct message | One-to-one encrypted conversation, device fan-out, unread cursor, delivery receipts, local search | Message service stores opaque envelopes and limited delivery metadata. Sender and receiver clients own plaintext |
| Group message | Group creation, invite, accept, removal, device add/remove, epoch transition and recovery | Integrate a reviewed MLS implementation following RFC 9420. A group epoch transition is explicit and cannot be silently skipped by a device |
| Presence | Optional online, world, region and activity visibility with independent controls | Short-lived and privacy-reduced. No durable proof of presence unless a user opts into an event |
| Safety | Block, mute, report, community moderation, account/session revocation and appeal references | Blocking is enforced by the receiving client and delivery policy. Reports disclose only the material selected by the reporter |
| Notifications | User-selected source, urgency and batching preferences | Local aggregation where possible. Push relays receive opaque wake tokens and necessary routing metadata |

## Message protocol boundary

The message application protocol treats a message as a signed envelope containing protocol version, sender identity reference, sender device generation, conversation reference, unique message identifier, ordering or MLS epoch information, ciphertext bytes, attachment content references, and expiry policy. The transport relay can queue, retry, duplicate, reorder, or drop envelopes. It cannot choose conversation state. Devices verify identity binding, signature, epoch and replay status before display.

Plaintext attachment keys are carried inside the encrypted message. Large encrypted content is content-addressed and fetched from one or more independent stores. A hash proves retrieved bytes match a reference. It does not prove a remote store will retain them or reveal nothing about access patterns.

Delivery state distinguishes `queued`, `sent-to-relay`, `delivered-to-device`, `read-by-device`, `rejected`, and `unknown`. A timeout never becomes a false delivery claim. The same operation key is reused for retry. Message ordering is per conversation or MLS epoch, not a network-wide clock.

WRP must not invent cryptographic primitives or claim E2EE until a mature, audited protocol library is integrated, dependencies are pinned, interoperability vectors pass, and multi-device key rotation and recovery have been exercised. WebCrypto support alone is not a group messaging protocol. Browser local storage is not an acceptable long-term secret store. Device key backup requires a separately designed end-to-end encrypted recovery path.

## Social data and federation

Federation exchanges signed events and bounded snapshots with explicit source identity, authority scope, sequence, schema version, content hashes and retention rules. A destination may present imported public profile and community information while showing source and freshness. It must not synthesize ownership, membership or message receipts from an unverified feed.

Relationship settings travel with the user's stable subject reference where a compatible profile permits. Blocks are exported privately and evaluated locally before rendering or delivery. Importing a follow graph requires user confirmation and must not auto-follow or message the imported accounts.

## Abuse resistance and operations

Public discovery and messaging require per-identity and per-device rate budgets, invitation controls, proof-of-work or other proportional anti-abuse challenges when needed, storage quotas, attachment scanning at fetch boundaries, report throttles and operator transparency. A proof-of-work challenge can raise abuse cost but cannot establish identity or replace moderation.

Nodes expose redacted health and delivery metrics. Telemetry excludes message plaintext, attachment keys, recovery material and sensitive contact graphs. Operators publish retention, relay, outage, backup and incident policies before users entrust their community to a node.

## Release gates

1. At least two independent implementations exchange identities, public profile, follow/block events and encrypted direct messages over a public test network.
2. A reviewed MLS library passes shared test vectors for group creation, concurrent commits, stale epochs, member removal, device removal and recovery.
3. Process termination at each enqueue, receipt, epoch transition and device storage boundary preserves replay safety and truthful pending states.
4. Relay outages, address changes and offline multi-device delivery recover without duplicate visible messages or secret fallback to plaintext.
5. Export, account recovery, remote revocation, block enforcement, report flow and user-visible retention controls pass user-facing acceptance tests.
6. Third-party operation and portal shutdown do not revoke the user's access to exported public identity and portable social data.

The Rust alpha model now exercises follows, blocks, explicit room invitations, membership removal, idempotent operation keys and a bounded opaque-envelope queue. Its read page also has a 256 KiB byte budget so a caller cannot request an unbounded response by choosing a large item count. The cursor still advances over inspected records, which can reveal aggregate queue position, and envelopes are not encrypted or authenticated by this crate. Until the gates above pass, this model does not establish mature E2EE, federation or a production IM service.
