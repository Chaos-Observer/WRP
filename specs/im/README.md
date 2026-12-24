# WRP IM · RFC 9420 device profile

Status is experimental. Interoperation, device recovery and deployment review are separate acceptance requirements. Existing social services accept synthetic envelopes only. They cannot negotiate this profile. Failure to negotiate `wrp-im-mls/1` MUST stop the exchange.

## Responsibilities and identities

A conversation has a domain ID, a fresh room ID and a controlling device. Device admission requires an authenticated account approval outside MLS. Each approved record binds the account, device, enrollment incarnation and exact MLS signature public key. The group MUST match the preapproved roster, including every device on the same account. A self-asserted account label or a matching device number is insufficient. A key change requires a new approval and a membership change. The delivery service cannot approve a substitute enrollment.

The cryptographic implementation is delegated to an RFC 9420 library. The selected cipher suite is MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519. Each device uses a separate signing key, a single-use KeyPackage and a BasicCredential bound to the approved record. BasicCredential is an application identifier. It supplies no trust independently of the enrollment. Key packages, commits, welcomes and messages use the library's MLS encodings. Additional authenticated data binds an application delivery to its exact domain, room, epoch, sender device and original operation identifier.

## Public binding bytes

[Binding vectors](binding-v1-vectors.json) specify the following concatenations. `P` is the ASCII string `wrp-im-mls/1`. All integers are unsigned, big-endian and fixed-width. IDs are opaque bytes. Vector hexadecimal and decimal fields are for interchange with the test tools. In particular, the 64-bit control epoch is represented as a decimal string.

| Field | Bytes in order |
| --- | --- |
| Group ID | P, scope u8 (1 direct, 2 room), domain[32], room[16], controller device[32] |
| BasicCredential identity | P, 0 u8, account[32], device[32], control epoch u64, enrollment operation[16] |
| Commit AAD | P, 1 u8, Group ID, resulting epoch u32, controller device[32], operation[16] |
| Application AAD | P, 2 u8, Group ID, current epoch u32, sending device[32], operation[16] |

Unknown scopes, zero identifiers, epoch zero for delivery, invalid sizes and reused keys across devices must be rejected. JSON bodies contain padded standard Base64 encodings of the exact MLS messages. Do not normalize or reissue a message on retry. A direct channel permits two accounts and multiple enrolled devices. Its account set cannot change. A group has 2 to 16 devices including the controller. A replacement enrollment must first leave the group. Controller replacement requires a fresh channel in this version.

## Ordering and failure

1. The owner starts the group at a fresh address. Only the designated controller can change membership. A candidate roster takes effect at a committed epoch transition, after verification against the local enrollment policy.
2. Each application operation carries one private MLS message. The sending device retains the original ciphertext for retries. A missing response is unresolved. A delivery acknowledgment means acceptance by a mailbox. It is never a read receipt.
3. Delivery nodes retain only the opaque message and bounded routing data. They authenticate the enrolled device, fence epochs and deduplicate the original operation. Neither delivery nodes nor portals receive the MLS signing or group secrets.
4. Recipients bind the authenticated MLS sender to the approved enrollment. A recipient may process messages out of order within the retained epoch. A duplicate, an unexpected member, a different conversation, an unverified commit or a mismatched outer operation MUST NOT yield plaintext.
5. An epoch transition with a removed device requires fresh group state. A removed device cannot read subsequent messages. Prior deliveries cannot be withdrawn. A missing epoch cannot be skipped by guessing the current roster.
6. Device loss and account recovery are distinct from message history recovery. An ephemeral device without its keys must re-enroll. An opt-in experimental signing-key backup is defined in [device-key-backup.md](device-key-backup.md). It can restore only one device signing identity under an exactly matching current enrollment. It does not restore MLS group state, ratchets or messages, or advertise crash-safe delivery, audited production security or metadata anonymity.

## Acceptance

Run `cargo +1.89.0 test --locked -p wrp-im -p wrp-replication` and `node conformance/node/check_im_binding_v1.mjs`. The independent [OpenMLS client](../../conformance/rust/im-interop/tests/openmls.rs) uses its own Cargo workspace and lockfile. Run `cargo +stable test --locked --manifest-path conformance/rust/im-interop/Cargo.toml` with Rust 1.94 or newer. It joins the group, verifies a private application, processes a commit and sends an encrypted reply.

Use synthetic fixtures only. Exercise independently instantiated devices, consent, message reordering, deduplication, key-package binding, membership addition and removal, epoch convergence, incorrect routing and receipt recovery. Verify unchanged legacy profiles and an independent client path with the portal absent. Record local, private multihost and independent-operator results separately.


## Experimental local signing-key backup

The standalone [device-key-backup profile](device-key-backup.md) binds an encrypted device signing key to an account, device, enrollment operation, account control epoch and public key. It uses Argon2id and ChaCha20-Poly1305 with a fixed 236-byte v1 binary encoding. The [synthetic test vector](device-key-backup-v1-vectors.json) is deliberately public, and its secret must never be used for deployment. Rust exercises the export and restore API. An independent [Node.js checker](../../conformance/node/check_im_device_backup_v1.mjs) reconstructs the wire bytes, checks the same fixture, and rejects wrong bindings, truncation and modification.

This narrows the previous no-backup gap to device signing identity only. Group state, message keys, history, receipts, cursors and pending outbox are still not durable. A lost device cannot pick up the old MLS session or regenerate an unresolved message. Re-enrollment or a fresh channel remains necessary. Exporting a backup does not prevent its owner from copying it, and no user-facing portal flow or storage integration is enabled. The profile remains experimental pending device-level lifecycle work, account-integrated admission, multihost testing and independent review.
