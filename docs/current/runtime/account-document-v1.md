# Account document service v1

`wrp.identity.account-document/1.0.0` is the signed public read profile for a
stable account. It carries an `AccountRecord`, the publishing domain, a
checkpoint digest, the Ed25519 public key and the signature over canonical
CBOR. A document does not grant control and it is not a global identity
registry.

## Service path

`wrp-node::services::account_directory` exposes the profile through the
transport-neutral `GetSigned { account }` request. The service refuses this
request unless an operator has explicitly loaded a valid Ed25519 PKCS#8 key and
non-zero publishing `DomainId` with `with_document_signer`. The key never
appears in JSON or in the response.

Before calling the service, a transport adapter can construct `SessionBinding` from an already authenticated device enrollment. `handle_bound_session` rejects a request that names another account, rejects writes whose expected control epoch differs from the session epoch, and never accepts an actor or account from the JSON body. This is an adapter boundary only. It does not itself authenticate QUIC/TLS or prove that the enrollment was replicated.

The service checkpoint is the SHA-256 digest of a deterministic JSON envelope
containing the profile, the directory revision and every account record in
ascending `AccountId` order. This digest is a local commitment for the adapter.
It is not a quorum certificate. A host that may publish outside the local
process should enable `require_durable_checkpoint` and call
`install_durable_checkpoint` only after the replication group confirms the same
revision and digest. The strict path rejects a missing checkpoint and rejects
an installed checkpoint after any later local mutation.

## Verification contract

1. Resolve the account record and reject unknown accounts.
2. Resolve the configured publishing domain and key, failing closed when either
   is absent or malformed.
3. Compute the current complete-directory checkpoint.
4. Sign the canonical CBOR payload with the account-document profile ID.
5. On the receiving side, compare the signer domain and public key with a
   locally configured trust anchor and compare the document checkpoint with the
   expected durable checkpoint.

The service tests cover signature verification, checkpoint changes after a
directory update, the no-key failure path, account/control-epoch fencing for an authenticated session, and strict durable-checkpoint publication. The protocol vectors remain the
portable conformance source for independent implementations.

## Boundary

This implementation does not claim durable key custody, automatic key
rotation, a replicated identity directory, freshness beyond the supplied
checkpoint, or authenticated QUIC session mounting. Those responsibilities
belong to the account-control host and its replication adapter. A portal may
cache and render a verified document, but it cannot manufacture one or turn a
stale document into a write permit.
