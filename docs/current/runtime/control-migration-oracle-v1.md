# Control migration independent oracle

`tools/control_migration_oracle.py` is a small dependency-free Python model of
`wrp.identity.control-migration/1`. It intentionally does not import Rust
modules. The test suite loads the published vector, runs the bilateral
`Locked -> Accepted -> Relinquished -> Active` handshake, checks idempotent
replay, cancellation fencing, generation fencing, and history validation.

The separate [wire verifier](../../../tools/control_receipt_wire.py) uses the test dependencies `cbor2` and `cryptography`. The two implementations compare the same JSON, canonical CBOR and Ed25519 signatures for all five exported phases. The target's local cancellation tombstone has no signed wire encoding.

Run both checks from the repository root.

```powershell
.venv\Scripts\python.exe -m pytest tools/test_control_migration_oracle.py -q
.venv\Scripts\python.exe tools/control_migration_oracle.py
```

The state oracle runs without third-party dependencies. The wire verifier accepts the expected domain, public key and checkpoint from its caller. Neither program establishes quorum finality or authorizes a controller. The [replication tests](../../../crates/wrp-replication/tests/control_migration.rs) exercise those parts of the host that require a live Raft group.
