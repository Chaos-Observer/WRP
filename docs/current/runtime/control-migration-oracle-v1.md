# Control migration independent oracle

`tools/control_migration_oracle.py` is a small dependency-free Python model of
`wrp.identity.control-migration/1`. It intentionally does not import Rust
modules. The test suite loads the published vector, runs the bilateral
`Locked -> Accepted -> Relinquished -> Active` handshake, checks idempotent
replay, cancellation fencing, generation fencing, and history validation.

Run it from the repository root with:

```powershell
.venv\Scripts\python.exe -m pytest tools/test_control_migration_oracle.py -q
.venv\Scripts\python.exe tools/control_migration_oracle.py
```

The oracle covers deterministic state transitions and canonical invariants. It
does not claim to implement Ed25519 verification, quorum certificates, durable
storage, or QUIC session admission. Those remain host responsibilities and are
tracked by the control-migration readiness gate.
