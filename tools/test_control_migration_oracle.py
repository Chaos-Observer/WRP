from __future__ import annotations

import json
from copy import deepcopy
from dataclasses import replace
from pathlib import Path

import pytest
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from control_receipt_wire import PHASES, signed_bytes, verify

from control_migration_oracle import (
    Accept,
    Activate,
    Cancel,
    ControlMigration,
    Contract,
    Lock,
    MigrationError,
    Phase,
    Release,
    Relinquish,
    load_example,
    run_example,
)


ROOT = Path(__file__).parents[1]
VECTOR = ROOT / "specs/identity/control-migration-v1-vectors.json"


def test_published_example_runs_bilaterally_and_replays_without_advancing() -> None:
    result = run_example(VECTOR)
    assert result == {
        "active_phase": "Active",
        "replayed_lock_revision": 1,
        "source_phase": "Relinquished",
        "source_revision": 2,
        "target_revision": 2,
    }


def test_cross_domain_stale_receipt_does_not_mutate_state() -> None:
    source_domain, target_domain, contract = load_example(VECTOR)
    source = ControlMigration.new(source_domain)
    target = ControlMigration.new(target_domain)
    locked = source.apply(Lock(contract))
    before = deepcopy(target)
    with pytest.raises(MigrationError, match="WrongPhase"):
        target.apply(Activate(locked))
    assert target == before


def test_cancel_is_pre_relinquish_only_and_generation_is_fenced() -> None:
    source_domain, target_domain, contract = load_example(VECTOR)
    source = ControlMigration.new(source_domain)
    target = ControlMigration.new(target_domain)
    locked = source.apply(Lock(contract))
    cancelled = source.apply(Cancel(contract.migration))
    assert cancelled.phase is Phase.CANCELLED
    assert source.apply(Cancel(contract.migration)) == cancelled

    source = ControlMigration.new(source_domain)
    target = ControlMigration.new(target_domain)
    locked = source.apply(Lock(contract))
    accepted = target.apply(Accept(locked))
    relinquished = source.apply(Relinquish(accepted))
    target.apply(Activate(relinquished))
    newer = Contract(
        migration=bytes([2]) * 16,
        account=contract.account,
        source=contract.source,
        target=contract.target,
        generation=2,
        controllers=contract.controllers,
        checkpoint=contract.checkpoint,
        terms=contract.terms,
    )
    with pytest.raises(MigrationError, match="Busy"):
        source.apply(Lock(newer))


def test_validation_rejects_changed_command_history() -> None:
    source_domain, _, contract = load_example(VECTOR)
    source = ControlMigration.new(source_domain)
    source.apply(Lock(contract))
    source.history[0] = (Lock(contract), source.history[0][1].__class__(
        contract=contract,
        phase=Phase.LOCKED,
        domain=source_domain,
        revision=9,
    ))
    with pytest.raises(MigrationError, match="History"):
        source.validate()


@pytest.mark.parametrize("accepted_first", [False, True])
def test_cancellation_retains_a_target_tombstone_and_allows_a_fresh_attempt(accepted_first: bool) -> None:
    a, b, contract = load_example(VECTOR)
    source, target = ControlMigration.new(a), ControlMigration.new(b)
    locked = source.apply(Lock(contract))
    if accepted_first:
        accepted = target.apply(Accept(locked))
    cancellation = source.apply(Cancel(contract.migration))
    released = target.apply(Release(cancellation))
    assert released.phase is Phase.RELEASED
    before = deepcopy(target)
    assert target.apply(Release(cancellation)) == released
    if accepted_first:
        assert target.apply(Accept(locked)) == accepted
    else:
        with pytest.raises(MigrationError, match="WrongPhase"):
            target.apply(Accept(locked))
    assert target == before
    fresh = replace(contract, migration=bytes([2]) * 16, generation=2)
    assert target.apply(Accept(source.apply(Lock(fresh)))).phase is Phase.ACCEPTED
    target.validate()


def test_source_cancellation_cannot_undo_target_activation() -> None:
    a, b, contract = load_example(VECTOR)
    source, target = ControlMigration.new(a), ControlMigration.new(b)
    locked = source.apply(Lock(contract))
    accepted = target.apply(Accept(locked))
    target.apply(Activate(source.apply(Relinquish(accepted))))
    before = deepcopy(target)
    with pytest.raises(MigrationError, match="WrongPhase"):
        target.apply(Release(replace(locked, phase=Phase.CANCELLED, revision=2)))
    assert target == before


WIRE_CASES = json.loads(
    (ROOT / "specs/identity/control-migration-receipt-v1-vectors.json").read_text(encoding="utf-8")
)["wire_cases"]


@pytest.mark.parametrize("phase", PHASES)
def test_independent_signed_wire_cases(phase: str) -> None:
    assert [case["phase"] for case in WIRE_CASES] == list(PHASES)
    case = next(row for row in WIRE_CASES if row["phase"] == phase)
    source = phase in ("Locked", "Relinquished", "Cancelled")
    key = Ed25519PrivateKey.from_private_bytes(bytes([9 if source else 10]) * 32)
    policy = {
        "domain": bytes([2 if source else 3]) * 32,
        "public_key": key.public_key().public_bytes_raw(),
        "checkpoint": bytes([11]) * 32,
    }
    data = case["json_utf8"].encode()
    proof = json.loads(data)
    assert signed_bytes(proof).hex() == case["cbor_hex"]
    assert key.sign(signed_bytes(proof)) == bytes(proof["signature"])
    assert verify(data, **policy)["phase"] == phase
    controllers = proof["receipt"]["contract"]["controllers"]
    controllers.reverse()
    assert verify(json.dumps(proof, sort_keys=True).encode(), **policy)["phase"] == phase
    controllers.append(controllers[0])
    with pytest.raises(ValueError, match="duplicate controller"):
        verify(json.dumps(proof).encode(), **policy)
    with pytest.raises(ValueError, match="wrong enrollment"):
        verify(data, **{**policy, "checkpoint": bytes([33]) * 32})
    proof = json.loads(data)
    proof["receipt"]["revision"] = "2"
    with pytest.raises(InvalidSignature):
        verify(json.dumps(proof).encode(), **policy)
    for invalid in ("01", "+1", 1, str(1 << 64), "0", "１２"):
        proof["receipt"]["revision"] = invalid
        with pytest.raises(ValueError, match="invalid decimal"):
            verify(json.dumps(proof).encode(), **policy)
    with pytest.raises(ValueError, match="duplicate key"):
        verify(b'{"signature":[],' + data[1:], **policy)
    with pytest.raises(ValueError, match="receipt size"):
        verify(b" " * 8193, **policy)
