from __future__ import annotations

from pathlib import Path

import pytest

from control_migration_oracle import (
    Accept,
    Activate,
    Cancel,
    ControlMigration,
    Contract,
    Lock,
    MigrationError,
    Phase,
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
    before = target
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
