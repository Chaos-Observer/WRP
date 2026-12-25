"""Small, dependency-free oracle for the WRP control-migration profile.

This module intentionally does not import the Rust implementation.  It models
the state machine described by ``wrp.identity.control-migration/1`` so vector
tests can detect a protocol regression in either implementation.  It is an
oracle for deterministic state transitions only.  Signature, QUIC and quorum
authentication remain host responsibilities.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
import json
from pathlib import Path
from typing import Iterable


MAX_MIGRATIONS = 4096
MAX_EVENTS = 16384


class MigrationError(Exception):
    """A protocol error with the same stable name as the Rust profile."""

    def __init__(self, code: str) -> None:
        super().__init__(code)
        self.code = code


class Phase(str, Enum):
    LOCKED = "Locked"
    ACCEPTED = "Accepted"
    RELINQUISHED = "Relinquished"
    ACTIVE = "Active"
    CANCELLED = "Cancelled"
    RELEASED = "Released"


@dataclass(frozen=True)
class Contract:
    migration: bytes
    account: bytes
    source: bytes
    target: bytes
    generation: int
    controllers: tuple[bytes, ...]
    checkpoint: bytes
    terms: bytes


@dataclass(frozen=True)
class Receipt:
    contract: Contract
    phase: Phase
    domain: bytes
    revision: int


@dataclass(frozen=True)
class Lock:
    contract: Contract


@dataclass(frozen=True)
class Accept:
    receipt: Receipt


@dataclass(frozen=True)
class Relinquish:
    receipt: Receipt


@dataclass(frozen=True)
class Activate:
    receipt: Receipt


@dataclass(frozen=True)
class Cancel:
    migration: bytes


@dataclass(frozen=True)
class Release:
    receipt: Receipt


Command = Lock | Accept | Relinquish | Activate | Cancel | Release


@dataclass
class ControlMigration:
    domain: bytes
    revision: int = 0
    records: dict[bytes, Receipt] = field(default_factory=dict)
    history: list[tuple[Command, Receipt]] = field(default_factory=list)

    @classmethod
    def new(cls, domain: bytes) -> "ControlMigration":
        return cls(domain=domain)

    def get(self, migration: bytes) -> Receipt | None:
        return self.records.get(migration)

    def apply(self, command: Command) -> Receipt:
        # Idempotence is defined over the typed command, not a serialized JSON
        # spelling.  A retry returns the original receipt without a new index.
        for old, receipt in self.history:
            if old == command:
                return receipt

        contract: Contract
        phase: Phase
        previous: Phase | None
        if isinstance(command, Lock):
            contract, phase, previous = command.contract, Phase.LOCKED, None
        elif isinstance(command, Accept):
            self._check(command.receipt, Phase.LOCKED, command.receipt.contract.source)
            contract, phase, previous = command.receipt.contract, Phase.ACCEPTED, None
        elif isinstance(command, Relinquish):
            self._check(command.receipt, Phase.ACCEPTED, command.receipt.contract.target)
            contract, phase, previous = (
                command.receipt.contract,
                Phase.RELINQUISHED,
                Phase.LOCKED,
            )
        elif isinstance(command, Activate):
            self._check(command.receipt, Phase.RELINQUISHED, command.receipt.contract.source)
            contract, phase, previous = (
                command.receipt.contract,
                Phase.ACTIVE,
                Phase.ACCEPTED,
            )
        elif isinstance(command, Release):
            self._check(command.receipt, Phase.CANCELLED, command.receipt.contract.source)
            contract, phase = command.receipt.contract, Phase.RELEASED
            previous = Phase.ACCEPTED if contract.migration in self.records else None
        elif isinstance(command, Cancel):
            current = self.records.get(command.migration)
            if current is None:
                raise MigrationError("Missing")
            if current.phase is not Phase.LOCKED:
                raise MigrationError("WrongPhase")
            contract, phase, previous = current.contract, Phase.CANCELLED, Phase.LOCKED
        else:  # pragma: no cover - closed union, defensive for callers
            raise MigrationError("InvalidContract")

        self._validate_contract(contract)
        expected_domain = (
            contract.target if phase in (Phase.ACCEPTED, Phase.ACTIVE, Phase.RELEASED) else contract.source
        )
        if self.domain != expected_domain:
            raise MigrationError("WrongDomain")

        current = self.records.get(contract.migration)
        if current is not None:
            if current.contract != contract:
                raise MigrationError("Conflict")
            if current.phase is not previous:
                raise MigrationError("WrongPhase")
        elif previous is not None:
            raise MigrationError("Missing")
        else:
            if len(self.records) >= MAX_MIGRATIONS:
                raise MigrationError("Capacity")
            for row in self.records.values():
                if (
                    row.contract.account != contract.account
                    or row.phase in (Phase.CANCELLED, Phase.RELEASED)
                    or phase is Phase.RELEASED
                ):
                    continue
                if row.contract.generation >= contract.generation:
                    raise MigrationError("Busy")
                if row.phase is not Phase.ACTIVE:
                    raise MigrationError("Busy")

        if len(self.history) >= MAX_EVENTS or self.revision >= (1 << 64) - 1:
            raise MigrationError("Capacity")
        self.revision += 1
        receipt = Receipt(contract, phase, self.domain, self.revision)
        self.records[contract.migration] = receipt
        self.history.append((command, receipt))
        return receipt

    @staticmethod
    def _validate_contract(contract: Contract) -> None:
        if (
            len(contract.migration) != 16
            or not any(contract.migration)
            or len(contract.account) != 32
            or not any(contract.account)
            or len(contract.source) != 32
            or not any(contract.source)
            or len(contract.target) != 32
            or not any(contract.target)
            or contract.source == contract.target
            or not 0 < contract.generation < (1 << 64) - 1
            or not contract.controllers
            or any(len(identity) != 32 or not any(identity) for identity in contract.controllers)
            or len(contract.checkpoint) != 32
            or not any(contract.checkpoint)
            or len(contract.terms) != 32
            or not any(contract.terms)
        ):
            raise MigrationError("InvalidContract")

    @staticmethod
    def _check(receipt: Receipt, expected: Phase, domain: bytes) -> None:
        if receipt.domain != domain or receipt.phase is not expected or not 0 < receipt.revision < 1 << 64:
            raise MigrationError("WrongPhase")

    def validate(self) -> None:
        if len(self.domain) != 32 or not any(self.domain):
            raise MigrationError("Capacity")
        if len(self.records) > MAX_MIGRATIONS or len(self.history) > MAX_EVENTS:
            raise MigrationError("Capacity")
        rebuilt = ControlMigration.new(self.domain)
        for command, expected in self.history:
            if rebuilt.apply(command) != expected:
                raise MigrationError("History")
        if rebuilt != self:
            raise MigrationError("History")

    def extends_history(self, previous: "ControlMigration") -> bool:
        return (
            self.domain == previous.domain
            and len(self.history) >= len(previous.history)
            and self.history[: len(previous.history)] == previous.history
            and self.revision >= previous.revision
            and _valid_without_raising(self)
        )


def _valid_without_raising(state: ControlMigration) -> bool:
    try:
        state.validate()
    except MigrationError:
        return False
    return True


def load_example(path: str | Path) -> tuple[bytes, bytes, Contract]:
    """Load the published example vector and return its typed contract."""
    value = json.loads(Path(path).read_text(encoding="utf-8"))
    example = value["example"]
    contract = Contract(
        migration=bytes.fromhex(example["migration"]),
        account=bytes.fromhex(example["account"]),
        source=bytes.fromhex(example["source"]),
        target=bytes.fromhex(example["target"]),
        generation=int(example["generation"]),
        controllers=(bytes([4]) * 32,),
        checkpoint=bytes.fromhex(example["checkpoint"]),
        terms=bytes.fromhex(example["terms"]),
    )
    return contract.source, contract.target, contract


def run_example(path: str | Path) -> dict[str, object]:
    source_domain, target_domain, contract = load_example(path)
    source = ControlMigration.new(source_domain)
    target = ControlMigration.new(target_domain)
    locked = source.apply(Lock(contract))
    accepted = target.apply(Accept(locked))
    relinquished = source.apply(Relinquish(accepted))
    active = target.apply(Activate(relinquished))
    source.validate()
    target.validate()
    return {
        "source_revision": source.revision,
        "target_revision": target.revision,
        "active_phase": active.phase.value,
        "source_phase": source.get(contract.migration).phase.value,  # type: ignore[union-attr]
        "replayed_lock_revision": source.apply(Lock(contract)).revision,
    }


def main() -> int:
    import argparse

    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "vector",
        nargs="?",
        default=Path(__file__).parents[1] / "specs/identity/control-migration-v1-vectors.json",
        type=Path,
    )
    args = parser.parse_args()
    print(json.dumps(run_example(args.vector), sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
