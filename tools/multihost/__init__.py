"""Scenario API for disposable, explicitly enrolled physical test groups."""

from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .clients import NativeClients


@dataclass(frozen=True)
class Trial:
    """Service clients are isolated per trial. Process IDs never identify users."""

    leader: Callable[[], tuple[int, dict]]
    routed_request: Callable[..., Any]
    request: Callable[..., Any]
    check: Callable[[str, bool], None]
    processes: dict[int, Any]
    start: Callable[..., None]
    configure_routes: Callable[[], None]
    client_binary: Path
    local: Path
    snapshot: Callable[[int], Any]
    evidence: dict
    policy_ids: dict[int, list[int]]
    native: NativeClients
