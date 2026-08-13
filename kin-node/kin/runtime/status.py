"""Redacted runtime health contract shared by CLI and TUI."""

from __future__ import annotations

from dataclasses import asdict, dataclass
from kin.version import KIN_VERSION


@dataclass(frozen=True, slots=True)
class RuntimeStatus:
    running: bool
    profile: str
    relay_connected: bool = False
    last_successful_sync: str | None = None
    pending_outbound_count: int = 0
    public_direct_endpoint_present: bool = False
    version: str = KIN_VERSION
    pid: int | None = None

    def to_dict(self) -> dict[str, object]:
        return asdict(self)
