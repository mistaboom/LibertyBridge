"""Coordinate the disposable forwarding backend and the durable usage ledger."""

from dataclasses import dataclass
from datetime import UTC, datetime
from secrets import token_hex
from typing import Protocol

from . import collector, grants, state
from .rollup import Hourly


@dataclass(frozen=True, slots=True)
class Reading:
    generation: str
    devices: dict[int, tuple[int, int]]
    infrastructure: tuple[int, int]


class Backend(Protocol):
    """Start closed, install atomically with zero counters and preserve them on hold."""

    def install(self, generation: str, policy: grants.Policy) -> None: ...
    def hold(self) -> None: ...
    def read(self) -> Reading: ...
    def renew(self, generation: str) -> None: ...


class Engine:
    """Single writer. Stop and drain before changing any grant or clock window."""

    def __init__(self, backend: Backend, *, aggregate: bool = False):
        """Use aggregation only for exclusive, unclassified device streams."""
        self.backend = backend
        self._hourly = Hourly() if aggregate else None

    def start(self, bindings: dict[str, int]) -> grants.Policy:
        """Register a fresh generation durably before admitting any packets."""
        self.backend.hold()
        generation = token_hex(16)
        with state.database(write=True) as db:
            cfg = state.config(db)
            policy = grants.freeze(db, bindings, cfg=cfg)
            owners = {d.device: d.person for d in policy.devices}
            stamp = datetime.now(UTC)
            if (
                not datetime.fromisoformat(cfg["start"])
                <= stamp
                < datetime.fromisoformat(cfg["end"])
            ):
                raise ValueError("Billing cycle changed while preparing counters")
            collector.begin(db, generation, owners, stamp)
        try:
            self.backend.install(generation, policy)
        except BaseException:
            # Keep any unacknowledged installation unresolved for reconciliation.
            self.backend.hold()
            raise
        return policy

    def checkpoint(self, *, close: bool = False) -> int:
        """A new collector process can resume the same counters using only SQLite."""
        if close:
            self.backend.hold()
        try:
            with state.database(write=True) as db:
                expected = collector.current_generation(db)
                if not expected:
                    raise ValueError("No open generation")
                data = self.backend.read()
                if data.generation != expected:
                    raise ValueError("Bridge and database generations differ")
                commit = collector.finish if close else collector.ingest
                staged = self._hourly.stage() if self._hourly else None
                recorded = commit(
                    db,
                    expected,
                    data.devices,
                    datetime.now(UTC),
                    infrastructure=data.infrastructure,
                    hourly=staged,
                )
            self._hourly = staged
            if not close:
                # A failed commit must never extend the forwarding lease.
                self.backend.renew(expected)
            return recorded
        except BaseException:
            self.backend.hold()
            raise

    def stop(self) -> int:
        return self.checkpoint(close=True)
