"""Optional hourly storage for an exclusive, unclassified counter stream.

Keep the exact collector head and per-device cumulative counters in SQLite. The
in-memory hints only identify rows this controller inserted. A restart drops
those hints and starts fresh buckets. Each bucket retains the first delta's
timestamp, so historical queries inside a bucket have only hourly precision.
Use exact mode for point-in-time reports, per-delta service attribution or
streams also imported through the standalone meter.
"""

import sqlite3
from dataclasses import dataclass, field
from datetime import UTC
from zoneinfo import ZoneInfo

from . import daily_budget
from .meter import Sample


def calendar_bucket(plan, stamp):
    """Shared provider-day and cutoff boundaries inside one UTC hour."""
    # One UTC hour can contain a calendar midnight or a provider checkpoint.
    # pace.report includes readings exactly at the daily cutoff on the earlier
    # side. The collector separately rejects crossing a cycle or a patrol.
    local = stamp.astimezone(ZoneInfo(plan.zone))
    cutoff = local.replace(
        hour=plan.hour, minute=plan.minute, second=0, microsecond=0, fold=0
    ).astimezone(UTC)
    return local.date(), stamp <= cutoff


def _window(generation, plan, stamp):
    return generation, plan, stamp.date(), stamp.hour, *calendar_bucket(plan, stamp)


def _extend(db, anchor, sample):
    # The same generation and eligibility checks as exact mode have already
    # succeeded. Never overwrite an altered or classified row or conceal a
    # collision with an independent meter import at the new timestamp.
    up = anchor.uploaded + sample.uploaded
    down = anchor.downloaded + sample.downloaded
    if max(up, down) >= 2**63:
        raise sqlite3.OperationalError("integer overflow")
    updated = db.execute(
        """UPDATE usage SET uploaded=?1, downloaded=?2
             WHERE person=?3 AND device=?4 AND stamp=?5 AND uploaded=?6 AND downloaded=?7
               AND NOT EXISTS (SELECT 1 FROM service_usage
                               WHERE person=?3 AND device=?4 AND stamp=?5)
               AND NOT EXISTS (SELECT 1 FROM usage
                               WHERE person=?3 AND device=?4 AND stamp=?8)""",
        (
            up,
            down,
            sample.person,
            sample.device,
            anchor.stamp.isoformat(),
            anchor.uploaded,
            anchor.downloaded,
            sample.stamp.isoformat(),
        ),
    )
    if updated.rowcount:
        return Sample(sample.person, sample.device, anchor.stamp, up, down)
    return None


@dataclass
class Hourly:
    """Stage a private copy for each transaction. Publish it only after commit."""

    window: tuple | None = None
    anchors: dict[int, Sample] = field(default_factory=dict)

    def stage(self):
        return Hourly(self.window, self.anchors.copy())

    def merge(self, db, generation, cfg, stamp, samples):
        """Return all deltas that still need normal exact insertion."""
        key = _window(generation, cfg["plan"], stamp)
        if self.window != key:
            self.window = key
            self.anchors.clear()
        inserts = []
        schedules = daily_budget.periods(db, cfg) if self.anchors else {}
        for sample in samples:
            anchor = self.anchors.get(sample.device)
            period = schedules.get(sample.person)
            if anchor and period and not period.includes(anchor.stamp.isoformat()):
                anchor = None
            extended = _extend(db, anchor, sample) if anchor else None
            if extended is None:
                inserts.append(sample)
            self.anchors[sample.device] = extended or sample
        return inserts
