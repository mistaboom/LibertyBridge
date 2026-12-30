"""Cumulative billing-cycle traffic for a vessel or a single person."""

from dataclasses import dataclass
from datetime import UTC, datetime, time, timedelta
from itertools import pairwise
from zoneinfo import ZoneInfo

from .billing import Plan
from .state import allowance


@dataclass(frozen=True, slots=True)
class Point:
    stamp: datetime
    used: int
    target: int
    fraction: float


@dataclass(frozen=True, slots=True)
class Report:
    start: datetime
    end: datetime
    now: datetime
    capacity: int | None
    pace_bytes: int
    used: int
    target: int
    projected: int | None
    crew: int
    infrastructure: int
    unassigned: int
    fraction: float
    points: tuple[Point, ...]


def _checkpoints(plan: Plan, start: datetime, now: datetime):
    """Complete billing days and the partial day, following the provider's clock."""
    zone = ZoneInfo(plan.zone)
    clock = time(plan.hour, plan.minute, tzinfo=zone, fold=0)
    day = start.astimezone(zone).date()
    previous = start
    while True:
        day += timedelta(days=1)
        boundary = datetime.combine(day, clock).astimezone(UTC)
        if boundary >= now:
            break
        if boundary > previous:
            yield boundary
            previous = boundary
    yield now


def _ledger(db, bounds, account):
    """Scope personal charts by the same persistent identity as the balance."""
    if account is not None:
        # Include removed devices and earlier patrols. A NULL person matches nothing.
        return db.execute(
            """SELECT stamp, uploaded, downloaded, 0, 0, 0, 0 FROM usage
               WHERE person=?4 AND stamp >= ?1 AND stamp < ?2 AND stamp <= ?3
               ORDER BY stamp""",
            (*bounds, account["person"]),
        )

    # SQLite validates the sums for each direction separately during import.
    # Combine them in Python so a valid pair can exceed a signed 64-bit integer.
    return db.execute(
        """SELECT stamp, SUM(uploaded), SUM(downloaded), 0, 0, 0, 0 FROM usage
           WHERE stamp >= ?1 AND stamp < ?2 AND stamp <= ?3 GROUP BY stamp
           UNION ALL
           SELECT stamp, 0, 0, uploaded, downloaded, 0, 0 FROM infrastructure_usage
           WHERE stamp >= ?1 AND stamp < ?2 AND stamp <= ?3
           UNION ALL
           SELECT stamp, 0, 0, 0, 0, uploaded, downloaded FROM traffic_hours
           WHERE category='unassigned' AND stamp >= ?1 AND stamp < ?2 AND stamp <= ?3
           ORDER BY stamp""",
        bounds,
    )


def _recorded(rows, checkpoints):
    row = next(rows, None)
    crew = infrastructure = unassigned = 0
    for stamp in checkpoints:
        cutoff = stamp.isoformat()
        while row is not None and row[0] <= cutoff:
            crew += row[1] + row[2]
            infrastructure += row[3] + row[4]
            unassigned += row[5] + row[6]
            row = next(rows, None)
        yield crew, infrastructure, unassigned


# (Percent of cycle elapsed, cumulative percent of plan used). Interpolation
# keeps historical readings stable as the preview advances through the cycle.
_SAMPLE = (
    (0, 0),
    (4, 2),
    (8, 9),
    (13, 11),
    (19, 23),
    (23, 25),
    (28, 34),
    (33, 35),
    (40, 45),
    (46, 46),
    (50, 51),
    (56, 52),
    (61, 57),
    (67, 58),
    (72, 65),
    (78, 68),
    (82, 76),
    (87, 77),
    (92, 82),
    (96, 84),
    (100, 90),
)


def _sample(capacity: int, fraction: float) -> tuple[int, int]:
    elapsed = 100 * fraction
    for (left, low), (right, high) in pairwise(_SAMPLE):
        if elapsed <= right:
            percent = low + (high - low) * (elapsed - left) / (right - left)
            total = int(capacity * percent / 100)
            infrastructure = total * 3 // 100
            return total - infrastructure, infrastructure
    raise ValueError("Sample is outside the billing cycle")


def report(db, cfg, *, sample: bool, now: datetime) -> Report:
    """Read the configured cycle through now, or model it without touching the DB."""
    return _report(db, cfg, now, cfg["plan"].total_bytes, sample=sample)


def personal_report(db, cfg, account, *, now: datetime) -> Report:
    """Compare unlimited users with the standard allowance without assigning a cap."""
    return _report(db, cfg, now, allowance(cfg, account), account=account)


def _report(db, cfg, now, capacity, *, account=None, sample=False):
    if not isinstance(now, datetime) or now.utcoffset() is None:
        raise ValueError("now must be a timezone-aware datetime")
    start = datetime.fromisoformat(cfg["start"]).astimezone(UTC)
    end = datetime.fromisoformat(cfg["end"]).astimezone(UTC)
    now = min(end, max(start, now.astimezone(UTC)))
    checkpoints = tuple(_checkpoints(cfg["plan"], start, now))
    bounds = start.isoformat(), end.isoformat(), now.isoformat()
    readings = None if sample else _recorded(_ledger(db, bounds, account), checkpoints)

    tick = timedelta(microseconds=1)
    duration = (end - start) // tick
    pace_bytes = cfg["plan"].allowance_bytes if capacity is None else capacity
    points = [Point(start, 0, 0, 0.0)]
    for stamp in checkpoints:
        elapsed = (stamp - start) // tick
        fraction = elapsed / duration
        target = pace_bytes * elapsed // duration
        crew, infrastructure, unassigned = (
            (*_sample(capacity, fraction), 0) if readings is None else next(readings)
        )
        used = crew + infrastructure + unassigned
        if stamp > start or used:
            points.append(Point(stamp, used, target, fraction))

    return Report(
        start=start,
        end=end,
        now=now,
        capacity=capacity,
        pace_bytes=pace_bytes,
        used=used,
        target=target,
        projected=used * duration // elapsed if elapsed else None,
        crew=crew,
        infrastructure=infrastructure,
        unassigned=unassigned,
        fraction=fraction,
        points=tuple(points),
    )
