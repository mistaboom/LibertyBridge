"""Cumulative billing-cycle traffic and a linear guide to the full ISP plan."""

from dataclasses import dataclass
from datetime import UTC, datetime, time, timedelta
from itertools import pairwise
from zoneinfo import ZoneInfo

from .billing import Plan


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
    capacity: int
    used: int
    target: int
    projected: int | None
    crew: int
    infrastructure: int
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


def _recorded(db, start: datetime, end: datetime, now: datetime, checkpoints):
    """Stream both ledgers in one snapshot. Count all accounts regardless of quota."""
    # SQLite validates the sums for each direction separately during import.
    # Combine them in Python so a valid pair can exceed a signed 64-bit integer.
    rows = db.execute(
        """SELECT stamp, SUM(uploaded), SUM(downloaded), 0, 0 FROM usage
           WHERE stamp >= ?1 AND stamp < ?2 AND stamp <= ?3 GROUP BY stamp
           UNION ALL
           SELECT stamp, 0, 0, uploaded, downloaded FROM infrastructure_usage
           WHERE stamp >= ?1 AND stamp < ?2 AND stamp <= ?3
           ORDER BY stamp""",
        (start.isoformat(), end.isoformat(), now.isoformat()),
    )
    row = next(rows, None)
    crew = infrastructure = 0
    for stamp in checkpoints:
        cutoff = stamp.isoformat()
        while row is not None and row[0] <= cutoff:
            crew += row[1] + row[2]
            infrastructure += row[3] + row[4]
            row = next(rows, None)
        yield crew, infrastructure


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
    if not isinstance(now, datetime) or now.utcoffset() is None:
        raise ValueError("now must be a timezone-aware datetime")
    start = datetime.fromisoformat(cfg["start"]).astimezone(UTC)
    end = datetime.fromisoformat(cfg["end"]).astimezone(UTC)
    now = min(end, max(start, now.astimezone(UTC)))
    plan = cfg["plan"]
    capacity = plan.total_bytes
    checkpoints = tuple(_checkpoints(plan, start, now))
    readings = None if sample else _recorded(db, start, end, now, checkpoints)

    tick = timedelta(microseconds=1)
    duration = (end - start) // tick
    points = [Point(start, 0, 0, 0.0)]
    for stamp in checkpoints:
        elapsed = (stamp - start) // tick
        fraction = elapsed / duration
        target = capacity * elapsed // duration
        crew, infrastructure = _sample(capacity, fraction) if readings is None else next(readings)
        used = crew + infrastructure
        if stamp > start or used:
            points.append(Point(stamp, used, target, fraction))

    return Report(
        start=start,
        end=end,
        now=now,
        capacity=capacity,
        used=used,
        target=target,
        projected=used * duration // elapsed if elapsed else None,
        crew=crew,
        infrastructure=infrastructure,
        fraction=fraction,
        points=tuple(points),
    )
