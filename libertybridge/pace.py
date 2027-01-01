"""Cumulative billing-cycle traffic for a vessel or a single person."""

from dataclasses import dataclass
from datetime import UTC, datetime, time, timedelta
from itertools import pairwise
from zoneinfo import ZoneInfo

from . import state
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


@dataclass(frozen=True, slots=True)
class PersonalSummary:
    cycle: Report
    balance: dict
    device_totals: dict[int, int]


@dataclass(frozen=True, slots=True)
class _Window:
    start: datetime
    end: datetime
    checkpoints: tuple[datetime, ...]

    def ranges(self):
        """Include readings exactly at each checkpoint, excluding the cycle end."""
        lower = self.start
        for index, stamp in enumerate(self.checkpoints):
            upper = min(self.end, stamp + timedelta(microseconds=1))
            yield index, lower.isoformat(), upper.isoformat()
            lower = upper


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


def _window(cfg, now):
    if not isinstance(now, datetime) or now.utcoffset() is None:
        raise ValueError("now must be a timezone-aware datetime")
    start = datetime.fromisoformat(cfg["start"]).astimezone(UTC)
    end = datetime.fromisoformat(cfg["end"]).astimezone(UTC)
    now = min(end, max(start, now.astimezone(UTC)))
    return _Window(start, end, tuple(_checkpoints(cfg["plan"], start, now)))


def _vessel_usage(db, window):
    # Each aggregate is one indexed time range. Avoid sorting a month's ledger
    # by day or returning a row for every individual meter timestamp.
    query = """SELECT ?, 0, sum(uploaded), sum(downloaded) FROM usage
               WHERE stamp>=? AND stamp<?
               UNION ALL SELECT ?, 1, sum(uploaded), sum(downloaded) FROM infrastructure_usage
               WHERE stamp>=? AND stamp<?
               UNION ALL SELECT ?, 2, sum(uploaded), sum(downloaded) FROM traffic_hours
               WHERE stamp>=? AND stamp<? AND category='unassigned'"""
    params = tuple(value for period in window.ranges() for value in period * 3)
    rows = db.execute(" UNION ALL ".join([query] * len(window.checkpoints)), params)
    readings = [[0, 0, 0] for _ in window.checkpoints]
    for index, source, up, down in rows:
        # Each direction fits in a signed SQLite integer. Their sum may not.
        if up is not None:
            readings[index][source] = up + down
    return readings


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
    window = _window(cfg, now)
    readings = None if sample else _vessel_usage(db, window)
    return _report(cfg, window, cfg["plan"].total_bytes, readings)


def _personal_usage(db, person, ranges, devices):
    if devices:
        return state.device_periods(db, person, ranges, include_credits=True)
    # A chart only needs directional totals per period. Use the covering
    # person/time index without fetching device rows or sorting the ledger.
    query = """SELECT ?, 0, sum(uploaded), sum(downloaded) FROM usage
               WHERE person=? AND stamp>=? AND stamp<? HAVING count(*)>0
               UNION ALL SELECT ?, NULL, sum(uploaded), 0 FROM outage_credits
               WHERE person=? AND stamp>=? AND stamp<? HAVING count(*)>0"""
    params = (n for day, lo, hi in ranges for n in (day, person, lo, hi) * 2)
    return db.execute(" UNION ALL ".join([query] * len(ranges)), tuple(params))


def personal_summary(db, cfg, account, *, now: datetime, include_devices=True) -> PersonalSummary:
    """Share one indexed ledger pass across the graph, balance and device list."""
    window = _window(cfg, now)
    ranges = list(window.ranges())
    # After a clock correction the cycle can contain future entries. Only
    # the graph stops at now. Balances continue to reflect the full cycle.
    if ranges[-1][2] < cfg["end"]:
        ranges.append((None, ranges[-1][2], cfg["end"]))
    periods = [[0, 0, 0] for _ in window.checkpoints]
    devices = {}
    uploaded = downloaded = credited = 0
    for index, device, up, down in _personal_usage(db, account["person"], ranges, include_devices):
        if device is None:
            credited += up
            if index is not None:
                periods[index][2] += up
            continue
        if index is not None:
            periods[index][0] += up
            periods[index][1] += down
        uploaded += up
        downloaded += down
        if include_devices:
            devices[device] = devices.get(device, 0) + up + down
    balance = state.balance_from_totals(cfg, account, uploaded, downloaded, credited)
    readings = [(state.charged_bytes(*period), 0, 0) for period in periods]
    cycle = _report(cfg, window, balance["limit"], readings)
    return PersonalSummary(cycle, balance, devices)


def personal_report(db, cfg, account, *, now: datetime) -> Report:
    """Compare unlimited users with the standard allowance without assigning a cap."""
    return personal_summary(db, cfg, account, now=now, include_devices=False).cycle


def _report(cfg, window, capacity, readings):
    start, end = window.start, window.end
    crew = infrastructure = unassigned = 0
    tick = timedelta(microseconds=1)
    duration = (end - start) // tick
    pace_bytes = cfg["plan"].allowance_bytes if capacity is None else capacity
    points = [Point(start, 0, 0, 0.0)]
    for index, stamp in enumerate(window.checkpoints):
        elapsed = (stamp - start) // tick
        fraction = elapsed / duration
        target = pace_bytes * elapsed // duration
        if readings is None:
            crew, infrastructure = _sample(capacity, fraction)
        else:
            added, internal, unmatched = readings[index]
            crew += added
            infrastructure += internal
            unassigned += unmatched
        used = crew + infrastructure + unassigned
        if stamp > start or used:
            points.append(Point(stamp, used, target, fraction))

    return Report(
        start=start,
        end=end,
        now=window.checkpoints[-1],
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
