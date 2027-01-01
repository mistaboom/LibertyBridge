"""Local daily budget resets within an existing billing cycle."""

import re
from bisect import bisect_right
from datetime import UTC, datetime, time, timedelta
from functools import lru_cache
from zoneinfo import ZoneInfo, available_timezones


@lru_cache(maxsize=1)
def zones() -> tuple[str, ...]:
    """Offer stable named zones, independent of the appliance's local clock."""
    return tuple(sorted(available_timezones() - {"localtime", "posixrules"}))


def validate(reset_time: str, zone: str) -> None:
    if not isinstance(reset_time, str) or not re.fullmatch(
        r"(?:[01][0-9]|2[0-3]):[0-5][0-9]", reset_time
    ):
        raise ValueError("Enter a 24-hour reset time from 00:00 to 23:59.")
    if not isinstance(zone, str) or zone not in zones():
        raise ValueError("Choose a time zone from the list.")


@lru_cache(maxsize=512)
def _boundaries(start, end, reset_time, zone):
    """Cache only the calendar, shared by everyone on the same schedule."""
    validate(reset_time, zone)
    start, end = datetime.fromisoformat(start), datetime.fromisoformat(end)
    if start.utcoffset() is None or end.utcoffset() is None or end <= start:
        raise ValueError("Expected a valid timezone-aware billing cycle")
    start, end = start.astimezone(UTC), end.astimezone(UTC)
    local = ZoneInfo(zone)
    # As in billing.cycle_bounds, choose the first occurrence of a repeated
    # clock time and shift a missing one forward by the length of the gap.
    clock = time.fromisoformat(reset_time).replace(tzinfo=local, fold=0)
    day = start.astimezone(local).date()
    last = end.astimezone(local).date()
    points = [start]
    while day <= last:
        instant = datetime.combine(day, clock).astimezone(UTC)
        # A skipped local date can map two resets to the same UTC instant.
        if points[-1] < instant < end:
            points.append(instant)
        day += timedelta(days=1)
    points.append(end)
    return tuple(points)


def window(cfg, reset_time: str, zone: str) -> tuple[datetime, datetime, int]:
    """Return UTC [start, end) and remaining budget periods including this one.

    Each nonempty period receives one share, even when the billing cycle
    shortens its first or last day. A reset at cycle end adds no extra day.
    """
    points = _boundaries(cfg["start"], cfg["end"], reset_time, zone)
    now = cfg["as_of"]
    if not isinstance(now, datetime) or now.utcoffset() is None:
        raise ValueError("Expected a timezone-aware budget timestamp")
    index = bisect_right(points, now.astimezone(UTC))
    if not 0 < index < len(points):
        raise ValueError("Budget timestamp is outside the billing cycle")
    return points[index - 1], points[index], len(points) - index
