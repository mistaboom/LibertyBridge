"""Monthly data allowances and reset times. All traffic counts are bytes."""

import re
from calendar import monthrange
from dataclasses import dataclass
from datetime import UTC, datetime
from decimal import Decimal
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

GB = 1_000_000_000
TB = 1_000 * GB
_STEP = GB // 100


def _integer(name: str, value: int, minimum: int = 0, maximum: int | None = None) -> None:
    if type(value) is not int or value < minimum or (maximum is not None and value > maximum):
        raise ValueError(f"Invalid {name}: {value!r}")


@dataclass(frozen=True)
class Plan:
    """Shared monthly capacity and a reset time in the plan's local time zone."""

    total_bytes: int = 5_000_000_000_000
    users: int = 140
    reserve_unit: str = "%"
    reserve_value: str = "25"
    zone: str = "America/Los_Angeles"
    day: int = 0
    hour: int = 16
    minute: int = 0

    def __post_init__(self) -> None:
        _integer("total_bytes", self.total_bytes, 1)
        _integer("users", self.users, 1)
        _integer("day", self.day, 0, 31)
        _integer("hour", self.hour, 0, 23)
        _integer("minute", self.minute, 0, 59)
        if self.reserve_unit not in ("%", "GB", "TB"):
            raise ValueError("Reserve unit must be %, GB or TB")
        if not isinstance(self.reserve_value, str) or not re.fullmatch(
            r"(?:[0-9]+(?:\.[0-9]*)?|\.[0-9]+)", self.reserve_value
        ):
            raise ValueError("Reserve must be a nonnegative decimal string")
        if self.reserve_bytes > self.total_bytes:
            raise ValueError("Reserve exceeds total capacity")
        if not isinstance(self.zone, str):
            raise ValueError("Time zone must be a name")
        try:
            ZoneInfo(self.zone)
        except (ZoneInfoNotFoundError, ValueError) as exc:
            raise ValueError(f"Unknown time zone: {self.zone!r}") from exc

    @property
    def reserve_bytes(self) -> int:
        """Round any fractional byte up so the full reserve stays unallocated."""
        numerator, denominator = Decimal(self.reserve_value).as_integer_ratio()
        if self.reserve_unit == "%":
            numerator *= self.total_bytes
            denominator *= 100
        else:
            numerator *= GB if self.reserve_unit == "GB" else TB
        return (numerator + denominator - 1) // denominator

    @property
    def allowance_bytes(self) -> int:
        """Equal per-user allowance rounded down to a multiple of 0.01 GB."""
        available = self.total_bytes - self.reserve_bytes
        return available // (self.users * _STEP) * _STEP

    @property
    def unallocated_bytes(self) -> int:
        """The reserve plus any remainder from rounding the allowances."""
        return self.total_bytes - self.users * self.allowance_bytes


def cycle_bounds(plan: Plan, now: datetime) -> tuple[datetime, datetime]:
    """Return the inclusive start and exclusive end of the current cycle in UTC.

    Day zero means month end. Shorter months use their final day. For daylight
    saving changes, fold=0 selects the first occurrence of repeated times and
    moves missing times forward by the length of the clock change.
    """
    if not isinstance(now, datetime) or now.utcoffset() is None:
        raise ValueError("now must be a timezone-aware datetime")
    now = now.astimezone(UTC)
    zone = ZoneInfo(plan.zone)
    local = now.astimezone(zone)

    def boundary(offset: int) -> datetime:
        year_delta, month_index = divmod(local.month - 1 + offset, 12)
        year, month = local.year + year_delta, month_index + 1
        last = monthrange(year, month)[1]
        day = min(plan.day or last, last)
        reset = datetime(year, month, day, plan.hour, plan.minute, tzinfo=zone, fold=0)
        return reset.astimezone(UTC)

    current = boundary(0)
    if now < current:
        return boundary(-1), current
    return current, boundary(1)


def remaining(allowance_bytes: int | None, uploaded: int, downloaded: int) -> int | None:
    """Subtract both directions of current-cycle traffic. None means unlimited."""
    _integer("uploaded", uploaded)
    _integer("downloaded", downloaded)
    if allowance_bytes is None:
        return None
    _integer("allowance_bytes", allowance_bytes)
    return max(0, allowance_bytes - uploaded - downloaded)
