"""Billing plots on a unit square so the same chart fits any display."""

from dataclasses import dataclass
from zoneinfo import ZoneInfo

from .billing import GB, TB
from .pace import Report
from .state import volume


@dataclass(frozen=True, slots=True)
class Marker:
    x: str
    y: str
    guide: str
    label: str
    used: int
    target: int


def compact(n):
    """Decimal ISP units for large labels, retaining detail in the daily table."""
    if n >= TB:
        return f"{n / TB:,.2f} TB"
    if n >= 100 * GB:
        return f"{n / GB:,.0f} GB"
    return volume(n)


def chart(report: Report, zone: str):
    tz = ZoneInfo(zone)
    ceiling = max(report.capacity, report.used)

    def height(value):
        return f"{100 * (ceiling - value) / ceiling:.5f}"

    markers = [
        Marker(
            f"{100 * p.fraction:.5f}",
            height(p.used),
            height(p.target),
            p.stamp.astimezone(tz).strftime("%b %-d · %-I:%M %p %Z"),
            p.used,
            p.target,
        )
        for p in report.points
    ]
    start, end = report.start, report.end
    dates = [(start + (end - start) * i / 6).astimezone(tz).strftime("%b %-d") for i in range(7)]
    unit, suffix = next(
        (unit, label)
        for unit, label in ((TB, "TB"), (GB, "GB"), (10**6, "MB"), (1, "B"))
        if ceiling >= unit
    )
    ticks = [f"{ceiling * i / (5 * unit):,.2f}".rstrip("0").rstrip(".") for i in range(5, 0, -1)]
    return dict(
        dates=dates,
        ticks=[f"{n} {suffix}" for n in ticks] + ["0"],
        markers=markers,
        guide=height(report.capacity),
        line=" ".join(f"{p.x},{p.y}" for p in markers),
    )
