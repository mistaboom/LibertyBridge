"""Billing plots on a unit square so the same chart fits any display."""

from zoneinfo import ZoneInfo

from .billing import GB, TB
from .pace import Report
from .state import volume


def compact(n):
    """Decimal ISP units for large labels, retaining detail in the daily table."""
    if n >= TB:
        return f"{n / TB:,.2f} TB"
    if n >= 100 * GB:
        return f"{n / GB:,.0f} GB"
    return volume(n)


def _delta(value):
    if not value:
        return "On pace"
    return f"{compact(abs(value))} {'above' if value > 0 else 'below'} pace"


def chart(report: Report, zone: str):
    tz = ZoneInfo(zone)
    # Unlimited accounts have no reference line. Keep a nonzero scale at reset.
    ceiling = max(report.capacity or 0, report.used) or GB

    def height(value):
        if value is None:
            return None
        return f"{100 * (ceiling - value) / ceiling:.5f}"

    # Keep formatting and arithmetic on the server for both the accessible
    # administrator table and the interactive graph on either dashboard.
    markers = [
        {
            "x": f"{100 * p.fraction:.5f}",
            "y": height(p.used),
            "guide": height(p.target),
            "label": p.stamp.astimezone(tz).strftime("%b %-d · %-I:%M %p %Z"),
            "used": volume(p.used),
            "target": volume(p.target) if p.target is not None else None,
            "delta": _delta(p.used - p.target) if p.target is not None else None,
        }
        for p in report.points
    ]
    start, end = report.start, report.end
    dates = [(start + (end - start) * i / 6).astimezone(tz).strftime("%b %-d") for i in range(7)]
    unit, suffix = next(
        (unit, label)
        for unit, label in ((TB, "TB"), (GB, "GB"), (10**6, "MB"), (1000, "kB"), (1, "B"))
        if ceiling >= unit
    )
    ticks = [f"{ceiling * i / (5 * unit):,.2f}".rstrip("0").rstrip(".") for i in range(5, 0, -1)]
    return {
        "dates": dates,
        "ticks": [f"{n} {suffix}" for n in ticks] + ["0"],
        "markers": markers,
        "guide": height(report.capacity),
        "line": " ".join(f"{p['x']},{p['y']}" for p in markers),
    }
