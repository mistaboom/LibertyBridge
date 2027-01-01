"""Responsive portal plots. Keep the same units and labels on every display."""

import math
from datetime import UTC, datetime
from zoneinfo import ZoneInfo

from .billing import GB, TB
from .pace import Report
from .state import volume


def connectivity(db, cfg, report, incident=None, *, day=False):
    """Frame recorded crew traffic and check evidence on the same UTC axis."""
    from . import outage_usage, recent_usage, upstream

    def beginning(item):
        # Include any observed transport time before the first failed completion.
        return min(item.first, item.lower)

    end = int(cfg["as_of"].timestamp())
    if incident:
        # Frame a short incident with context on both sides. For a long one
        # show the end of the run, where recovery can be seen.
        end = min(end, incident.last + 60)
    start = end - (86400 if day else 180)
    source = recent_usage if day else outage_usage
    rates = source.rates(db, cfg, start, end)
    if incident and not any(a < incident.last and b > beginning(incident) for a, b, _, _ in rates):
        return None
    samples = [] if day or incident else [(t, r) for t, r in report.samples if start <= t <= end]
    events = [item for item in report.history if item.last > start and beginning(item) < end]
    if not rates and not samples and not (day and events):
        return None
    partial = day and rates and rates[0][0] > start + 300
    if partial:
        # Keep every retained incident on the axis, including ones before
        # the first crew reading. Always show at least an hour of context.
        earliest = min(rates[0][0], end - 3600, *(beginning(item) for item in events))
        start = max(start, earliest - earliest % 60)

    def clock(t):
        return datetime.fromtimestamp(t, UTC).strftime("%H:%M" if day else "%H:%M:%S")

    def x(t):
        return round(100 * (t - start) / (end - start), 3)

    peak = max((max(up, down) for _, _, up, down in rates), default=0)
    step = 10 ** math.floor(math.log10(peak or 1))
    ceiling = math.ceil(peak / step) * step if peak else 1
    bars, line = [], []
    previous = None
    for first, last, up, down in rates:
        left, right = x(first), x(last)
        bars.append(
            dict(
                x=left,
                width=round((right - left) * (0.78 if day else 0.9), 3),
                height=round(100 * down / ceiling, 3),
                time=f"{clock(first)}–{clock(last)}" if day else clock(last),
                up=f"{up:.3f}",
                down=f"{down:.3f}",
            )
        )
        # Disconnect the upload line at missing meter intervals.
        command = "L" if previous == first else "M"
        line.append(f"{command}{left},{100 - 100 * up / ceiling:.3f}H{right}")
        previous = last
    checks = [
        dict(x=x(t), ok=result == "ok", time=clock(t), reason=upstream.RESULTS[result])
        for t, result in samples
    ]
    bands = []
    for item in events:
        left = x(max(beginning(item), start))
        bands.append((left, x(min(item.last, end)) - left))
    return dict(
        ticks=[clock(start + i * (end - start) // 4) for i in range(5)],
        since=clock(rates[0][0]) if partial else None,
        scale=[f"{ceiling:g}", f"{ceiling / 2:g}", "0"],
        bars=bars,
        line="".join(line),
        checks=checks,
        bands=bands,
        failed=sum(not check["ok"] for check in checks),
    )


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
    # Keep the full guide visible even at reset and after an overage.
    ceiling = max(report.pace_bytes, report.used) or GB

    def height(value):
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
            "target": volume(p.target),
            "delta": _delta(p.used - p.target) if report.capacity is not None else None,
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
        "guide": height(report.pace_bytes),
        "line": " ".join(f"{p['x']},{p['y']}" for p in markers),
    }
