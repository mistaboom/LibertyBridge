"""Read-only bridge connectivity evidence. Never an input to the access gate."""

import json
import time
from dataclasses import asdict, dataclass
from datetime import UTC, datetime
from pathlib import Path

from . import worker_files

CURRENT = Path("/run/libertybridge-upstream/status.json")
ARCHIVE = Path("/var/lib/libertybridge-upstream/history.json")
LIMIT = 20
TIMEOUT = 4
MIN_INTERVAL = 5
MAX_INTERVAL = 300
STATES = {
    "online": "Online",
    "checking": "Checking",
    "suspected": "Possible outage",
    "unreachable": "Unreachable",
    "unknown": "Unknown",
}
RESULTS = {
    "ok": "Expected HTTPS response",
    "network": "Connection failed or timed out",
    "dns": "DNS lookup failed",
    "tls": "TLS verification or handshake failed",
    "response": "Unexpected HTTPS response",
    "destination": "Destination rejected",
    "interface": "Bridge interface unavailable",
    "missing": "No recent checks",
}


def _utc(stamp):
    return datetime.fromtimestamp(stamp, UTC).strftime("%Y-%m-%d %H:%M:%S")


@dataclass(frozen=True)
class Incident:
    """Bounds are the first and last failed checks, never inferred outage times."""

    first: int
    last: int
    failures: int
    state: str
    result: str


@dataclass(frozen=True)
class Report:
    checked: int = 0
    last_ok: int = 0
    interval: int = 0
    state: str = "unknown"
    result: str = "missing"
    history: tuple[Incident, ...] = ()

    @property
    def label(self):
        return STATES[self.state]

    @property
    def short_label(self):
        # Keep the mode picker the same size through a change of state.
        return {"suspected": "Unstable", "unreachable": "No reply"}.get(self.state, self.label)

    @property
    def reason(self):
        return RESULTS[self.result]

    def encode(self):
        return json.dumps(dict(version=1, **asdict(self))).encode("ascii")

    def details(self, db, cfg):
        from .recent_usage import comparison

        rows = []
        for entry in self.history:
            rows.append(
                dict(
                    first=_utc(entry.first),
                    last=_utc(entry.last),
                    failures=entry.failures,
                    label=STATES[entry.state],
                    reason=RESULTS[entry.result],
                    usage=comparison(db, cfg, entry.first, entry.last),
                )
            )
        return dict(
            checked=_utc(self.checked) if self.checked else None,
            last_ok=_utc(self.last_ok) if self.last_ok else None,
            history=rows,
        )


def _valid_time(value, until):
    return type(value) is int and 0 < value <= until


def stale(now, checked, interval):
    return now < checked or now - checked > 2 * interval + TIMEOUT


def read(path=None, *, now=None):
    """Accept a bounded, versioned report. Never serve a stale success."""
    try:
        data = json.loads(worker_files.read(path or CURRENT, 8192))
        now = int(time.time()) if now is None else now
        if data.pop("version") != 1 or len(data["history"]) > LIMIT:
            return Report()
        data["history"] = tuple(Incident(**item) for item in data["history"])
        report = Report(**data)
        if not (
            _valid_time(report.checked, now)
            and type(report.last_ok) is int
            and 0 <= report.last_ok <= report.checked
            and type(report.interval) is int
            and MIN_INTERVAL <= report.interval <= MAX_INTERVAL
            and report.state in STATES
            and report.result in RESULTS
        ):
            return Report()
        until = report.checked
        for item in report.history:
            if not (
                _valid_time(item.last, until)
                and _valid_time(item.first, item.last)
                and type(item.failures) is int
                and 3 <= item.failures <= 2**31
                and item.state in ("suspected", "unreachable", "unknown")
                and item.result in RESULTS
                and item.result not in ("ok", "missing")
            ):
                return Report()
            until = item.first - 1
        if stale(now, report.checked, report.interval):
            return Report(history=report.history)
        return report
    except (OSError, ValueError, TypeError, AttributeError, KeyError, RecursionError):
        return Report()
