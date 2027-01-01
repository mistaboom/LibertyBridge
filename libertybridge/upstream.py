"""Read-only evidence from the separate bridge connectivity observer."""

import json
import time
from collections import Counter
from dataclasses import asdict, dataclass, replace
from datetime import UTC, datetime
from pathlib import Path

from . import worker_files

CURRENT = Path("/run/libertybridge-upstream/status.json")
ARCHIVE = Path("/var/lib/libertybridge-upstream/history.json")
LIMIT = 20
SAMPLE_LIMIT = 72
TIMEOUT = 4
MIN_INTERVAL = 5
MAX_INTERVAL = 300
TRANSPORT = frozenset(("network", "dns_network"))
STATES = {
    "online": "Online",
    "dns": "DNS issue",
    "partial": "Partial",
    "checking": "Checking",
    "suspected": "Possible outage",
    "unreachable": "Unreachable",
    "unknown": "Unknown",
}
RESULTS = {
    "ok": "Expected HTTPS response",
    "network": "Connection failed or timed out",
    "peer_reply": "Connection answered or refused, HTTPS check incomplete",
    "dns": "DNS lookup failed",
    "dns_timeout": "DNS lookup timed out",
    "dns_pending": "Previous DNS lookup still pending",
    "dns_ok": "DNS failed, HTTPS succeeded at a saved address",
    "dns_network": "DNS failed, connection to a saved address failed",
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
    """Failure completion times and optional start of the first transport attempt."""

    first: int
    last: int
    failures: int
    state: str
    result: str
    causes: dict[str, int] | None = None
    attempt: int | None = None

    @property
    def lower(self):
        """Round inward. Older observers only recorded truncated completion times."""
        return self.attempt if self.attempt is not None else self.first + 1

    @property
    def upper(self):
        """Never extend a run to a later recovery or an inconclusive check."""
        return self.last

    @property
    def outage(self):
        """Only uninterrupted runs with transport evidence qualify for review."""
        return (
            self.state in ("suspected", "unreachable")
            and self.failures >= 3
            and self.first < self.last
            and _valid_counts(self.causes)
            and self.result in self.causes
            and self.causes.keys() <= TRANSPORT
            and sum(self.causes.values()) == self.failures
            and (
                self.attempt is None
                or (
                    _valid_time(self.attempt, self.first + 1)
                    and self.attempt >= self.first - TIMEOUT
                )
            )
        )


def _summary(counts):
    return " · ".join(f"{RESULTS[key]} × {count}" for key, count in counts.items() if key != "ok")


def _duration(seconds):
    hours, rest = divmod(seconds, 3600)
    minutes, seconds = divmod(rest, 60)
    return (
        " ".join(f"{n} {unit}" for n, unit in ((hours, "h"), (minutes, "min"), (seconds, "s")) if n)
        or "0 s"
    )


def _availability(online, offline):
    if not (online or offline):
        return None
    if not offline or not online:
        return "100%" if online else "0%"
    percent = 100 * online / (online + offline)
    if percent > 99.99:
        return ">99.99%"
    return f"{percent:.2f}%" if percent >= 0.01 else "<0.01%"


@dataclass(frozen=True)
class Report:
    checked: int = 0
    last_ok: int = 0
    interval: int = 0
    state: str = "unknown"
    result: str = "missing"
    history: tuple[Incident, ...] = ()
    started: int = 0
    counts: dict[str, int] | None = None
    samples: tuple[tuple[int, str], ...] = ()
    online_seconds: int = 0
    offline_seconds: int = 0
    # Earlier observers included some positive replies in transport failures.
    version: int = 4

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

    def outages_only(self):
        """Select only verified transport runs during explicit history maintenance."""
        return replace(self, history=tuple(i for i in self.history if i.outage))

    def encode(self, *, archive=False):
        data = asdict(self)
        if archive or not self.samples:
            del data["samples"]
        if archive:
            del data["online_seconds"], data["offline_seconds"]
        return json.dumps(data, separators=(",", ":")).encode("ascii")

    def details(self, db, cfg):
        from . import charts, outage_usage
        from .recent_usage import comparison

        exposure, by_incident = outage_usage.compare(db, cfg, self.history)
        rows = []
        for entry in self.history:
            measured = by_incident.get(entry.first)
            rows.append(
                dict(
                    key=entry.first,
                    label=STATES[entry.state],
                    first=_utc(entry.first),
                    last=_utc(entry.last),
                    seconds=entry.last - entry.first,
                    failures=entry.failures,
                    outage=entry.outage,
                    exposure=measured,
                    plot=charts.connectivity(db, cfg, self, entry),
                    reason=(
                        _summary(entry.causes)
                        if entry.causes
                        else "Last failure · " + RESULTS[entry.result]
                    ),
                    full_minute=(entry.first + 59) // 60 < entry.last // 60,
                    usage=comparison(db, cfg, entry.first, entry.last),
                )
            )
        return dict(
            day=charts.connectivity(db, cfg, self, day=True),
            plot=charts.connectivity(db, cfg, self),
            checked=_utc(self.checked) if self.checked else None,
            last_ok=_utc(self.last_ok) if self.last_ok else None,
            availability=_availability(self.online_seconds, self.offline_seconds),
            observed=_duration(self.online_seconds + self.offline_seconds),
            offline=_duration(self.offline_seconds),
            exposure=exposure,
            history=rows,
        )


def _valid_time(value, until):
    return type(value) is int and 0 < value <= until


def _valid_counts(counts):
    return isinstance(counts, dict) and all(
        key in RESULTS and key != "missing" and type(n) is int and 0 < n <= 2**31
        for key, n in counts.items()
    )


def stale(now, checked, interval):
    return now < checked or now - checked > 2 * interval + TIMEOUT


def continuous(previous, now, interval):
    """Evidence ends when one scheduled check and its timeout have both passed."""
    return 0 < now - previous <= interval + TIMEOUT


def _valid_samples(report):
    """Require a continuous suffix of real checks consistent with this run."""
    if not report.samples:
        return True  # Older workers and the incident archive have no live series.
    if not report.counts or report.samples[-1] != (report.checked, report.result):
        return False
    remaining = report.counts.copy()
    attempts = sum(remaining.values())
    if len(report.samples) != min(attempts, SAMPLE_LIMIT):
        return False
    previous = last_ok = 0
    for stamp, result in report.samples:
        if not (
            _valid_time(stamp, report.checked)
            and stamp >= report.started
            and remaining.get(result, 0) > 0
            and (not previous or (stamp > previous and not stale(stamp, previous, report.interval)))
        ):
            return False
        remaining[result] -= 1
        previous = stamp
        if result == "ok":
            last_ok = stamp
    first = report.samples[0][0]
    if (attempts <= SAMPLE_LIMIT) != (first == report.started):
        return False
    return last_ok == report.last_ok if last_ok else report.last_ok < first


def _valid_attempt(report, item):
    """A timed run must agree with any overlapping live observations."""
    if not item.outage or item.lower <= report.last_ok <= item.last:
        return False
    if item.last < report.started:
        return True  # Archived by a previous worker, possibly at a different interval.
    span = item.last - item.first
    if not (
        report.started
        and report.started <= item.first
        and item.failures - 1 <= span <= (item.failures - 1) * (report.interval + TIMEOUT)
    ):
        return False
    if not report.samples or item.last < report.samples[0][0]:
        return True
    checks = [(t, r) for t, r in report.samples if min(item.lower, item.first) <= t <= item.last]
    if not checks or checks[-1] != (item.last, item.result) or checks[0][0] < item.first:
        return False
    if any(not continuous(a[0], b[0], report.interval) for a, b in zip(checks, checks[1:])):
        return False
    counts = Counter(reason for _, reason in checks)
    if item.first >= report.samples[0][0]:
        return checks[0][0] == item.first and counts == item.causes
    return counts < Counter(item.causes)


def _valid_run_counts(report):
    """Account for each incident and every live sample outside those incidents once."""
    observed = Counter(result for _, result in report.samples)
    for item in report.history:
        if item.last < report.started:
            break  # Older workers had their own counts, possibly no breakdown at all.
        if item.first < report.started:
            return False
        if item.causes is None:
            continue
        overlap = Counter(r for t, r in report.samples if item.first <= t <= item.last)
        if not overlap <= Counter(item.causes):
            return False
        observed.subtract(overlap)
        observed.update(item.causes)
    return observed <= Counter(report.counts)


def read(path=None, *, now=None, archive=False):
    """Read validated evidence. Preserve stale metadata only for archive maintenance."""
    try:
        data = json.loads(worker_files.read(path or CURRENT, 16384))
        now = int(time.time()) if now is None else now
        # Version 1 recorded only the final error of an incident. Leave
        # earlier causes unknown when importing those windows.
        version = data.pop("version")
        if (
            type(version) is not int
            or version not in (1, 2, 3, 4)
            or not isinstance(data["history"], list)
            or len(data["history"]) > LIMIT
        ):
            return Report()
        data["history"] = tuple(Incident(**item) for item in data["history"])
        if "samples" in data:
            samples = data["samples"]
            if (
                version < 2
                or not isinstance(samples, list)
                or len(samples) > SAMPLE_LIMIT
                or not all(isinstance(pair, list) and len(pair) == 2 for pair in samples)
            ):
                return Report()
            data["samples"] = tuple(map(tuple, samples))
        report = Report(version=version, **data)
        if not (
            _valid_time(report.checked, now)
            and type(report.last_ok) is int
            and 0 <= report.last_ok <= report.checked
            and type(report.interval) is int
            and MIN_INTERVAL <= report.interval <= MAX_INTERVAL
            and report.state in STATES
            and report.result in RESULTS
            and type(report.online_seconds) is int
            and type(report.offline_seconds) is int
            and 0 <= report.online_seconds <= 86400 - report.offline_seconds <= 86400
            and type(report.started) is int
            and 0 <= report.started <= report.checked
            and (
                (report.started == 0 and report.counts is None)
                or (
                    report.started
                    and _valid_counts(report.counts)
                    and report.result in report.counts
                )
            )
            and _valid_samples(report)
        ):
            return Report()
        until = report.checked
        for item in report.history:
            if not (
                _valid_time(item.last, until)
                and _valid_time(item.first, item.last)
                and type(item.failures) is int
                and 3 <= item.failures <= 2**31
                and item.state in ("suspected", "unreachable", "unknown", "dns")
                and item.result in RESULTS
                and item.result not in ("ok", "missing")
                and (
                    item.causes is None
                    or (
                        version >= 2
                        and _valid_counts(item.causes)
                        and "ok" not in item.causes
                        and item.result in item.causes
                        and sum(item.causes.values()) == item.failures
                    )
                )
                and (item.attempt is None or (version >= 3 and _valid_attempt(report, item)))
            ):
                return Report()
            # The recovered edge cannot overlap an older incident, even by one second.
            until = min(item.first, item.lower) - 1
        if version >= 3 and report.started and not _valid_run_counts(report):
            return Report()
        if not archive and stale(now, report.checked, report.interval):
            return Report(history=report.history)
        return report
    except (OSError, ValueError, TypeError, AttributeError, KeyError, RecursionError):
        return Report()
