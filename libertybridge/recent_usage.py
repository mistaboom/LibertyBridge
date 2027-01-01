"""Short-lived, per-person minute totals for advisory usage warnings.

Each delta belongs to the UTC minute of the kernel poll that billed it. Only
assigned bytes are counted. No device, address or service details are needed.
"""

import logging
import sqlite3
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta

LOG = logging.getLogger("libertybridge.traffic")
MAX_MINUTES = 1440
_EPOCH = datetime(1970, 1, 1, tzinfo=UTC)


def _minute(cfg):
    return (cfg["as_of"] - _EPOCH) // timedelta(minutes=1)


def _update(db, cfg, deltas):
    scope = cfg["patrol"], cfg["start"]
    now = _minute(cfg)
    # Two primary-key ranges also drop every other patrol and cycle, and
    # future minutes after a backward clock correction. Run even when idle.
    db.execute(
        "DELETE FROM recent_usage WHERE (patrol,cycle,minute)<(?,?,?)",
        (*scope, now - MAX_MINUTES + 1),
    )
    db.execute("DELETE FROM recent_usage WHERE (patrol,cycle,minute)>(?,?,?)", (*scope, now))
    if deltas:
        db.executemany(
            """INSERT INTO recent_usage(patrol,cycle,minute,person,uploaded,downloaded) VALUES(?,?,?,?,?,?)
               ON CONFLICT(patrol,cycle,minute,person) DO UPDATE SET
               uploaded=uploaded+excluded.uploaded,downloaded=downloaded+excluded.downloaded""",
            ((*scope, now, person, up, down) for person, (up, down) in deltas.items()),
        )


def record(db, cfg, deltas):
    """Append the current poll's (upload, download) byte counts by person."""
    if not db.in_transaction:
        raise ValueError("An open transaction is required")
    try:
        db.execute("SAVEPOINT recent_usage")
        try:
            _update(db, cfg, deltas)
        except (sqlite3.Error, OverflowError):
            if db.in_transaction:
                db.execute("ROLLBACK TO recent_usage")
            raise
        finally:
            if db.in_transaction:
                db.execute("RELEASE recent_usage")
    except (sqlite3.Error, OverflowError):
        # If SQLite aborted the whole transaction, the ledger is gone too.
        # Never let the caller advance its kernel checkpoints in that case.
        if not db.in_transaction:
            raise
        LOG.warning("Recent usage recording unavailable")


@dataclass(frozen=True, slots=True)
class Activity:
    uploaded: int
    downloaded: int
    minute: int

    @property
    def used(self):
        # Two signed 64-bit direction sums can jointly exceed SQLite's integer range.
        return self.uploaded + self.downloaded

    @property
    def last_recorded(self):
        return (_EPOCH + timedelta(minutes=self.minute)).isoformat()


def activity(db, cfg, minutes, *, people=None):
    """Aggregate both directions and the last billed minute in the same window."""
    if type(minutes) is not int or not 1 <= minutes <= MAX_MINUTES:
        raise ValueError(f"Expected an interval of 1 to {MAX_MINUTES} minutes")
    now = _minute(cfg)
    params = [cfg["patrol"], cfg["start"], now - minutes + 1, now]
    query = """SELECT person,SUM(uploaded),SUM(downloaded),MAX(minute) FROM recent_usage
               WHERE patrol=? AND cycle=? AND minute BETWEEN ? AND ?"""
    try:
        # Omit unchanged people before grouping. Filter very large selections
        # after the query so one window scan still fits SQLite's bind limit.
        if people is not None:
            people = frozenset(people)
            if not people:
                return {}
            if len(params) + len(people) <= db.getlimit(sqlite3.SQLITE_LIMIT_VARIABLE_NUMBER):
                query += f" AND person IN ({','.join('?' * len(people))})"
                params.extend(people)
                people = None
        rows = db.execute(query + " GROUP BY person", params)
        return {
            person: Activity(up, down, minute)
            for person, up, down, minute in rows
            if people is None or person in people
        }
    except sqlite3.Error:
        LOG.warning("Recent usage totals unavailable")
        return {}


def totals(db, cfg, minutes):
    """Sum the requested number of minute buckets, including the current one."""
    return {person: entry.used for person, entry in activity(db, cfg, minutes).items()}


def _complete_minutes(cfg, first, last):
    """Clip epoch seconds to retained whole UTC minutes, exclusive end."""
    now = _minute(cfg)
    start = max(
        (first + 59) // 60,
        now - MAX_MINUTES + 1,
        int(datetime.fromisoformat(cfg["start"]).timestamp()) // 60,
    )
    return start, min(last // 60, now)


def rates(db, cfg, first, last):
    """Average recorded crew MB/s in UTC bins of one to five complete minutes."""
    try:
        start, end = _complete_minutes(cfg, first, last)
        if start >= end:
            return []
        rows = db.execute(
            """SELECT minute,SUM(uploaded),SUM(downloaded) FROM recent_usage
               WHERE patrol=? AND cycle=? AND minute>=? AND minute<?
               GROUP BY minute ORDER BY minute""",
            (cfg["patrol"], cfg["start"], start, end),
        )
        bins = []
        for minute, up, down in rows:
            if not bins:
                # Aim for a thin bar per five minutes at full coverage. Use
                # finer readings early in a billing cycle or after a reset.
                width = (end - minute + 287) // 288
            # No idle markers. Missing minutes must break the run even inside a bin.
            if bins and minute % width and bins[-1][1] == minute:
                begin, _, old_up, old_down = bins[-1]
                bins[-1] = (begin, minute + 1, old_up + up, old_down + down)
            else:
                bins.append((minute, minute + 1, up, down))
        values = []
        for begin, stop, up, down in bins:
            duration = (stop - begin) * 60 * 1_000_000  # bytes per microsecond = decimal MB/s
            values.append((begin * 60, stop * 60, up / duration, down / duration))
        return values
    except (sqlite3.Error, ArithmeticError, LookupError, TypeError, ValueError):
        LOG.warning("Recent usage chart unavailable")
        return []


def comparison(db, cfg, first, last):
    """Read only complete UTC minutes inside a failed-check window.

    There are no idle rows or coverage markers. An empty result cannot prove
    there were zero bytes. Never fill gaps with the whole hourly ledger.
    """
    start, end = _complete_minutes(cfg, first, last)
    if start >= end:
        return None
    try:
        people, up, down = db.execute(
            """SELECT COUNT(DISTINCT person),SUM(uploaded),SUM(downloaded) FROM recent_usage
               WHERE patrol=? AND cycle=? AND minute>=? AND minute<?""",
            (cfg["patrol"], cfg["start"], start, end),
        ).fetchone()
    except sqlite3.Error:
        LOG.warning("Recent usage comparison unavailable")
        return None
    if not people:
        return None
    return dict(
        start=(_EPOCH + timedelta(minutes=start)).strftime("%Y-%m-%d %H:%M"),
        end=(_EPOCH + timedelta(minutes=end)).strftime("%Y-%m-%d %H:%M"),
        people=people,
        uploaded=up,
        downloaded=down,
    )
