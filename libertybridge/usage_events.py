"""Short-lived history of usage warnings, independent of billing and access."""

import logging
import sqlite3
from dataclasses import dataclass
from datetime import UTC, timedelta

from . import usage_warnings

LOG = logging.getLogger("libertybridge.traffic")
_RETENTION = timedelta(days=30)
_MAX_EVENTS = 20_000


@dataclass(frozen=True, slots=True)
class Event:
    account: int
    username: str
    full_name: str
    kind: str
    last: str
    used: int
    limit: int
    percent: int | None
    minutes: int | None
    status: str
    reviewed_at: str | None = None
    operator: str | None = None


def _window(cfg, settings):
    now = cfg["as_of"].astimezone(UTC)
    scope = usage_warnings.warning_scope(cfg, settings.rapid_bytes)
    return scope, settings.minutes, (now - _RETENTION).isoformat(), now.isoformat()


def restore_rapid(db, cfg):
    """Recover only the latest episode per account, and only if still eligible."""
    settings = usage_warnings.read(db)
    if not settings.rapid_bytes:
        return
    db.execute(
        """INSERT INTO rapid_inbox(account,event,last_minute)
           SELECT e.account,e.id,unixepoch(e.observed)/60 FROM usage_events e
           JOIN (SELECT max(id) AS id FROM usage_events WHERE kind='rapid' GROUP BY account)
             latest ON latest.id=e.id
           JOIN accounts a ON a.id=e.account
           WHERE e.reviewed_at IS NULL AND e.scope=? AND e.minutes=?
             AND e.observed BETWEEN ? AND ?
             AND a.patrol=? AND a.status='active' AND a.is_sample=0
           ON CONFLICT(account) DO NOTHING""",
        (*_window(cfg, settings), cfg["patrol"]),
    )


def pending_rapid(db, cfg, settings):
    """Read the bounded queue without scanning past episodes on every page."""
    return {
        row["account"]: row
        for row in db.execute(
            """SELECT r.account,r.event,r.uploaded,r.downloaded,r.minute,r.last_minute,
                      e.used,e.observed,e.active
               FROM rapid_inbox r CROSS JOIN usage_events e
               WHERE e.id=r.event AND e.account=r.account AND e.kind='rapid'
                 AND e.reviewed_at IS NULL AND e.scope=? AND e.minutes=?
                 AND e.observed BETWEEN ? AND ?""",
            _window(cfg, settings),
        )
    }


def _current(db, cfg, people=None, *, live_only=False):
    """Share the Inbox's batch totals, evaluating newly billed people between sweeps."""
    members = list(usage_warnings.active_members(db, cfg))
    if people is not None:
        changed = [m for m in members if m["person"] in people]
        # When most members changed, a plain range scan is cheaper than
        # testing a long IN list on every minute. Still review only changes.
        if len(changed) * 2 > len(members):
            people = None
        members = changed
    current = usage_warnings.pending(
        db, cfg, members, usage_warnings.read(db), people=people, live_only=live_only
    )
    return {member["id"] for member in members}, current


def _active(db, now):
    return {
        (row["account"], row["kind"]): row
        for row in db.execute(
            """SELECT e.id,e.account,e.kind,e.scope,e.percent,e.minutes,r.last_minute
               FROM usage_events e LEFT JOIN rapid_inbox r ON r.event=e.id
               WHERE e.active=1 AND e.observed>=?""",
            ((now - _RETENTION).isoformat(),),
        )
    }


def same_burst(row, activity, minutes):
    # A meter poll can span the entire remaining window. The next positive
    # reading then belongs to a new episode even without an intervening zero.
    last = row["last_minute"]
    return last is not None and 0 <= activity.minute - last < minutes


def _same(row, warning):
    return (
        row is not None
        and row["scope"] == warning.scope
        and row["percent"] == warning.percent
        and row["minutes"] == warning.minutes
        and (warning.kind != "rapid" or same_burst(row, warning.activity, warning.minutes))
    )


def _capture(db, stamp, warning, row):
    """Preserve the initial trigger even if use continues or later escalates."""
    if _same(row, warning):
        if warning.kind == "rapid" and warning.activity.minute != row["last_minute"]:
            db.execute(
                "UPDATE rapid_inbox SET last_minute=? WHERE event=?",
                (warning.activity.minute, row["id"]),
            )
        return row["id"]
    if row is not None:
        db.execute("UPDATE usage_events SET active=0 WHERE id=?", (row["id"],))
    event = db.execute(
        """INSERT INTO usage_events(account,kind,scope,observed,used,threshold,percent,minutes,active)
           VALUES(?,?,?,?,?,?,?,?,1)""",
        (
            warning.account,
            warning.kind,
            warning.scope,
            stamp,
            str(warning.used),
            warning.limit,
            warning.percent,
            warning.minutes,
        ),
    ).lastrowid
    if warning.kind == "rapid":
        activity = warning.activity
        db.execute(
            """INSERT INTO rapid_inbox(account,event,uploaded,downloaded,minute,last_minute)
               VALUES(?,?,?,?,?5,?5) ON CONFLICT(account) DO UPDATE SET
               event=excluded.event, uploaded=excluded.uploaded,
               downloaded=excluded.downloaded, minute=excluded.minute,
               last_minute=excluded.last_minute""",
            (warning.account, event, activity.uploaded, activity.downloaded, activity.minute),
        )
    return event


def _start(db, now):
    db.execute("DELETE FROM usage_events WHERE observed<?", ((now - _RETENTION).isoformat(),))
    return _active(db, now)


def _prune(db):
    excess = db.execute("SELECT count(*) FROM usage_events").fetchone()[0] - _MAX_EVENTS
    if excess > 0:
        db.execute(
            """DELETE FROM usage_events WHERE id IN (
                   SELECT id FROM usage_events ORDER BY observed,id LIMIT ?)""",
            (excess,),
        )


def review(db, cfg, warning, operator):
    """A review can arrive before the meter has seen a change to a threshold."""
    now = cfg["as_of"].astimezone(UTC)
    row = _start(db, now).get((warning.account, warning.kind))
    event = warning.event_id or _capture(db, now.isoformat(), warning, row)
    db.execute(
        "UPDATE usage_events SET active=0,reviewed_at=?,operator=? WHERE id=?",
        (now.isoformat(), operator, event),
    )
    if warning.kind == "rapid":
        db.execute("DELETE FROM rapid_inbox WHERE event=?", (event,))
    _prune(db)


def _record(db, cfg, people):
    now = cfg["as_of"].astimezone(UTC)
    # A pending review must never extend the live burst or create a new trigger.
    checked, current = _current(db, cfg, people, live_only=True)
    active = _start(db, now)
    for warning in current:
        row = active.pop((warning.account, warning.kind), None)
        _capture(db, now.isoformat(), warning, row)
    # A lower threshold can clear without review. A later burst is a new episode.
    db.executemany(
        "UPDATE usage_events SET active=0 WHERE id=?",
        ((row["id"],) for (uid, _), row in active.items() if people is None or uid in checked),
    )
    _prune(db)


def observe(db, cfg, people=None):
    """Isolate optional observations from ledger and kernel checkpoint writes."""
    if not db.in_transaction:
        raise ValueError("An open transaction is required")
    if people is not None and not people:
        return
    db.execute("SAVEPOINT observe_usage")
    try:
        _record(db, cfg, people)
    except (sqlite3.Error, ArithmeticError, TypeError, ValueError):
        if not db.in_transaction:
            raise
        db.execute("ROLLBACK TO observe_usage")
        LOG.warning("Usage warning history unavailable")
    finally:
        if db.in_transaction:
            db.execute("RELEASE observe_usage")


def recent(db, cfg, limit=100, *, current=None):
    """Read snapshots and include new Inbox warnings, even before the next meter poll."""
    if type(limit) is not int or limit <= 0:
        return []
    if current is None:
        _, current = _current(db, cfg)
    now = cfg["as_of"].astimezone(UTC)
    active = _active(db, now)
    pending = set()
    events = []
    for warning in current:
        if warning.event_id is not None:
            pending.add(warning.event_id)
            continue
        row = active.get((warning.account, warning.kind))
        if _same(row, warning):
            pending.add(row["id"])
        else:
            events.append(
                Event(
                    warning.account,
                    warning.username,
                    warning.full_name,
                    warning.kind,
                    now.isoformat(),
                    warning.used,
                    warning.limit,
                    warning.percent,
                    warning.minutes,
                    "pending",
                )
            )
    rows = db.execute(
        """SELECT e.id,e.account,a.record_username AS username,a.full_name,e.kind,e.observed,
                  e.used,e.threshold,e.percent,e.minutes,e.reviewed_at,e.operator
           FROM usage_events e JOIN account_records a ON a.id=e.account
           WHERE a.patrol=? AND e.observed>=? ORDER BY e.observed DESC,e.id DESC LIMIT ?""",
        (cfg["patrol"], (now - _RETENTION).isoformat(), min(limit, _MAX_EVENTS)),
    )
    for row in rows:
        status = "reviewed" if row["reviewed_at"] else "inactive"
        events.append(
            Event(
                row["account"],
                row["username"],
                row["full_name"],
                row["kind"],
                row["observed"],
                int(row["used"]),
                row["threshold"],
                row["percent"],
                row["minutes"],
                "pending" if row["id"] in pending else status,
                row["reviewed_at"],
                row["operator"],
            )
        )
    return events[:limit]
