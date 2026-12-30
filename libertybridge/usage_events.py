"""Short-lived history of usage warnings, independent of billing and access."""

import logging
import sqlite3
from dataclasses import dataclass
from datetime import UTC, timedelta

from . import state, usage_warnings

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


def _current(db, cfg, people=None):
    """Use the Inbox evaluator, limiting between-minute checks to newly billed people."""
    members = []
    for row in db.execute(
        """SELECT id,full_name,username,person,status,is_sample,quota_mode,custom_bytes
           FROM accounts WHERE patrol=? AND status='active' AND is_sample=0""",
        (cfg["patrol"],),
    ):
        if people is not None and row["person"] not in people:
            continue
        member = dict(row)
        if row["quota_mode"] != "unlimited":
            member["balance"] = state.balance(db, cfg, member)
        members.append(member)
    current = usage_warnings.pending(db, cfg, members, usage_warnings.read(db))
    return {member["id"] for member in members}, current


def _active(db, now):
    return {
        (row["account"], row["kind"]): row
        for row in db.execute(
            """SELECT id,account,kind,scope,percent,minutes FROM usage_events
               WHERE active=1 AND observed>=?""",
            ((now - _RETENTION).isoformat(),),
        )
    }


def _same(row, warning):
    return (
        row is not None
        and row["scope"] == warning.scope
        and row["percent"] == warning.percent
        and row["minutes"] == warning.minutes
    )


def _capture(db, stamp, warning, row):
    """Preserve the initial trigger even if use continues or later escalates."""
    if _same(row, warning):
        return row["id"]
    if row is not None:
        db.execute("UPDATE usage_events SET active=0 WHERE id=?", (row["id"],))
    return db.execute(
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
    event = _capture(db, now.isoformat(), warning, row)
    db.execute(
        "UPDATE usage_events SET active=0,reviewed_at=?,operator=? WHERE id=?",
        (now.isoformat(), operator, event),
    )
    _prune(db)


def _record(db, cfg, people):
    now = cfg["as_of"].astimezone(UTC)
    checked, current = _current(db, cfg, people)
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
