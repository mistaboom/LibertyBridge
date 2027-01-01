"""Opt-in upload credits. Preserve gross traffic and post each meter interval once."""

import csv
import io
import logging
import sqlite3
from datetime import UTC, datetime, timedelta

from . import outage_usage, state, upstream

LOG = logging.getLogger("libertybridge.traffic")
MODES = {"disabled": "Disabled", "observe": "Observation only", "auto": "Automatic outage credits"}


def mode(db):
    return db.execute("SELECT mode FROM outage_settings WHERE id=1").fetchone()[0]


def configure(db, cfg, mode, actor):
    """Start a fresh eligibility period only when the selected mode changes."""
    if mode not in MODES:
        raise ValueError("Choose an outage credit mode.")
    if not db.in_transaction:
        raise ValueError("An open transaction is required")
    since = outage_usage._us(cfg["as_of"])
    changed = db.execute(
        """UPDATE outage_settings SET mode=?,since=?,through=max(through,?)
           WHERE id=1 AND mode<>?""",
        (mode, since, since, mode),
    )
    if changed.rowcount:
        state.audit(db, actor, "Outage credits · " + MODES[mode])


def applied(db, cfg, person, *, start=None, end=None):
    """Follow the same person and UTC period as the usage ledger across patrols."""
    return db.execute(
        """SELECT coalesce(sum(uploaded),0) FROM outage_credits
           WHERE person=? AND stamp>=? AND stamp<?""",
        (person, start or cfg["start"], end or cfg["end"]),
    ).fetchone()[0]


def export(db, cfg):
    """Summarize durable offsets independently of the short-lived incident list."""
    result = io.StringIO()
    writer = csv.writer(result)
    writer.writerow(
        [
            "Patrol",
            "Account",
            "First failed check UTC",
            "First poll end UTC",
            "Last poll end UTC",
            "Intervals",
            "Credited upload bytes",
            "Last posted UTC",
        ]
    )
    for patrol, account, first, begin, end, count, amount, posted in db.execute(
        """SELECT patrol,account,incident,min(stamp),max(stamp),count(*),sum(uploaded),max(recorded)
           FROM outage_credits WHERE stamp>=? AND stamp<?
           GROUP BY incident,patrol,account ORDER BY incident,patrol,account""",
        (cfg["start"], cfg["end"]),
    ):
        writer.writerow(
            [
                patrol,
                account,
                datetime.fromtimestamp(first, UTC).isoformat(),
                begin,
                end,
                count,
                amount,
                posted,
            ]
        )
    return result.getvalue()


def _post(db, cfg, report, since, through):
    if not report.checked or not report.started or not report.samples:
        return
    recorded = cfg["as_of"].astimezone(UTC).isoformat()
    scope = cfg["patrol"], cfg["start"]
    people = None
    position = through
    for item in reversed(report.history):
        # Require live checks from this run, independent of retained history.
        if (
            not item.outage
            or item.attempt is None
            or item.first < report.started
            or item.last < report.samples[0][0]
        ):
            continue
        upper = item.upper * outage_usage._SECOND
        if upper <= position or item.lower * outage_usage._SECOND < since:
            continue
        if people is None:
            people = dict(
                db.execute(
                    """SELECT id,record_person FROM account_records
                   WHERE patrol=? AND is_sample=0 AND record_person IS NOT NULL""",
                    (cfg["patrol"],),
                )
            )
        # Long outages may outlive the sample buffer. Only process the supported tail.
        lower = item.lower if item.first >= report.samples[0][0] else report.samples[0][0]
        for _, ended, readings, unassigned_down in outage_usage.polls(
            db, cfg, lower, item.upper, after=position
        ):
            if not outage_usage.quiet(readings, unassigned_down):
                continue
            stamp = (outage_usage._EPOCH + timedelta(microseconds=ended)).isoformat()
            db.executemany(
                """INSERT INTO outage_credits
                   (patrol,cycle,account,person,ended,stamp,uploaded,incident,recorded)
                   VALUES(?,?,?,?,?,?,?,?,?) ON CONFLICT(account,ended) DO NOTHING""",
                (
                    (*scope, uid, people[uid], ended, stamp, up, item.first, recorded)
                    for uid, up, _ in readings
                    if up and uid in people
                ),
            )
        position = upper
    if position > through:
        db.execute("UPDATE outage_settings SET through=? WHERE id=1", (position,))


def reconcile(db, cfg):
    """Only the meter writer posts. A lost transaction must abort counter progress."""
    if not db.in_transaction:
        raise ValueError("An open transaction is required")
    db.execute("SAVEPOINT outage_credit")
    try:
        row = db.execute(
            "SELECT since,through FROM outage_settings WHERE id=1 AND mode='auto'"
        ).fetchone()
        if row:
            now = int(cfg["as_of"].timestamp())
            _post(db, cfg, upstream.read(now=now), *row)
    except (sqlite3.Error, ArithmeticError, LookupError, TypeError, ValueError, OSError):
        if not db.in_transaction:
            raise
        db.execute("ROLLBACK TO outage_credit")
        LOG.warning("Outage credits unavailable. Retaining full recorded usage.")
    finally:
        if db.in_transaction:
            db.execute("RELEASE outage_credit")
