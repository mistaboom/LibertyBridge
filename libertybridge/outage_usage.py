"""Short, bounded meter intervals shared by credit projections and posting."""

import json
import logging
import sqlite3
from collections import defaultdict
from datetime import UTC, datetime, timedelta

LOG = logging.getLogger("libertybridge.traffic")
_EPOCH = datetime(1970, 1, 1, tzinfo=UTC)
_SECOND = 1_000_000
_DAY = 86400 * _SECOND
_MAX_SPAN = 6 * _SECOND  # Skip long stalls or a missed three-second poll.
_BUDGET = 64 * 1024 * 1024


def _us(stamp):
    return (stamp - _EPOCH) // timedelta(microseconds=1)


def _append(db, cfg, sampled, previous, charged, owners, unassigned_down):
    end, sample = _us(cfg["as_of"]), _us(sampled)
    scope = cfg["patrol"], cfg["start"]
    last = db.execute(
        """SELECT ended,patrol,cycle,position+length(deltas)+128
           FROM outage_polls ORDER BY ended DESC LIMIT 1"""
    ).fetchone()
    if last and (last[0] >= end or tuple(last[1:3]) != scope):
        # Never combine timelines across a clock step, cycle or patrol change.
        if last[0] >= end:
            # Even unprocessed evidence may belong to the abandoned timeline.
            db.execute(
                """UPDATE outage_settings SET since=max(since,?),through=max(through,?)
                   WHERE id=1""",
                (last[0] + 1, last[0]),
            )
        db.execute("DELETE FROM outage_polls")
        last = None
    start = None
    data = []
    if (
        last
        and previous is not None
        and last[0] == _us(previous)
        and last[0] <= sample <= end
        and end - last[0] <= _MAX_SPAN
    ):
        start = last[0]
        # Account numbers are never reused. Store neither names nor devices.
        accounts = {owner["person"]: owner["account"] for _, owner in owners.values()}
        data = [(accounts[person], up, down) for person, (up, down) in charged.items()]
    # One compact row per poll (including idle polls). A cumulative byte position
    # bounds storage without counting or scanning all the retained rows per tick.
    payload = json.dumps(data, separators=(",", ":"))
    position = last[3] if last else 0
    floor = position + len(payload) + 128 - _BUDGET
    db.execute("DELETE FROM outage_polls WHERE ended<?", (end - _DAY,))
    db.execute("DELETE FROM outage_polls WHERE position<?", (floor,))
    db.execute(
        """INSERT INTO outage_polls(ended,sampled,previous,patrol,cycle,position,deltas,unassigned_down)
           VALUES(?,?,?,?,?,?,?,?)""",
        (end, sample, start, *scope, position, payload, int(unassigned_down)),
    )


def record(db, cfg, sampled, previous, charged, owners, *, unassigned_down=False):
    """Isolate a failed advisory write. Never advance through a lost transaction."""
    if not db.in_transaction:
        raise ValueError("An open transaction is required")
    db.execute("SAVEPOINT outage_poll")
    try:
        from . import outage_credits

        if outage_credits.mode(db) == "disabled":
            db.execute("DELETE FROM outage_polls WHERE ended<?", (_us(cfg["as_of"]) - _DAY,))
            return
        _append(db, cfg, sampled, previous, charged, owners, unassigned_down)
    except (sqlite3.Error, ArithmeticError, LookupError, TypeError, ValueError):
        if not db.in_transaction:
            raise
        db.execute("ROLLBACK TO outage_poll")
        LOG.warning("Outage comparison interval unavailable")
    finally:
        if db.in_transaction:
            db.execute("RELEASE outage_poll")


def _readings(payload):
    """A damaged poll cannot establish either upload volume or absence of replies."""
    try:
        rows = json.loads(payload)
    except (TypeError, ValueError, RecursionError):
        return None
    if not isinstance(rows, list):
        return None
    seen = set()
    for row in rows:
        if not (
            isinstance(row, list)
            and len(row) == 3
            and all(type(n) is int and 0 <= n < 2**63 for n in row)
            and row[0] > 0
            and row[0] not in seen
        ):
            return None
        seen.add(row[0])
    return rows


def polls(db, cfg, first, last, *, after=0):
    """Whole samples in a UTC window. Include time spent waiting on the SQL writer."""
    now = _us(cfg["as_of"])
    low = max(first * _SECOND, now - _DAY, _us(datetime.fromisoformat(cfg["start"])))
    high = min(last * _SECOND, now)
    if low >= high:
        return
    for previous, end, payload, unassigned_down in db.execute(
        """SELECT p.previous,p.ended,p.deltas,p.unassigned_down
           FROM outage_polls p JOIN outage_polls old ON old.ended=p.previous
           WHERE p.ended>? AND p.ended<=? AND p.patrol=? AND p.cycle=?
             AND old.sampled>=? AND old.sampled<=old.ended
             AND old.ended<=p.sampled AND p.sampled<=p.ended
             AND p.ended>old.ended AND p.ended-old.sampled<=?
             AND old.patrol=p.patrol AND old.cycle=p.cycle
           ORDER BY p.ended""",
        (max(low, after), high, cfg["patrol"], cfg["start"], low, _MAX_SPAN),
    ):
        readings = _readings(payload)
        if readings is not None:
            yield previous, end, readings, unassigned_down


def rates(db, cfg, first, last):
    """Crew MB/s by actual poll duration. Keep gaps and omit all identities."""
    try:
        values = []
        for start, end, readings, _ in polls(db, cfg, first, last):
            # Bytes per microsecond are decimal MB/s.
            duration = end - start
            up = sum(row[1] for row in readings) / duration
            down = sum(row[2] for row in readings) / duration
            values.append((start / _SECOND, end / _SECOND, up, down))
        return values
    except (sqlite3.Error, ArithmeticError, LookupError, TypeError, ValueError):
        LOG.warning("Crew traffic chart unavailable")
        return []


def quiet(readings, unassigned_down):
    """Even one download to a different account makes the interval inconclusive."""
    return unassigned_down == 0 and not any(down for _, _, down in readings)


class _Totals:
    def __init__(self):
        self.amounts = defaultdict(lambda: [0, 0, 0, 0])
        self.duration = self.polls = 0

    def add(self, duration, readings, posted, eligible):
        self.duration += duration
        self.polls += 1
        for account, up, down in readings:
            row = self.amounts[account]
            row[0] += up
            row[1] += down
            if eligible:
                row[2] += up
                row[3] += posted.get(account, 0)

    def report(self, names):
        if not self.polls:
            return None
        rows = []
        for uid, (up, down, potential, applied) in self.amounts.items():
            name, username = names.get(uid, ("Former member", ""))
            rows.append(
                dict(
                    full_name=name,
                    username=username,
                    uploaded=up,
                    downloaded=down,
                    potential=potential,
                    applied=applied,
                )
            )
        rows.sort(key=lambda r: (-r["potential"], -r["uploaded"], r["username"]))
        return dict(
            uploaded=sum(row["uploaded"] for row in rows),
            downloaded=sum(row["downloaded"] for row in rows),
            potential=sum(row["potential"] for row in rows),
            applied=sum(row["applied"] for row in rows),
            seconds=round(self.duration / _SECOND),
            polls=self.polls,
            rows=rows,
        )


def compare(db, cfg, history):
    """Use only validated, disjoint transport windows. Missing samples are unknown."""
    total, incidents = _Totals(), {}
    try:
        for incident in history:
            if not incident.outage:
                continue
            item = _Totals()
            credits = iter(
                db.execute(
                    """SELECT ended,account,uploaded FROM outage_credits
                   WHERE incident=? AND patrol=? AND cycle=? AND ended>? ORDER BY ended""",
                    (incident.first, cfg["patrol"], cfg["start"], _us(cfg["as_of"]) - _DAY),
                )
            )
            current = next(credits, None)
            for start, end, readings, unassigned_down in polls(
                db, cfg, incident.lower, incident.upper
            ):
                if unassigned_down is None:
                    continue
                posted = {}
                while current and current[0] <= end:
                    if current[0] == end:
                        posted[current[1]] = current[2]
                    current = next(credits, None)
                duration = end - start
                eligible = quiet(readings, unassigned_down)
                item.add(duration, readings, posted, eligible)
                total.add(duration, readings, posted, eligible)
            if item.polls:
                incidents[incident.first] = item
        if not incidents:
            return None, {}
        names = {
            uid: (name, username)
            for uid, name, username in db.execute(
                """SELECT id,full_name,username FROM crew_accounts
                   WHERE patrol=? AND status IN ('active','suspended') AND is_sample=0""",
                (cfg["patrol"],),
            )
        }
        return total.report(names), {k: v.report(names) for k, v in incidents.items()}
    except (sqlite3.Error, ArithmeticError, LookupError, TypeError, ValueError):
        LOG.warning("Outage comparison unavailable")
        return None, {}
