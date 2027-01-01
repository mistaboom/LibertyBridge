"""Opt-in daily shares of a person's remaining cycle allowance.

The schedule is the only additional durable state. Both dashboards and access
decisions use the same indexed usage records, including uploads on other devices.
"""

from dataclasses import dataclass
from datetime import UTC, datetime
from functools import lru_cache
from zoneinfo import ZoneInfo

from . import daily_schedule, state


@dataclass(frozen=True, slots=True)
class Period:
    start: str
    reset: datetime
    days: int

    def includes(self, stamp: str) -> bool:
        """Only extend a UTC ledger row opened within this budget period."""
        return self.start <= stamp < self.reset.isoformat()

    def amounts(self, db, cfg, person, balance):
        from . import outage_credits

        # Reconstruct the opening balance rather than divide a shrinking
        # balance after every poll. Late credits retain their ledger timestamp.
        bounds = {"start": self.start, "end": self.reset.isoformat()}
        raw = state.totals(db, bounds, person)
        # A late credit belongs to the day of the original meter interval.
        credited = (
            outage_credits.applied(db, cfg, person, **bounds) if balance.get("credited") else 0
        )
        used = state.charged_bytes(raw["up"], raw["down"], credited)
        opening = max(0, balance["limit"] - (balance["used"] - used))
        limit = opening // self.days
        return used, limit, min(balance["left"], max(0, limit - used))


def _period(cfg, row):
    start, reset, days = daily_schedule.window(cfg, row["reset_time"], row["zone"])
    return Period(max(start.isoformat(), row["enabled_at"]), reset, days)


def periods(db, cfg, *, account=None):
    """Fetch schedules for a full snapshot or one verified captive portal account."""
    # Drive this SQLite join from the small opt-in table. Otherwise the
    # patrol index can lead to a lookup per account even with no budgets.
    query = """SELECT a.person,b.reset_time,b.zone,b.enabled_at
               FROM daily_budgets b CROSS JOIN accounts a
               WHERE a.id=b.account AND a.patrol=? AND a.status='active'"""
    params = [cfg["patrol"]]
    if account is not None:
        query += " AND b.account=?"
        params.append(account)
    return {row["person"]: _period(cfg, row) for row in db.execute(query, params)}


def remaining(db, cfg, account, schedules):
    """Effective grant across all devices. Never change the monthly balance."""
    balance = state.balance(db, cfg, account)
    person = account["person"]
    if not balance["left"] or person not in schedules:
        return balance["left"]
    return schedules[person].amounts(db, cfg, person, balance)[2]


def draft(form):
    return {
        "enabled": form.get("enabled") == "yes",
        "time": form.get("reset_time", "")[:16],
        "zone": form.get("zone", "")[:128],
    }


def save(db, cfg, account, form):
    """Use only the authenticated account. Resaving unchanged settings is idempotent."""
    # Standalone grant readers can run without the web password library.
    from .identity import Problem, check

    check(form.get("enabled") in (None, "yes"), "Check the daily budget setting.")
    uid = account["id"]
    if "enabled" not in form:
        db.execute("DELETE FROM daily_budgets WHERE account=?", (uid,))
        return
    check(state.allowance(cfg, account) is not None, "Daily budgeting needs a limited allowance.")
    clock, zone = form.get("reset_time"), form.get("zone")
    try:
        daily_schedule.validate(clock, zone)
    except ValueError as exc:
        raise Problem(str(exc)) from exc
    db.execute(
        """INSERT INTO daily_budgets(account,reset_time,zone,enabled_at) VALUES(?,?,?,?)
           ON CONFLICT(account) DO UPDATE SET reset_time=excluded.reset_time,
              zone=excluded.zone,enabled_at=excluded.enabled_at
           WHERE reset_time!=excluded.reset_time OR zone!=excluded.zone""",
        (uid, clock, zone, cfg["as_of"].astimezone(UTC).isoformat()),
    )


@lru_cache(maxsize=1)
def zone_options():
    # With a rejected draft, never silently select the first real zone.
    return (("", "Choose a time zone"),) + tuple(
        (name, name.replace("_", " ")) for name in daily_schedule.zones()
    )


def status(db, cfg, account, balance):
    row = db.execute("SELECT * FROM daily_budgets WHERE account=?", (account["id"],)).fetchone()
    zone = row["zone"] if row else cfg["plan"].zone
    clock = row["reset_time"] if row else "00:00"
    result = dict(
        enabled=bool(row),
        time=clock,
        zone=zone,
        used=0,
        limit=None,
        left=None,
        exhausted=False,
        reset=None,
        next_label="",
    )
    if row and balance["limit"] is not None:
        current = _period(cfg, row)
        used, limit, left = current.amounts(db, cfg, account["person"], balance)
        result.update(
            used=used,
            limit=limit,
            left=left,
            exhausted=left == 0,
            reset=current.reset,
            next_label=current.reset.astimezone(ZoneInfo(zone)).strftime("%b %-d · %H:%M %Z"),
        )
    return result
