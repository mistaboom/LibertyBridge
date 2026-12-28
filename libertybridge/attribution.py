"""Optional service estimates for bytes already admitted by the meter.

Only a trusted caller inside the accounting transaction can attach estimates.
Labels come from the classifier's catalog. Missing estimates leave bytes
unclassified and never change an allowance or the authoritative ledger.
"""

from collections import defaultdict
from dataclasses import dataclass
from datetime import UTC, date, datetime
from zoneinfo import ZoneInfo

from . import state
from .classify import LABELS


def initialize(db):
    """Install the optional detail table without rewriting earlier usage."""
    db.execute("""CREATE TABLE IF NOT EXISTS service_usage (
        person INTEGER NOT NULL, device INTEGER NOT NULL, stamp TEXT NOT NULL,
        service TEXT NOT NULL, uploaded INTEGER NOT NULL CHECK(uploaded>=0),
        downloaded INTEGER NOT NULL CHECK(downloaded>=0),
        CHECK(uploaded>0 OR downloaded>0),
        PRIMARY KEY(person,stamp,device,service),
        FOREIGN KEY(person,device,stamp) REFERENCES usage(person,device,stamp) ON DELETE CASCADE
    ) WITHOUT ROWID""")


def attach(
    db, person: int, device: int, stamp: datetime, amounts: dict[str, tuple[int, int]]
) -> bool:
    """Attach one complete set of estimates for an exact meter delta.

    Return False on an identical retry. Omit unclassified bytes or supply them
    as 'unknown'. Submit all labels at once, even with concurrent flows.
    """
    if not db.in_transaction:
        raise ValueError("Open a database write transaction before attaching estimates")
    if any(type(i) is not int or not 0 < i < 2**63 for i in (person, device)):
        raise ValueError("Expected a person and device ID")
    if not isinstance(stamp, datetime) or stamp.utcoffset() is None:
        raise ValueError("Expected a timezone-aware meter timestamp")
    if type(amounts) is not dict or not 0 < len(amounts) <= len(LABELS):
        raise ValueError("Expected service estimates")
    amounts = amounts.copy()
    key = (person, device, stamp.astimezone(UTC).isoformat())
    usage = db.execute(
        "SELECT uploaded,downloaded FROM usage WHERE person=? AND device=? AND stamp=?", key
    ).fetchone()
    if usage is None:
        raise ValueError("No matching metered usage")
    up, down = usage
    for service, pair in amounts.items():
        if type(service) is not str or service not in LABELS:
            raise ValueError("Unsupported service")
        if (
            type(pair) is not tuple
            or len(pair) != 2
            or any(type(n) is not int or not 0 <= n < 2**63 for n in pair)
            or not any(pair)
        ):
            raise ValueError("Invalid service counts")
        up -= pair[0]
        down -= pair[1]
    if up < 0 or down < 0:
        raise ValueError("Estimates exceed admitted bytes")
    previous = db.execute(
        "SELECT service,uploaded,downloaded FROM service_usage WHERE person=? AND device=? AND stamp=?",
        key,
    )
    saved = {name: (up, down) for name, up, down in previous}
    if saved:
        if saved != amounts:
            raise ValueError("Conflicting service estimates for this meter reading")
        return False
    # A rejected estimate must not prevent a caller from committing the meter.
    db.execute("SAVEPOINT service_batch")
    try:
        db.executemany(
            "INSERT INTO service_usage VALUES(?,?,?,?,?,?)",
            ((*key, service, *pair) for service, pair in amounts.items()),
        )
    except BaseException:
        db.execute("ROLLBACK TO service_batch")
        raise
    finally:
        db.execute("RELEASE service_batch")
    return True


@dataclass(frozen=True, slots=True)
class Entry:
    key: str
    label: str
    up: int
    down: int

    @property
    def total(self) -> int:
        return self.up + self.down


def _entries(totals):
    entries = [
        Entry(key, LABELS[key], up, down) for key, (up, down) in totals.items() if up or down
    ]
    return sorted(entries, key=lambda entry: (-entry.total, entry.key))


def breakdown(db, cfg, person: int, *, daily=None) -> dict[date | None, list[Entry]]:
    """Group by provider calendar day and service. None represents the full cycle.

    Reuse state.breakdown(...)["days"] for this person in the same transaction
    when rendering the dashboard. Older and untagged data need no backfill.
    """
    if daily is None:
        daily = state.breakdown(db, cfg, person)["days"]
    zone = ZoneInfo(cfg["plan"].zone)
    days = {day: {"unknown": [row["up"], row["down"]]} for day, row in daily.items()}
    records = db.execute(
        """SELECT stamp,service,uploaded,downloaded FROM service_usage
           WHERE person=? AND stamp>=? AND stamp<? AND service!='unknown'""",
        (person, cfg["start"], cfg["end"]),
    )
    for stamp, service, up, down in records:
        if service not in LABELS:  # Retired services remain unclassified.
            continue
        day = datetime.fromisoformat(stamp).astimezone(zone).date()
        totals = days[day]
        pair = totals.setdefault(service, [0, 0])
        pair[0] += up
        pair[1] += down
        totals["unknown"][0] -= up
        totals["unknown"][1] -= down

    return summarize(days)


def summarize(days):
    """Sort per-service amounts for each day and combine them for the cycle."""
    cycle = defaultdict(lambda: [0, 0])
    for totals in days.values():
        for service, (up, down) in totals.items():
            cycle[service][0] += up
            cycle[service][1] += down
    return {None: _entries(cycle), **{day: _entries(totals) for day, totals in days.items()}}
