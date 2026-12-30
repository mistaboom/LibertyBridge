"""Optional service estimates for bytes already admitted by the meter.

Only a trusted caller inside the accounting transaction can attach estimates.
Labels come from the classifier's catalog. Missing estimates leave bytes
unclassified and never change an allowance or the authoritative ledger.
"""

from collections import defaultdict
from dataclasses import dataclass
from datetime import UTC, date, datetime

from . import state
from .classify import LABELS, domain_service, identification, protocol_detail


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
    def group(self) -> str:
        return identification(self.key)

    @property
    def total(self) -> int:
        return self.up + self.down


def entries(totals):
    entries = [
        Entry(key, LABELS[key], up, down) for key, (up, down) in totals.items() if up or down
    ]
    return sorted(entries, key=lambda entry: (-entry.total, entry.key))


def coverage(rows):
    """Mutually exclusive byte counts, shared by crew and vessel statistics."""
    totals = {"classified": 0, "network": 0, "protocol": 0, "unidentified": 0}
    for row in rows:
        totals[row.group] += row.total
    return totals


def protocol_totals(rows):
    """Regroup protocol and network entries without adding to metered usage."""
    totals = defaultdict(lambda: [0, 0])
    for row in rows:
        key = protocol_detail(row.key)
        if key:
            totals[key][0] += row.up
            totals[key][1] += row.down
    return entries(totals)


def _split_sites(db, cfg, person, services, balance):
    """Replace only bytes actually recorded as 'site'. Domain rows never add usage."""
    from .live_meter import site_report

    bucket = next((row for row in services if row.key == "site"), None)
    if bucket:
        sites = site_report(db, cfg, person)
        up = bucket.up - sum(site.up for site in sites)
        down = bucket.down - sum(site.down for site in sites)
        if up < 0 or down < 0:
            return services  # Stale details after a ledger adjustment.
        rows = [row for row in services if row is not bucket]
        rows.extend(Entry(site.label, site.label, site.up, site.down) for site in sites)
        if up or down:
            rows.append(Entry(bucket.key, bucket.label, up, down))
        return rows

    # Pre-upgrade site counters overlapped every service. Preserve the old
    # best-of-two view until metered site data is available.
    groups = defaultdict(lambda: [0, 0])
    for site in site_report(db, cfg, person, legacy=True):
        service = domain_service(site.label.encode("ascii"))
        pair = groups[site.label if service == "unknown" else service]
        pair[0] += site.up
        pair[1] += site.down
    sites = [Entry(key, LABELS.get(key, key), up, down) for key, (up, down) in groups.items()]
    if (
        sum(row.total for row in sites) > coverage(services)["classified"]
        and sum(row.up for row in sites) <= balance["up"]
        and sum(row.down for row in sites) <= balance["down"]
    ):
        return sites
    return services


def usage_month(db, cfg, person, *, balance=None) -> list[Entry]:
    """Rank one person's usage across devices, reconciling each direction.

    A supplied balance must come from the same read transaction.
    """
    if person is None:
        return []
    if balance is None:
        balance = state.totals(db, cfg, person)
    if not (balance["up"] or balance["down"]):
        return []
    services = [
        Entry(key, LABELS[key], up, down)
        for key, up, down in db.execute(
            """SELECT service,sum(uploaded),sum(downloaded) FROM service_usage
               WHERE person=? AND stamp>=? AND stamp<? AND service!='unknown'
               GROUP BY service""",
            (person, cfg["start"], cfg["end"]),
        )
        if key in LABELS
    ]
    rows = _split_sites(db, cfg, person, services, balance)
    up = balance["up"] - sum(row.up for row in rows)
    down = balance["down"] - sum(row.down for row in rows)
    if up < 0 or down < 0:
        return [Entry("unknown", LABELS["unknown"], balance["up"], balance["down"])]
    if up or down:
        rows.append(Entry("unknown", LABELS["unknown"], up, down))
    return sorted(rows, key=lambda row: (-row.total, row.key))


def breakdown(db, cfg, person: int, *, daily=None) -> dict[date | None, list[Entry]]:
    """Group by provider calendar day and service. None represents the full cycle.

    Reuse state.breakdown(...)["days"] for this person in the same transaction
    when available. Older and untagged data need no backfill.
    """
    if daily is None:
        daily = state.breakdown(db, cfg, person)["days"]
    days = {day: {"unknown": [row["up"], row["down"]]} for day, row in daily.items()}
    records = state.daily_query(
        db,
        cfg,
        """SELECT day,service,sum(uploaded),sum(downloaded) FROM days CROSS JOIN service_usage
           WHERE person=? AND stamp>=lo AND stamp<hi AND service!='unknown'
           GROUP BY day,service""",
        person,
    )
    for stamp, service, up, down in records:
        if service not in LABELS:  # Retired services remain unclassified.
            continue
        day = date.fromisoformat(stamp)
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
    return {None: entries(cycle), **{day: entries(totals) for day, totals in days.items()}}
