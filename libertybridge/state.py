"""Local data model. One connection and transaction per operation."""

import hashlib
import json
import os
import sqlite3
import time
from contextlib import contextmanager
from dataclasses import asdict
from datetime import UTC, date, datetime, timedelta
from decimal import Decimal
from functools import lru_cache
from pathlib import Path
from zoneinfo import ZoneInfo

from . import site
from .billing import GB, Plan, cycle_bounds, remaining
from .ipconfig import IPConfig
from .terms import DEFAULT_TERMS

HERE = Path(__file__).resolve().parent
SCHEMA_VERSION = 30


def now():
    return datetime.now(UTC).replace(microsecond=0).isoformat()


def digest(s):
    return hashlib.sha256(s.encode()).hexdigest()


def location():
    return Path(os.environ.get("LIBERTYBRIDGE_DATA", "data")).resolve() / "libertybridge.sqlite3"


LOCK_SECONDS = 8


def _begin_write(db):
    """Check frequently for a gap between writes from other portal processes.

    SQLite's default backoff can sleep through many short commits in a row.
    Only retry acquiring a fresh transaction, never its body or commit.
    """
    deadline = time.monotonic() + LOCK_SECONDS
    db.execute("PRAGMA busy_timeout=0")
    while True:
        try:
            db.execute("BEGIN IMMEDIATE")
            break
        except sqlite3.OperationalError as exc:
            if exc.sqlite_errorcode != sqlite3.SQLITE_BUSY or time.monotonic() >= deadline:
                raise
            time.sleep(0.002)
    db.execute(f"PRAGMA busy_timeout={LOCK_SECONDS * 1000}")


@contextmanager
def database(write=False):
    db = sqlite3.connect(location(), timeout=LOCK_SECONDS)
    db.row_factory = sqlite3.Row
    try:
        db.execute("PRAGMA foreign_keys = ON")
        # REPLACE must also fire the old ledger row's DELETE trigger.
        db.execute("PRAGMA recursive_triggers = ON")
        if write:
            _begin_write(db)
        else:
            db.execute("BEGIN")
        yield db
        db.commit()
    finally:
        db.close()


def init():
    """Initialize new installations and migrate existing databases atomically."""
    location().parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    with database(write=True) as db:
        db.executescript("BEGIN IMMEDIATE;\n" + (HERE / "schema.sql").read_text())
        if db.execute("PRAGMA user_version").fetchone()[0] < 2:
            for table in ("accounts", "people"):
                for col in ("first_name", "middle_name", "last_name"):
                    db.execute(f"ALTER TABLE {table} ADD COLUMN {col} TEXT NOT NULL DEFAULT ''")
            db.execute("ALTER TABLE settings ADD COLUMN services TEXT NOT NULL DEFAULT '[]'")
            db.execute("ALTER TABLE settings ADD COLUMN ipconfig TEXT")
            db.execute("DELETE FROM sessions WHERE operator IS NOT NULL")
            db.execute("DROP TABLE IF EXISTS tickets")
            current = db.execute("SELECT * FROM terms ORDER BY version DESC LIMIT 1").fetchone()
            if (
                current
                and digest(current["body"])
                == "468a54d24234609a4e3d5ebe0c824d465b9560eac0ef8a75e339f041e6d5b185"
            ):
                db.execute(
                    "INSERT INTO terms(vessel,body,published) VALUES(?,?,?)",
                    (current["vessel"], DEFAULT_TERMS, now()),
                )
                db.execute(
                    "INSERT INTO audit(stamp,actor,event) VALUES(?,?,?)",
                    (now(), "upgrade", "Replaced bundled agreement with a new version"),
                )
            db.execute("PRAGMA user_version=2")
        legacy = db.execute("PRAGMA user_version").fetchone()[0] < 3
        if legacy:
            for table in ("accounts", "people"):
                db.execute(
                    f"ALTER TABLE {table} ADD COLUMN is_sample INTEGER NOT NULL DEFAULT 0 CHECK(is_sample IN (0,1))"
                )
            db.execute(
                "ALTER TABLE accounts ADD COLUMN administrator TEXT COLLATE NOCASE REFERENCES administrators(username)"
            )
            db.execute("CREATE UNIQUE INDEX linked_admin ON accounts(patrol,administrator)")
            db.execute("ALTER TABLE settings ADD COLUMN patrol_started TEXT")
            db.execute("ALTER TABLE settings ADD COLUMN last_account INTEGER NOT NULL DEFAULT 0")
            db.execute("ALTER TABLE audit ADD COLUMN patrol INTEGER")
            previous = 0
            started = None
            for row in db.execute(
                "SELECT id,stamp,event FROM audit WHERE event LIKE 'Ended patrol %. Crew access revoked and accounts archived.' ORDER BY id"
            ).fetchall():
                number = row["event"].split(".")[0].split()[-1]
                if number.isdecimal():
                    db.execute(
                        "UPDATE audit SET patrol=? WHERE id>? AND id<=?",
                        (int(number), previous, row["id"]),
                    )
                    previous, started = row["id"], row["stamp"]
            db.execute(
                """UPDATE settings SET patrol_started=coalesce(?,(SELECT min(created) FROM accounts WHERE patrol=settings.patrol),?),
                          last_account=(SELECT coalesce(max(id),0) FROM accounts)""",
                (started, now()),
            )
            db.execute(
                "UPDATE audit SET patrol=(SELECT patrol FROM settings) WHERE id>?", (previous,)
            )
            db.execute("PRAGMA user_version=3")
        if db.execute("PRAGMA user_version").fetchone()[0] < 4:
            from . import collector

            collector.initialize(db)
            db.execute("PRAGMA user_version=4")
        if db.execute("PRAGMA user_version").fetchone()[0] < 5:
            from . import attribution, collector

            attribution.initialize(db)
            collector.migrate_patrols(db)
            db.execute("PRAGMA user_version=5")
        if db.execute("PRAGMA user_version").fetchone()[0] < 6:
            # schema.sql built the covering index in this same transaction.
            db.execute("DROP INDEX IF EXISTS time_index")
            db.execute("PRAGMA user_version=6")
        if db.execute("PRAGMA user_version").fetchone()[0] < 7:
            # schema.sql adds the passive ledger and an initially inert mode row.
            db.execute("PRAGMA user_version=7")
        if db.execute("PRAGMA user_version").fetchone()[0] < 8:
            from . import policy_events, unassigned

            policy_events.initialize(db)

            unassigned.initialize(db)
            db.execute("PRAGMA user_version=8")
        if db.execute("PRAGMA user_version").fetchone()[0] < 9:
            # Existing site estimates overlap service totals. Keep them apart
            # from new IP counts that belong exclusively to the 'site' bucket.
            columns = {row[1] for row in db.execute("PRAGMA table_info(personal_sites)")}
            for name in ("site_up", "site_down"):
                if name not in columns:
                    db.execute(
                        f"ALTER TABLE personal_sites ADD COLUMN {name} INTEGER NOT NULL DEFAULT 0"
                    )
            db.execute("PRAGMA user_version=9")
        if db.execute("PRAGMA user_version").fetchone()[0] < 10:
            # schema.sql adds manual registrations. Existing browser links stay intact.
            db.execute("PRAGMA user_version=10")
        if db.execute("PRAGMA user_version").fetchone()[0] < 11:
            # schema.sql adds captive portal settings, initially off in every internet mode.
            db.execute("PRAGMA user_version=11")
        if db.execute("PRAGMA user_version").fetchone()[0] < 12:
            # Leave traffic state and grants unconfirmed until the workers report.
            columns = {row[1] for row in db.execute("PRAGMA table_info(traffic_state)")}
            additions = {
                "capture_seq": "INTEGER NOT NULL DEFAULT 0",
                "management_address": "TEXT NOT NULL DEFAULT ''",
                "granted_devices": "INTEGER NOT NULL DEFAULT 0",
                "granted_infrastructure": "INTEGER NOT NULL DEFAULT 0",
                "grant_state": "TEXT NOT NULL DEFAULT 'unknown'",
            }
            for name, declaration in additions.items():
                if name not in columns:
                    db.execute(f"ALTER TABLE traffic_state ADD COLUMN {name} {declaration}")
            db.execute("PRAGMA user_version=12")
        if db.execute("PRAGMA user_version").fetchone()[0] < 13:
            from . import portal_settings

            portal_settings.migrate(db)
            columns = {row[1] for row in db.execute("PRAGMA table_info(traffic_state)")}
            for name in ("counter_fault", "counter_gaps"):
                if name not in columns:
                    db.execute(
                        f"ALTER TABLE traffic_state ADD COLUMN {name} INTEGER NOT NULL DEFAULT 0"
                    )
            db.execute("PRAGMA user_version=13")
        if db.execute("PRAGMA user_version").fetchone()[0] < 14:
            # schema.sql creates the shared warning settings, reviews and minute totals.
            # Legacy unsupported frame counts have no reliable observation time.
            if not any(
                r[1] == "last_unsupported" for r in db.execute("PRAGMA table_info(traffic_state)")
            ):
                db.execute(
                    "ALTER TABLE traffic_state ADD COLUMN last_unsupported INTEGER NOT NULL DEFAULT 0"
                )
            db.execute("PRAGMA user_version=14")
        if db.execute("PRAGMA user_version").fetchone()[0] < 15:
            # The v17 migration handles denials from both sides of v15.
            db.execute("PRAGMA user_version=15")
        if db.execute("PRAGMA user_version").fetchone()[0] < 16:
            columns = {row[1] for row in db.execute("PRAGMA table_info(device_conflicts)")}
            for column in ("previous_account", "new_account"):
                if column not in columns:
                    db.execute(f"ALTER TABLE device_conflicts ADD COLUMN {column} INTEGER")
            # Keep every verified registration and its sessions. Older unmatched
            # browsers have no proven attachment or sign-in order.
            db.execute("""INSERT OR IGNORE INTO device_signins(device)
                          SELECT device FROM traffic_links""")
            db.execute("""INSERT OR IGNORE INTO device_owners(vlan,mac,device,seq)
                          SELECT vlan,mac,device,seq FROM traffic_links JOIN device_signins USING(device)""")
            db.execute("PRAGMA user_version=16")
        if db.execute("PRAGMA user_version").fetchone()[0] < 17:
            from . import account_removal

            account_removal.migrate(db)
            db.execute("PRAGMA user_version=17")
        if db.execute("PRAGMA user_version").fetchone()[0] < 18:
            from . import policy_events, reset_requests

            policy_events.initialize(db)
            reset_requests.initialize(db)
            # An old disabled operator may still have an active personal row.
            # Preserve any separate, personal suspension of an enabled operator.
            db.execute("""UPDATE accounts SET status='suspended'
                          WHERE patrol=(SELECT patrol FROM settings) AND status='active'
                          AND administrator IN (SELECT username FROM administrators WHERE enabled=0)""")
            db.execute("PRAGMA user_version=18")
        if db.execute("PRAGMA user_version").fetchone()[0] < 19:
            from . import policies, policy_events

            policies.initialize(db)
            policy_events.initialize(db)
            db.execute("PRAGMA user_version=19")
        if db.execute("PRAGMA user_version").fetchone()[0] < 20:
            from . import policies

            policies.migrate_lists(db)
            db.execute("PRAGMA user_version=20")
        if db.execute("PRAGMA user_version").fetchone()[0] < 21:
            # schema.sql adds warning history. Earlier reviews have no recorded amounts.
            db.execute("PRAGMA user_version=21")
        if db.execute("PRAGMA user_version").fetchone()[0] < 22:
            # An old in-flight request has no reliable record of the approval
            # state at sign-in. Apply the hardware-only check conservatively.
            if not any(
                r[1] == "pending" for r in db.execute("PRAGMA table_info(traffic_requests)")
            ):
                db.execute(
                    "ALTER TABLE traffic_requests ADD COLUMN pending INTEGER NOT NULL DEFAULT 0"
                )
                db.execute("UPDATE traffic_requests SET pending=1")
            db.execute("PRAGMA user_version=22")
        if db.execute("PRAGMA user_version").fetchone()[0] < 23:
            from . import policies

            policies.migrate_defaults(db, 23)
            db.execute("PRAGMA user_version=23")
        if db.execute("PRAGMA user_version").fetchone()[0] < 24:
            from . import usage_totals

            usage_totals.rebuild(db)
            db.execute("PRAGMA user_version=24")
        if db.execute("PRAGMA user_version").fetchone()[0] < 25:
            # The new diagnostic table starts empty. Minutes cannot reconstruct polls.
            db.execute("PRAGMA user_version=25")
        if db.execute("PRAGMA user_version").fetchone()[0] < 26:
            # schema.sql creates optional schedules. No existing account opts in.
            db.execute("PRAGMA user_version=26")
        if db.execute("PRAGMA user_version").fetchone()[0] < 27:
            # New and existing installations only project outage credits by default.
            # Older polls still describe rates, but can't rule out unassigned replies.
            if "unassigned_down" not in {
                r[1] for r in db.execute("PRAGMA table_info(outage_polls)")
            }:
                db.execute(
                    "ALTER TABLE outage_polls ADD COLUMN unassigned_down INTEGER "
                    "CHECK(unassigned_down IN (0,1))"
                )
            db.execute("PRAGMA user_version=27")
        if db.execute("PRAGMA user_version").fetchone()[0] < 28:
            from . import usage_events

            if db.execute("SELECT 1 FROM usage_events WHERE kind='rapid' LIMIT 1").fetchone():
                usage_events.restore_rapid(db, config(db))
            db.execute("PRAGMA user_version=28")
        if db.execute("PRAGMA user_version").fetchone()[0] < 29:
            # Existing checkpoints predate verified shutdown readings.
            db.execute("PRAGMA user_version=29")
        if db.execute("PRAGMA user_version").fetchone()[0] < 30:
            # Preserve earlier estimates. NULL means infrastructure replies
            # were not measured and the interval can never authorize a credit.
            if "infrastructure_down" not in {
                r[1] for r in db.execute("PRAGMA table_info(outage_polls)")
            }:
                db.execute(
                    "ALTER TABLE outage_polls ADD COLUMN infrastructure_down INTEGER "
                    "CHECK(infrastructure_down IN (0,1))"
                )
            db.execute("PRAGMA user_version=30")
        if legacy:
            from .patrols import migrate_archives

            migrate_archives(db)
        if not db.execute("SELECT 1 FROM settings").fetchone():
            # Defaults apply only when there is no installation to preserve.
            vessel = site.DEFAULT_VESSEL
            db.execute(
                "INSERT INTO settings(id,vessel,plan,patrol_started) VALUES(1,?,?,?)",
                (vessel, json.dumps(asdict(Plan())), now()),
            )
            db.execute("INSERT INTO terms VALUES(1,?,?,?)", (vessel, DEFAULT_TERMS, now()))


def audit(db, operator, event):
    db.execute(
        "INSERT INTO audit(stamp,actor,event,patrol) VALUES(?,?,?,(SELECT patrol FROM settings))",
        (now(), operator, event),
    )


def config(db):
    settings = dict(db.execute("SELECT * FROM settings").fetchone())
    plan = Plan(**json.loads(settings.pop("plan")))
    settings["services"] = site.load_services(settings["services"])
    settings["ipconfig"] = (
        IPConfig.from_json(settings["ipconfig"]) if settings["ipconfig"] else None
    )
    settings["interface"] = ""
    current = db.execute("SELECT * FROM terms ORDER BY version DESC LIMIT 1").fetchone()
    as_of = datetime.now(UTC)
    start, end = cycle_bounds(plan, as_of)
    return dict(
        **settings,
        plan=plan,
        terms=current,
        start=start.isoformat(),
        end=end.isoformat(),
        as_of=as_of,
    )


def totals(db, cfg, person=None):
    sql = """SELECT COALESCE(SUM(uploaded),0) AS up, COALESCE(SUM(downloaded),0) AS down
             FROM usage WHERE stamp>=? AND stamp<?"""
    params = [cfg["start"], cfg["end"]]
    if person is not None:
        sql += " AND person=?"
        params.append(person)
    return dict(db.execute(sql, params).fetchone())


def allowance(cfg, account):
    return {
        "standard": cfg["plan"].allowance_bytes,
        "custom": account["custom_bytes"],
        "unlimited": None,
    }[account["quota_mode"]]


def balance(db, cfg, account):
    from . import outage_credits

    t = totals(db, cfg, account["person"]) if account["person"] else {"up": 0, "down": 0}
    credited = outage_credits.applied(db, cfg, account["person"]) if t["up"] else 0
    return balance_from_totals(cfg, account, t["up"], t["down"], credited)


def charged_bytes(up, down, credited):
    """Outage credits may reduce uploads only, even after a change of plan dates."""
    return max(0, up - credited) + down


def balance_from_totals(cfg, account, up, down, credited=0):
    """Keep both raw directions for service attribution. Only the allowance changes."""
    limit = allowance(cfg, account)
    used = charged_bytes(up, down, credited)
    result = dict(
        up=up, down=down, used=used, limit=limit, left=remaining(limit, used - down, down)
    )
    if used < up + down:
        result["credited"] = up + down - used
    return result


def gigabytes(amount):
    return f"{Decimal(amount) / GB:,.2f}"


@lru_cache(maxsize=32)
def day_ranges(zone_name, start, end):
    """Indexable UTC ranges for provider days. Cache only calendar boundaries."""
    zone = ZoneInfo(zone_name)
    start = datetime.fromisoformat(start)
    end = datetime.fromisoformat(end)
    day = start.astimezone(zone).date()
    ranges = []
    lower = start
    while lower < end:
        tomorrow = day + timedelta(days=1)
        upper = min(end, datetime.combine(tomorrow, datetime.min.time(), zone).astimezone(UTC))
        if upper > lower:
            ranges.append((day.isoformat(), lower.isoformat(), upper.isoformat()))
            lower = upper
        day = tomorrow
    return tuple(ranges)


def _period_query(db, ranges, sql, *params):
    # SQL is a fixed query from the caller. Keep all dates and keys parameterized.
    values = ",".join(["(?,?,?)"] * len(ranges))
    prefix = f"WITH days(day,lo,hi) AS (VALUES {values}) "
    boundaries = (x for row in ranges for x in row)
    return db.execute(prefix + sql, (*boundaries, *params))


def daily_query(db, cfg, sql, *params):
    return _period_query(db, day_ranges(cfg["plan"].zone, cfg["start"], cfg["end"]), sql, *params)


def device_periods(db, person, ranges, *, include_credits=False):
    """Aggregate [lo, hi) UTC ranges. A null device marks an account-wide credit."""
    query = """SELECT day, device, sum(uploaded), sum(downloaded)
               FROM days CROSS JOIN usage
               WHERE person=? AND stamp>=lo AND stamp<hi GROUP BY day,device"""
    params = [person]
    if include_credits:
        query += """ UNION ALL SELECT day, NULL, sum(uploaded), 0
                     FROM days CROSS JOIN outage_credits
                     WHERE person=? AND stamp>=lo AND stamp<hi GROUP BY day"""
        params.append(person)
    return _period_query(db, ranges, query, *params)


def device_totals(db, cfg, person):
    """Read just the cycle totals when a caller does not need a pace graph."""
    rows = device_periods(db, person, ((0, cfg["start"], cfg["end"]),))
    return {device: up + down for _, device, up, down in rows}


def breakdown(db, cfg, person):
    """Group in SQLite so the portal only materializes one row per day and device."""
    days = {}
    devices = {}
    ranges = day_ranges(cfg["plan"].zone, cfg["start"], cfg["end"])
    for stamp, device, up, down in device_periods(db, person, ranges):
        day = date.fromisoformat(stamp)
        entry = days.setdefault(day, {"up": 0, "down": 0, "total": 0})
        entry["up"] += up
        entry["down"] += down
        entry["total"] += up + down
        devices[device] = devices.get(device, 0) + up + down
    return dict(days=dict(sorted(days.items(), reverse=True)), devices=devices)


def volume(n):
    if n == 0 or n >= GB:
        return gigabytes(n) + " GB"
    if n >= 1_000_000:
        return f"{n / 1_000_000:,.2f} MB"
    return f"{n:,} bytes"
