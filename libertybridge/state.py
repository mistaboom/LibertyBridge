"""Local data model. One connection and transaction per operation."""

import hashlib
import json
import os
import sqlite3
from contextlib import contextmanager
from dataclasses import asdict
from datetime import UTC, datetime
from decimal import Decimal
from pathlib import Path

from . import site
from .billing import GB, Plan, cycle_bounds, remaining
from .ipconfig import IPConfig
from .terms import DEFAULT_TERMS

HERE = Path(__file__).resolve().parent


def now():
    return datetime.now(UTC).replace(microsecond=0).isoformat()


def digest(s):
    return hashlib.sha256(s.encode()).hexdigest()


def location():
    return Path(os.environ.get("LIBERTYBRIDGE_DATA", "data")).resolve() / "libertybridge.sqlite3"


@contextmanager
def database(write=False):
    db = sqlite3.connect(location(), timeout=8)
    db.row_factory = sqlite3.Row
    try:
        db.execute("PRAGMA foreign_keys = ON")
        db.execute("BEGIN IMMEDIATE" if write else "BEGIN")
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
            db.execute("UPDATE settings SET services=?", (site.DEFAULT_SERVICES,))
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
        if legacy:
            from .patrols import migrate_archives

            migrate_archives(db)
        if not db.execute("SELECT 1 FROM settings").fetchone():
            vessel = "Crew network"
            db.execute(
                "INSERT INTO settings(id,vessel,plan,services,patrol_started) VALUES(1,?,?,?,?)",
                (vessel, json.dumps(asdict(Plan())), "[]", now()),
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
    limit = allowance(cfg, account)
    t = totals(db, cfg, account["person"]) if account["person"] else {"up": 0, "down": 0}
    return dict(
        **t, used=t["up"] + t["down"], limit=limit, left=remaining(limit, t["up"], t["down"])
    )


def gigabytes(amount):
    return f"{Decimal(amount) / GB:,.2f}"


def breakdown(db, cfg, person):
    """Group the current cycle by provider calendar day and registered device."""
    from zoneinfo import ZoneInfo

    zone = ZoneInfo(cfg["plan"].zone)
    days = {}
    devices = {}
    for row in db.execute(
        """
        SELECT stamp,device,uploaded,downloaded FROM usage
        WHERE person=? AND stamp>=? AND stamp<? ORDER BY stamp DESC
        """,
        (person, cfg["start"], cfg["end"]),
    ):
        day = datetime.fromisoformat(row["stamp"]).astimezone(zone).date()
        entry = days.setdefault(day, {"up": 0, "down": 0, "total": 0})
        entry["up"] += row["uploaded"]
        entry["down"] += row["downloaded"]
        n = row["uploaded"] + row["downloaded"]
        entry["total"] += n
        devices[row["device"]] = devices.get(row["device"], 0) + n
    return dict(days=days, devices=devices)


def volume(n):
    if n == 0 or n >= GB:
        return gigabytes(n) + " GB"
    if n >= 1_000_000:
        return f"{n / 1_000_000:,.2f} MB"
    return f"{n:,} bytes"
