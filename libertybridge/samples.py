"""Opt-in synthetic crew and usage for exercising the current patrol.

Call inside state.database(write=True). As with regular registration and review,
the caller owns the transaction, including rollback on any error.
"""

import secrets
from dataclasses import dataclass
from datetime import datetime, timedelta
from zoneinfo import ZoneInfo

from . import accounts, attribution, identity, meter, state
from .identity import check


@dataclass(frozen=True)
class Scenario:
    username: str
    first: str
    middle: str
    percent_used: int
    status: str = "active"
    mode: str = "standard"
    custom_gb: str = ""
    phone_service: str = "instagram"


# First and last names match for the pending and standard accounts so an
# operator can practice distinguishing two people by their middle names.
CREW = (
    Scenario("test_standard", "Riley", "Alex", 38),
    Scenario("test_near", "Casey", "", 97, phone_service="facebook"),
    Scenario("test_over", "Avery", "Morgan", 106),
    Scenario("test_unlimited", "Kai", "", 152, mode="unlimited", phone_service="whatsapp"),
    Scenario("test_custom", "Devon", "Lee", 58, mode="custom", custom_gb="12.50"),
    Scenario("test_suspended", "Taylor", "", 26, status="suspended"),
    Scenario("test_pending", "Riley", "Jordan", 0, status="pending"),
)
_REVIEWER = "Test generator"


def _usage(db, cfg, account, scenario):
    quota = state.balance(db, cfg, account)["limit"]
    if quota is None:
        quota = cfg["plan"].allowance_bytes
    used = quota * scenario.percent_used // 100
    phone = used * 3 // 5
    stamp = state.now()
    check(cfg["start"] <= stamp < cfg["end"], "Billing cycle changed. Refresh and retry.", 409)
    batch = []
    for name, amount in (("Test phone", phone), ("Test laptop", used - phone)):
        device = accounts.bind_browser(db, account["id"], secrets.token_hex(32), name)
        upload = amount // 8
        batch.append(
            meter.Sample(
                account["person"], device, datetime.fromisoformat(stamp), upload, amount - upload
            )
        )
    meter.import_usage(db, batch)
    # Demonstrate partial coverage without adding a single byte to the ledger.
    shares = ({scenario.phone_service: 80}, {"youtube": 55, "netflix": 28})
    for reading, split in zip(batch, shares, strict=True):
        amounts = {
            key: (reading.uploaded * percent // 100, reading.downloaded * percent // 100)
            for key, percent in split.items()
        }
        attribution.attach(db, reading.person, reading.device, reading.stamp, amounts)


def _enroll(db, cfg, scenario):
    profile = identity.registration(
        dict(
            username=scenario.username,
            first_name=scenario.first,
            middle_name=scenario.middle,
            last_name="Test",
        )
    )
    # No common credential or generated plaintext is retained or returned.
    password = secrets.token_urlsafe(32)
    account = accounts.register(
        db,
        cfg,
        dict(
            profile,
            password=password,
            confirm=password,
            agree="yes",
            version=str(cfg["terms"]["version"]),
            method="typed",
            typed=profile["full_name"],
        ),
        sample=True,
    )
    uid = account["id"]
    if scenario.status == "pending":
        return
    # Always create a fresh test identity. Never attach usage to a namesake.
    accounts.review(
        db, cfg, _REVIEWER, dict(id=uid, action="approve", verified="yes", person="new")
    )
    if scenario.mode != "standard":
        accounts.review(
            db,
            cfg,
            _REVIEWER,
            dict(id=uid, action="quota", mode=scenario.mode, amount=scenario.custom_gb),
        )
    approved = db.execute("SELECT * FROM accounts WHERE id=?", (uid,)).fetchone()
    _usage(db, cfg, approved, scenario)
    if scenario.status == "suspended":
        accounts.review(db, cfg, _REVIEWER, dict(id=uid, action="suspend"))


def _current(db, cfg):
    check(
        db.execute("SELECT patrol FROM settings WHERE id=1").fetchone()[0] == cfg["patrol"],
        "The patrol changed. Refresh and retry.",
        409,
    )


def create(db, cfg, operator) -> list[str]:
    """Register the sample roster once. Refuse collisions before creating any accounts."""
    _current(db, cfg)
    usernames = [s.username for s in CREW]
    existing = db.execute(
        """SELECT username,is_sample FROM accounts WHERE patrol=?
           UNION ALL SELECT lower(username),0 FROM administrators""",
        (cfg["patrol"],),
    ).fetchall()
    check(not any(a["is_sample"] for a in existing), "Test crew already exists.", 409)
    check(
        not any(a["username"] in usernames for a in existing),
        "A test username is already in use. No test accounts were created.",
        409,
    )
    check(cfg["plan"].allowance_bytes > 0, "Set a positive allowance before adding test crew.")
    for scenario in CREW:
        _enroll(db, cfg, scenario)
    state.audit(db, operator, f"Created {len(usernames)} test accounts with synthetic usage.")
    return usernames


def clear(db, cfg, operator) -> int:
    """Remove current sample records by ID. Preserve the audit trail and shared history."""
    _current(db, cfg)
    crew = db.execute(
        """SELECT a.id,a.record_person AS person,p.is_sample AS test_person
             FROM account_records a LEFT JOIN people p ON p.id=a.record_person
            WHERE a.patrol=? AND a.is_sample=1 AND a.administrator IS NULL""",
        (cfg["patrol"],),
    ).fetchall()
    check(
        all(a["person"] is None or a["test_person"] for a in crew),
        "A test account is linked to a crew identity. Review it before removing test data.",
        409,
    )
    for account in crew:
        uid, person = account["id"], account["person"]
        db.execute(
            "DELETE FROM usage WHERE person=? AND device IN (SELECT id FROM devices WHERE account=?)",
            (person, uid),
        )
        for table in ("sessions", "password_setup", "acceptance", "devices"):
            db.execute(f"DELETE FROM {table} WHERE account=?", (uid,))
        db.execute("DELETE FROM accounts WHERE id=?", (uid,))
        db.execute(
            """DELETE FROM people WHERE id=? AND is_sample=1
                  AND NOT EXISTS (SELECT 1 FROM account_records WHERE record_person=people.id)
                  AND NOT EXISTS (SELECT 1 FROM admin_people WHERE person=people.id)
                  AND NOT EXISTS (SELECT 1 FROM usage WHERE person=people.id)""",
            (person,),
        )
    if crew:
        state.audit(db, operator, f"Removed {len(crew)} test accounts and their usage.")
    return len(crew)


def service_report(cfg):
    """An example crew dashboard built in memory without a registration or ledger."""
    zone = ZoneInfo(cfg["plan"].zone)
    today = cfg["as_of"].astimezone(zone).date()
    first = datetime.fromisoformat(cfg["start"]).astimezone(zone).date()
    # Per-day upload and download amounts in decimal MB, most recent day first.
    days = (
        {"whatsapp": (240, 700), "youtube": (120, 2200), "unknown": (105, 610)},
        {"instagram": (1320, 14680), "facebook": (60, 850), "unknown": (350, 1620)},
        {"netflix": (25, 3075), "youtube": (180, 1730), "whatsapp": (180, 375)},
    )
    return attribution.summarize(
        {
            today - timedelta(days=i): {
                key: (up * 10**6, down * 10**6) for key, (up, down) in amounts.items()
            }
            for i, amounts in enumerate(days)
            if today - timedelta(days=i) >= first
        }
    )
