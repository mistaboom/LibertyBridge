"""Advisory inbox thresholds and shared reviews, independent of quota enforcement."""

import re
from dataclasses import dataclass
from decimal import Decimal

from . import recent_usage, state
from .data_amounts import capacity, gb_input
from .identity import check


@dataclass(frozen=True, slots=True)
class Settings:
    revision: int
    percent: int | None
    rapid_bytes: int | None
    minutes: int

    def form(self):
        amount = gb_input(self.rapid_bytes) if self.rapid_bytes else ""
        return {
            "previous": str(self.revision),
            "percent": str(self.percent or ""),
            "rapid_mode": "on" if self.rapid_bytes else "off",
            "rapid_gb": amount,
            "minutes": str(self.minutes),
        }


def read(db):
    return Settings(
        *db.execute(
            "SELECT revision,percent,rapid_bytes,minutes FROM usage_warning_settings WHERE id=1"
        ).fetchone()
    )


def save(db, operator, form):
    current = read(db)
    check(
        form.get("previous") == str(current.revision),
        "Another administrator changed these settings. Reload the usage alerts page before editing.",
        409,
    )
    check(
        all(field in form for field in ("percent", "rapid_gb", "minutes")),
        "Check the allowance, data amount and time window.",
    )
    percent, amount, minutes = (form[key].strip() for key in ("percent", "rapid_gb", "minutes"))
    # Older forms used a blank amount to turn rapid use off.
    mode = form.get("rapid_mode", "on" if amount else "off")
    check(mode in ("on", "off"), "Choose On or Off for rapid use alerts.")
    if mode == "off":
        amount = ""
    else:
        check(amount, "Enter a data threshold in GB to enable rapid use alerts.")
    check(
        not percent or re.fullmatch(r"[1-9][0-9]?", percent),
        "Enter a whole percentage from 1 to 99 or leave it blank.",
    )
    check(
        re.fullmatch(r"[0-9]{1,4}", minutes) and 1 <= int(minutes) <= recent_usage.MAX_MINUTES,
        f"Enter a time window of 1 to {recent_usage.MAX_MINUTES} whole minutes.",
    )
    if amount.startswith("."):
        amount = "0" + amount
    check(
        not amount
        or (re.fullmatch(r"[0-9]{1,5}(?:[.][0-9]{1,3})?", amount) and 0 < Decimal(amount) <= 10000),
        "Enter 0.001 to 10,000 GB with up to three decimal places.",
    )
    percent = int(percent) if percent else None
    rapid = capacity(amount, "GB") if amount else None
    minutes = int(minutes)
    if (percent, rapid, minutes) == (current.percent, current.rapid_bytes, current.minutes):
        return
    db.execute(
        """UPDATE usage_warning_settings SET percent=?, rapid_bytes=?, minutes=?,
                  revision=revision+1 WHERE id=1""",
        (percent, rapid, minutes),
    )
    for kind, changed in (
        ("near", percent != current.percent),
        ("rapid", (rapid, minutes) != (current.rapid_bytes, current.minutes)),
    ):
        if changed:
            db.execute("DELETE FROM usage_reviews WHERE kind=?", (kind,))
            db.execute("UPDATE usage_events SET active=0 WHERE active=1 AND kind=?", (kind,))
    near = f"{percent}%" if percent else "off"
    burst = f"{amount} GB in {minutes} min" if rapid else "off"
    state.audit(db, operator, f"Changed inbox warnings · allowance {near} · rapid use {burst}")


@dataclass(frozen=True, slots=True)
class Warning:
    account: int
    full_name: str
    username: str
    kind: str
    used: int
    limit: int
    scope: str
    token: str
    activity: recent_usage.Activity | None = None
    percent: int | None = None
    minutes: int | None = None


def pending(db, cfg, members, settings):
    """Current warnings by account. A review only covers the same condition."""
    active = [m for m in members if m["status"] == "active" and not m["is_sample"]]
    if not active:
        return []
    reviews = {
        (uid, kind): (scope, at)
        for uid, kind, scope, at in db.execute(
            "SELECT account,kind,scope,reviewed_at FROM usage_reviews"
        )
    }
    now = int(cfg["as_of"].timestamp())
    warnings = []

    def add(member, kind, used, limit, activity=None):
        uid = member["id"]
        scope = f"{cfg['patrol']}|{cfg['start']}|{limit}"
        previous, when = reviews.get((uid, kind), (None, None))
        if scope == previous and (kind != "rapid" or 0 <= now - when < settings.minutes * 60):
            return
        # A stale tab must not acknowledge a different account, allowance, cycle,
        # threshold or repeat burst. Usage itself changes with each poll.
        key = state.digest(f"{scope}|{uid}|{kind}|{settings.revision}|{when}")
        token = f"{key}.{now}" if kind == "rapid" else key
        warnings.append(
            Warning(
                account=uid,
                full_name=member["full_name"],
                username=member["username"],
                kind=kind,
                used=used,
                limit=limit,
                scope=scope,
                token=token,
                activity=activity,
                percent=settings.percent if kind == "near" else None,
                minutes=settings.minutes if kind == "rapid" else None,
            )
        )

    capped = [m for m in active if m["quota_mode"] != "unlimited"]
    if capped:
        totals = None
        if "balance" not in capped[0]:
            from . import accounts

            totals = accounts.cycle_usage(db, cfg)
        for member in capped:
            used = member["balance"]["used"] if totals is None else totals.get(member["id"], 0)
            limit = state.allowance(cfg, member)
            if used and used >= limit:
                add(member, "over", used, limit)
            elif limit and settings.percent and used * 100 >= limit * settings.percent:
                add(member, "near", used, limit)
    if settings.rapid_bytes:
        recent = recent_usage.activity(db, cfg, settings.minutes)
        for member in active:
            entry = recent.get(member["person"])
            if entry and entry.used >= settings.rapid_bytes:
                add(member, "rapid", entry.used, settings.rapid_bytes, entry)
    return warnings


def review(db, cfg, operator, form):
    """Recheck under the same write lock as the shared acknowledgment."""
    from . import usage_events

    settings = read(db)
    member = db.execute(
        """SELECT id,full_name,username,person,status,is_sample,quota_mode,custom_bytes FROM accounts
           WHERE patrol=? AND id=?""",
        (cfg["patrol"], form.get("id")),
    ).fetchone()
    members = [dict(member, balance=state.balance(db, cfg, member))] if member else []
    warning = next(
        (w for w in pending(db, cfg, members, settings) if w.kind == form.get("kind")), None
    )
    stale = "This warning changed or was already reviewed. Refresh the inbox."
    check(warning is not None, stale, 409)
    now = int(cfg["as_of"].timestamp())
    token = form.get("token", "")
    if warning.kind == "rapid":
        key, _, stamp = token.partition(".")
        check(
            key == warning.token.partition(".")[0]
            and re.fullmatch(r"[0-9]{1,12}", stamp)
            and 0 <= now - int(stamp) < settings.minutes * 60,
            stale,
            409,
        )
    else:
        check(token == warning.token, stale, 409)
    usage_events.review(db, cfg, warning, operator)
    db.execute(
        """INSERT INTO usage_reviews(account,kind,scope,reviewed_at) VALUES(?,?,?,?)
                  ON CONFLICT(account,kind) DO UPDATE SET scope=excluded.scope,reviewed_at=excluded.reviewed_at""",
        (warning.account, warning.kind, warning.scope, now),
    )
    label = {"near": "allowance warning", "over": "allowance reached", "rapid": "rapid use"}[
        warning.kind
    ]
    state.audit(db, operator, f"Reviewed {label} · account #{warning.account}")
