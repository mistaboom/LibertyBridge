"""Advisory inbox thresholds and shared reviews, independent of quota enforcement."""

import re
from dataclasses import dataclass
from decimal import Decimal

from . import recent_usage, state
from .data_amounts import capacity, gb_input
from .identity import check

_FIELDS = {
    "rapid-use": ("rapid_mode", "rapid_gb", "minutes"),
    "allowance": ("near_mode", "percent"),
}


@dataclass(frozen=True, slots=True)
class Settings:
    revision: int
    percent: int | None
    rapid_bytes: int | None
    minutes: int

    def form(self, section=None):
        amount = gb_input(self.rapid_bytes) if self.rapid_bytes else ""
        values = {
            "percent": str(self.percent or ""),
            "rapid_mode": "on" if self.rapid_bytes else "off",
            "rapid_gb": amount,
            "minutes": str(self.minutes),
        }
        if section is None:
            # Tabs opened before the cards were separated submit both settings.
            return {"previous": str(self.revision), **values}
        values["near_mode"] = "on" if self.percent else "off"
        fields = {key: values[key] for key in _FIELDS[section]}
        # A change on one card must not invalidate an open draft on the other.
        previous = state.digest(repr((section, fields)))
        return {"section": section, "previous": previous, **fields}

    def cards(self, draft=None):
        """Restore only the editable fields of the submitted card on an HTML retry."""
        cards = {section: self.form(section) for section in _FIELDS}
        if draft:
            for section, fields in _FIELDS.items():
                if draft.get("section", section) == section:
                    cards[section].update({key: draft[key] for key in fields if key in draft})
            if "section" not in draft:
                cards["allowance"]["near_mode"] = "on" if draft.get("percent") else "off"
                if "rapid_mode" not in draft:
                    cards["rapid-use"]["rapid_mode"] = "on" if draft.get("rapid_gb") else "off"
        return cards


def read(db):
    return Settings(
        *db.execute(
            "SELECT revision,percent,rapid_bytes,minutes FROM usage_warning_settings WHERE id=1"
        ).fetchone()
    )


def _near_limit(form):
    percent = form["percent"].strip()
    mode = form.get("near_mode", "on" if percent else "off")
    check(mode in ("on", "off"), "Choose On or Off for near-limit alerts.")
    if mode == "off":
        return None
    check(re.fullmatch(r"[1-9][0-9]?", percent), "Enter a whole percentage from 1 to 99.")
    return int(percent)


def _rapid_use(form):
    amount, minutes = form["rapid_gb"].strip(), form["minutes"].strip()
    mode = form.get("rapid_mode", "on" if amount else "off")
    check(mode in ("on", "off"), "Choose On or Off for rapid use alerts.")
    if mode == "off":
        amount = ""
    else:
        check(amount, "Enter a data threshold in GB to enable rapid use alerts.")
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
    return (capacity(amount, "GB") if amount else None), int(minutes)


def save(db, operator, form):
    current = read(db)
    section = form.get("section")
    check(section is None or section in _FIELDS, "Choose a usage alert to edit.")
    check(
        form.get("previous") == current.form(section)["previous"],
        "Another administrator changed these settings. Reload the usage alerts page before editing.",
        409,
    )
    required = _FIELDS.get(section, ("percent", "rapid_gb", "minutes"))
    check(all(key in form for key in required), "Check the usage alert settings.")
    percent = current.percent
    rapid, minutes = current.rapid_bytes, current.minutes
    if section != "rapid-use":
        percent = _near_limit(form)
    if section != "allowance":
        rapid, minutes = _rapid_use(form)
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
            if kind == "rapid":
                db.execute("DELETE FROM rapid_inbox")
    near = f"{percent}%" if percent else "off"
    burst = f"{gb_input(rapid)} GB in {minutes} min" if rapid else "off"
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
    event_id: int | None = None
    triggered_at: str | None = None


def active_members(db, cfg):
    """Common projection for the meter and Inbox summaries without a full directory."""
    return db.execute(
        """SELECT id,full_name,username,person,status,is_sample,quota_mode,custom_bytes
           FROM accounts WHERE patrol=? AND status='active' AND is_sample=0""",
        (cfg["patrol"],),
    )


def warning_scope(cfg, limit):
    return f"{cfg['patrol']}|{cfg['start']}|{limit}"


def pending(db, cfg, members, settings, *, people=None, live_only=False):
    """Current warnings by account. A review only covers the same condition."""
    active = [
        m
        for m in members
        if m["status"] == "active"
        and not m["is_sample"]
        and (people is None or m["person"] in people)
    ]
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

    def add(member, kind, used, limit, activity=None, episode=None, *, retained=False):
        uid = member["id"]
        scope = warning_scope(cfg, limit)
        previous, when = reviews.get((uid, kind), (None, None))
        if scope == previous and (kind != "rapid" or 0 <= now - when < settings.minutes * 60):
            return
        # A stale tab must not acknowledge a different account, allowance, cycle,
        # threshold or repeat burst. Usage itself changes with each poll.
        identity = f"{scope}|{uid}|{kind}|{settings.revision}|{when}"
        if episode is not None:
            identity += f"|{episode['event']}|{episode['observed']}"
        key = state.digest(identity)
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
                event_id=episode["event"] if episode is not None else None,
                triggered_at=episode["observed"] if retained else None,
            )
        )

    capped = [m for m in active if m["quota_mode"] != "unlimited"]
    if capped:
        totals = None
        if "balance" not in capped[0].keys():
            from . import accounts

            totals = accounts.cycle_usage(db, cfg, capped_only=True, people=people)
        for member in capped:
            used = member["balance"]["used"] if totals is None else totals.get(member["id"], 0)
            limit = state.allowance(cfg, member)
            if used and used >= limit:
                add(member, "over", used, limit)
            elif limit and settings.percent and used * 100 >= limit * settings.percent:
                add(member, "near", used, limit)
    if settings.rapid_bytes:
        from . import usage_events

        recent = recent_usage.activity(db, cfg, settings.minutes, people=people)
        saved = {} if live_only else usage_events.pending_rapid(db, cfg, settings)
        for member in active:
            entry = recent.get(member["person"])
            episode = saved.get(member["id"])
            if entry and entry.used >= settings.rapid_bytes:
                # A new burst may be visible before its first history write.
                current = episode
                if episode and (
                    not episode["active"]
                    or not usage_events.same_burst(episode, entry, settings.minutes)
                ):
                    current = None
                add(member, "rapid", entry.used, settings.rapid_bytes, entry, current)
            elif episode:
                recorded = None
                if episode["minute"] is not None:
                    recorded = recent_usage.Activity(
                        episode["uploaded"], episode["downloaded"], episode["minute"]
                    )
                add(
                    member,
                    "rapid",
                    int(episode["used"]),
                    settings.rapid_bytes,
                    recorded,
                    episode,
                    retained=True,
                )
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
    people = (member["person"],) if member else ()
    current = pending(db, cfg, members, settings, people=people)
    warning = next((w for w in current if w.kind == form.get("kind")), None)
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
