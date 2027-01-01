"""Session-scoped, read-only snapshots for visible portal regions.

All data comes from a single SQLite snapshot. Only the browser keeps revisions.
Release the snapshot before rendering even the largest directory or chart.
"""

import json
import secrets

from . import (
    accounts,
    admin_pages,
    attribution,
    charts,
    daily_budget,
    health,
    inbox,
    outage_credits,
    pace,
    portal_settings,
    state,
    traffic,
    upstream,
)
from .identity import check

_PARTS = {
    "dashboard": {"usage", "stats", "daily"},
    "overview": {"overview", "pace", "ranking", "totals"},
    "people": {"accounts"},
    "inbox": {"inbox"},
    "alerts": {"review"},
    "alerts/history": {"history"},
    "status": {"health", "logs", "upstream", "updates", "status_summary"},
}
_SHARED = {"badge", "traffic"}


def _request(req, session):
    check(req.method == "GET", "Read requests only.", 405)
    check(
        session
        and (session["account"] or session["operator"])
        and secrets.compare_digest(
            req.headers.get("x-live-session", "").encode(), session["csrf"].encode()
        ),
        "Sign in again.",
        403,
    )
    query = req.query_params
    scope = query.get("section")
    check(scope in admin_pages.MODE_PAGES, "Unknown section.", 404)
    parts = set(query.get("parts", "").split(","))
    allowed = _PARTS.get(scope, set())
    if session["operator"]:
        allowed = allowed | _SHARED
    else:
        check(scope == "dashboard", "Administrator access is required.", 403)
    check(parts <= allowed, "Unknown live view.", 400)
    raw = req.headers.get("x-live-revisions", "{}")
    check(len(raw) <= 4096, "Too many revisions.")
    try:
        revisions = json.loads(raw)
    except (ValueError, RecursionError):
        revisions = None
    check(
        isinstance(revisions, dict) and all(isinstance(v, str) for v in revisions.values()),
        "Invalid view revisions.",
    )
    return scope, parts, revisions


def personal_stats(db, cfg, user, *, include_devices=True):
    """Reuse the dashboard's reconciled totals and per-service evidence."""
    summary = pace.personal_summary(
        db, cfg, user, now=cfg["as_of"], include_devices=include_devices
    )
    usage = attribution.usage_month(db, cfg, user["person"], balance=summary.balance)
    return dict(
        balance=summary.balance,
        cycle=summary.cycle,
        plot=charts.chart(summary.cycle, cfg["plan"].zone),
        usage_month=usage,
        coverage=attribution.coverage(usage),
        device_totals=summary.device_totals,
    )


def _personal(db, ctx, parts):
    cfg, session = ctx["cfg"], ctx["session"]
    user = db.execute(
        "SELECT * FROM accounts WHERE id=? AND patrol=? AND status='active'",
        (session["account"], cfg["patrol"]),
    ).fetchone()
    check(user is not None, "Refresh your account.", 403)
    if "stats" in parts:
        ctx.update(personal_stats(db, cfg, user, include_devices=False))
    else:
        ctx["balance"] = state.balance(db, cfg, user)
    if not user["is_sample"] and accounts.signed(db, user["id"], cfg["terms"]["version"]):
        ctx["daily"] = daily_budget.status(db, cfg, user, ctx["balance"])


def _admin(db, req, ctx, parts, result):
    cfg, scope = ctx["cfg"], ctx["scope"]
    info = ctx["traffic"]
    ctx["open_groups"] = set(req.query_params.get("open", "").split(",")) - {""}
    if info["enabled"] and parts.intersection({"traffic", "upstream"}):
        report = ctx["upstream"] = upstream.read()
        if "upstream" in parts:
            ctx["connectivity"] = report.details(db, cfg)
        if scope == "status":
            ctx.update(outage_mode=outage_credits.mode(db), outage_modes=outage_credits.MODES)
        if scope == "network":
            ctx.update(portal=portal_settings.read(db), portal_modes=portal_settings.MODES)
    if "accounts" in parts:
        change = admin_pages.live_directory(db, req, ctx)
        if change is not True:
            parts.remove("accounts")
            if change:
                result["accounts"] = change
    if parts.intersection({"overview", "ranking", "pace"}):
        ctx["members"] = admin_pages.roster(db, cfg)
        admin_pages.overview(db, req.query_params, ctx, include_pace="pace" in parts)
    if parts.intersection({"badge", "inbox", "history", "overview", "review"}):
        if "inbox" in parts or "members" in ctx:
            if "members" not in ctx:
                ctx["members"] = admin_pages.roster(db, cfg)
            members = ctx["members"]
            pending = sum(a["status"] == "pending" for a in members)
            notices = inbox.notices(
                db,
                cfg,
                info,
                pending,
                members,
                details="inbox" in parts and bool(ctx["open_groups"]),
            )
        else:
            notices = inbox.summary(db, cfg, info)
        ctx.update(notices=notices, inbox_count=inbox.count(notices))
        if parts.intersection({"overview", "review"}):
            ctx["review"] = next(
                (n.review for n in notices if n.review and scope in n.review.sections), None
            )
        if "history" in parts:
            current = (w for n in notices for w in n.details)
            ctx["alerts"] = admin_pages.alert_history(db, cfg, current)
    if "logs" in parts:
        ctx["logs"] = admin_pages.recent_logs(db)
    if "health" in parts:
        ctx["archive_size"] = health.archive_size(db)
    if parts.intersection({"updates", "status_summary"}):
        ctx.update(**admin_pages.update_panel(info), show_updates=False)


def snapshot(db, req, session, templates):
    scope, parts, previous = _request(req, session)
    cfg = state.config(db)
    ctx = dict(cfg=cfg, plan=cfg["plan"], terms=cfg["terms"], session=session, scope=scope)
    if session["operator"] or "usage" in parts:
        info = traffic.status(db, cfg, totals="totals" in parts)
        ctx.update(traffic=info, monitoring=info["enabled"])
    result = {}
    if parts.intersection(_PARTS["dashboard"]):
        _personal(db, ctx, parts)
    if session["operator"]:
        _admin(db, req, ctx, parts, result)
    db.commit()
    admin_pages.finish_status(ctx)
    template = templates.get_template("live.html")
    for key in parts:
        if key == "badge":
            count = ctx["inbox_count"]
            if previous.get(key) != str(count):
                result[key] = dict(count=count, v=str(count))
            continue
        extra = {}
        if key == "usage":
            balance = ctx["balance"]
            extra = dict(up=balance["up"], down=balance["down"])
            notice = tuple(info[k] for k in ("enabled", "mode", "available", "controller_healthy"))
            version = state.digest(
                repr((balance, cfg["end"], cfg["plan"].zone, ctx.get("daily"), notice))
            )
            if previous.get(key) == version:
                continue
        html = template.render(fragment=key, **ctx).strip()
        if key == "accounts":
            # The roster and its balance column have independent revisions.
            result[key] = dict(html=html)
            continue
        if key != "usage":
            version = state.digest(html)
        if previous.get(key) != version:
            result[key] = dict(v=version, html=html, **extra)
    return result
