"""Build administration views after web.py has checked the operator session."""

import os

from . import (
    __version__,
    account_editor,
    accounts,
    admins,
    appliance,
    captive,
    charts,
    health,
    inbox,
    interfaces,
    pace,
    patrols,
    policies,
    policy_events,
    policy_feeds,
    policy_index,
    portal_settings,
    state,
    terms,
    updates,
    usage_events,
    usage_ranking,
    usage_warnings,
)
from .identity import check
from .ipconfig import IPConfig

# Links and the mode control's return paths share one allowlist.
ADMIN_GROUPS = {
    "Operations": {"overview": "Overview", "inbox": "Inbox", "people": "Accounts"},
    "Settings": {
        "plan": "Data plan",
        "network": "Network",
        "site": "Services",
        "agreement": "Agreement",
    },
    "Alerts": {
        "alerts": "Domain alerts",
        "alerts/usage": "Usage alerts",
        "alerts/history": "Alert history",
    },
    "System": {"status": "Status", "patrol": "Patrol"},
}
ADMIN_PAGES = {key: label for group in ADMIN_GROUPS.values() for key, label in group.items()}
MODE_PAGES = {
    **{key: "/admin" if key == "overview" else f"/admin/{key}" for key in ADMIN_PAGES},
    "dashboard": "/dashboard",
    "tips": "/tips",
}


def update_mode(info):
    """Only offer maintenance for a known, steady mode or an unused portal."""
    mode = info["mode"]
    if info["requested"] != mode or mode not in ("monitor", "quota"):
        return ""
    if not info["enabled"]:
        return "preview" if mode == "monitor" and not info["error"] else ""
    return mode if info["ready"] else ""


def update_panel(info):
    return {
        "installed_version": __version__,
        "update": updates.status(),
        "maintenance_mode": update_mode(info),
    }


def review_filter(value):
    return value if value in ("pending", "duplicates") else ""


def directory_revision(cfg, members, signed):
    """Detect roster, allowance and signature changes without scanning usage or reading PDFs."""
    return state.digest(
        repr((cfg["patrol"], cfg["start"], cfg["plan"], cfg["terms"]["version"], members, signed))
    )


def balance_revision(usage):
    return state.digest(repr(sorted((uid, used) for uid, used in usage.items() if used)))


def _directory(db, req, ctx, *, live=False):
    """Skip Inbox and HTML rendering for unchanged directory polls."""
    cfg, members = ctx["cfg"], ctx["members"]
    query = req.query_params
    enabled = {a["username"] for a in admins.directory(db) if a["enabled"]}
    for member in members:
        member["management_enabled"] = member["administrator"] in enabled
    versions = accounts.signature_versions(db, cfg)
    revision = directory_revision(cfg, members, versions)
    same_members = req.headers.get("x-directory-revision") == revision
    if same_members:
        # Most polls, including the Pending queue, need no ledger reads.
        balances = req.headers.get("x-balance-revision")
        if not balances:
            return None
    elif live and req.headers.get("x-directory-busy") == "1":
        # Keep an open approval or draft on the exact roster it started on.
        # Its old revision will request the fresh list as soon as editing ends.
        return None
    else:
        balances = None
    used = accounts.cycle_usage(db, cfg)
    current = balance_revision(used)
    if live and same_members:
        # Reuse the same cycle totals for the badge and the directory.
        accounts.populate_balances(db, cfg, members, used=used)
    if current == balances:
        return None
    if same_members and live:
        # Send only the sortable byte strings and their localized display.
        # Omitted rows have zero usage, including after resets and credits.
        return {
            "revision": current,
            "zero": state.volume(0),
            "balances": {uid: (str(n), state.volume(n)) for uid, n in used.items() if n},
        }
    for member in members:
        member["revision"] = account_editor.revision(member)
    matches = accounts.directory_details(db, cfg, members, versions=versions, used=used)
    # Review links also work without client-side filtering.
    reviewing = review_filter(query.get("status"))
    ctx.update(
        reviewing=reviewing,
        matches=matches,
        directory_revision=revision,
        balance_revision=current,
        expanded_account=ctx.get("edit_id") or ctx.get("delete_id", query.get("account", "")),
    )
    if reviewing:
        members.reverse()  # Oldest first, then lowest request number.
    return True


def live_directory(db, req, ctx):
    """Resolve an unchanged poll, a balance update or a replacement directory."""
    cfg = ctx["cfg"]
    if req.headers.get("x-directory-busy") == "1" and not req.headers.get("x-balance-revision"):
        return None
    ctx["members"] = roster(db, cfg)
    result = _directory(db, req, ctx, live=True)
    if result is True:
        pending = [a for a in ctx["members"] if a["status"] == "pending"]
        ctx.update(
            scope="people",
            pending=pending,
            review=inbox.account_review(len(pending)),
            unlinked=[
                a["username"] for a in admins.missing_members(db, cfg["patrol"]) if a["conflict"]
            ],
        )
    return result


def overview(db, query, ctx, *, include_pace=True):
    cfg, members = ctx["cfg"], ctx["members"]
    if include_pace:
        cycle = pace.report(db, cfg, sample=False, now=cfg["as_of"])
        ctx.update(cycle=cycle, plot=charts.chart(cycle, cfg["plan"].zone))
    accounts.populate_balances(db, cfg, members)
    ctx.update(
        usage_ranking=usage_ranking.report(members, query.get("ranking")),
        allocated=sum(a["balance"]["limit"] or 0 for a in members if a["status"] == "active"),
    )


def recent_logs(db):
    return db.execute("SELECT stamp,actor,event FROM audit ORDER BY id DESC LIMIT 10").fetchall()


def _status(db, query, ctx):
    ctx.update(
        **update_panel(ctx["traffic"]),
        show_updates=query.get("updates") == "1",
        show_upstream=query.get("upstream") == "1",
        archive_size=health.archive_size(db),
        logs=recent_logs(db),
    )


def finish_status(ctx):
    if "archive_size" in ctx:
        ctx["health"] = health.inspect_system(ctx.pop("archive_size"))


def alert_history(db, cfg, current, limit=250):
    """Merge both sources by observation time, keeping each one's original evidence."""
    alerts = [
        dict(
            kind="domain",
            status="reviewed" if event["reviewed_count"] == event["count"] else "pending",
            last=event["last"],
            event=event,
        )
        for event in policy_events.recent(db, cfg, limit)
    ]
    alerts.extend(
        dict(kind=event.kind, status=event.status, last=event.last, event=event)
        for event in usage_events.recent(db, cfg, limit, current=current)
    )
    return sorted(alerts, key=lambda item: item["last"], reverse=True)[:limit]


def _agreement(db, query, ctx):
    current = ctx["cfg"]["terms"]["body"]
    draft = terms.with_notice(current)
    ctx.update(
        receipts=patrols.receipts(db, ctx["cfg"]["patrol"]),
        offer_notice=current != draft,
        draft_terms=draft if query.get("notice") == "1" else current,
    )


def _domain_alerts(db, ctx):
    cfg = ctx["cfg"]
    items = policies.read(db)
    ctx.update(
        policies=items,
        new_policy=policies.blank(),
        threshold_default=policies.DEFAULT_THRESHOLD_KIB,
        threshold_max=policies.MAX_THRESHOLD_KIB,
    )
    ctx.setdefault("policy_form", policies.blank())
    ctx.setdefault("policy_delete", False)
    ctx.setdefault("policy_open", False)
    ctx.setdefault("policy_error", "")
    ctx.setdefault("domain", "")
    ctx.setdefault("test_error", "")
    ctx.setdefault("test_results", [])
    # All database rows are materialized. A large list merge must never
    # hold a SQLite lock that delays the meter or controller.
    if not db.total_changes:
        db.commit()
    for item in ctx["policies"]:
        item["coverage"] = policy_index.Rule(item).coverage()
    ctx["catalog"] = policy_feeds.list_health(
        items, monitoring=ctx["traffic"]["enabled"], now=cfg["as_of"]
    )


def _network(db, query, ctx, portal_host):
    cfg = ctx["cfg"]
    ctx.update(
        portal=portal_settings.read(db),
        portal_modes=portal_settings.MODES,
        portal_host=portal_host,
        network_rules=db.execute("SELECT * FROM policy ORDER BY category,id").fetchall(),
        portal_api=captive.API_PATH,
        show_portal=query.get("portal") == "1",
    )
    host = None
    unavailable = "This portal cannot change Debian network files."
    ctx.update(
        interfaces=None,
        interface_roles=interfaces.ROLE_LABELS,
        interface_unavailable="",
        show_interfaces=query.get("interfaces") == "1",
    )
    if os.environ.get("LB_ENABLE_NETWORK") == "1":
        try:
            ctx["interfaces"] = appliance.exchange({"interfaces": "inspect"})
        except ValueError as exc:
            ctx["interface_unavailable"] = str(exc)
        try:
            host = appliance.inspect_host()
        except ValueError as exc:
            unavailable = str(exc)
    draft = cfg["ipconfig"]
    cfg["interface"] = host.interface if host else ""
    cfg["ipconfig"] = draft or (host.config if host else IPConfig())
    ctx.update(
        host=host,
        draft=draft,
        ip_unavailable=unavailable,
        edit_ip=query.get("edit_ip") == "1" or "settings_error" in ctx,
        applied=query.get("applied") == "1",
        discarded=query.get("discarded") == "1",
    )


def _patrol(db, ctx):
    patrol = ctx["cfg"]["patrol"]
    records = db.execute("SELECT 1 FROM accounts WHERE patrol=? LIMIT 1", (patrol,)).fetchone()
    ctx.update(
        has_records=records is not None,
        archives=patrols.catalog(db),
    )


def roster(db, cfg):
    return [
        dict(a)
        for a in db.execute(
            """SELECT id,first_name,middle_name,last_name,full_name,username,person,name_key,
                      created,status,is_sample,administrator,quota_mode,custom_bytes,approved_at
               FROM crew_accounts WHERE patrol=? ORDER BY created DESC,id DESC""",
            (cfg["patrol"],),
        )
    ]


def context(db, req, ctx, section, portal_host):
    """Populate page content and shared navigation, or return None for an unchanged poll."""
    check(section in ADMIN_PAGES, "Page not found.", 404)
    cfg = ctx["cfg"]
    query = req.query_params
    ctx.update(
        scope=section,
        groups=ADMIN_GROUPS,
        paths=MODE_PAGES,
        heading=ADMIN_PAGES[section],
        saved=query.get("saved") == "1",
    )
    if section in ("people", "overview", "inbox"):
        members = roster(db, cfg)
        pending = [a for a in members if a["status"] == "pending"]
        ctx.update(members=members, pending=pending)
        # Reuse directory and overview balances in the Inbox.
        if section == "people" and not _directory(db, req, ctx):
            return None
        if section == "overview":
            overview(db, query, ctx)
        notices = inbox.notices(
            db, cfg, ctx["traffic"], len(pending), members, details=section == "inbox"
        )
    else:
        notices = inbox.summary(db, cfg, ctx["traffic"])
    ctx["notices"] = notices
    ctx["inbox_count"] = inbox.count(notices)
    ctx["review"] = next(
        (item.review for item in notices if item.review and section in item.review.sections), None
    )
    if section == "network":
        _network(db, query, ctx, portal_host)
    elif section == "patrol":
        _patrol(db, ctx)
    elif section == "agreement":
        _agreement(db, query, ctx)
    elif section == "alerts":
        _domain_alerts(db, ctx)
    elif section == "alerts/usage":
        if "warning_forms" not in ctx:
            ctx["warning_forms"] = usage_warnings.read(db).cards()
    elif section == "alerts/history":
        current = (warning for notice in notices for warning in notice.details)
        ctx["alerts"] = alert_history(db, cfg, current)
    elif section == "status":
        _status(db, query, ctx)
    return ctx


def policy_preview(db, form):
    """Validate and calculate coverage without saving an alert policy."""
    item = policies.validate(form, preview=True)
    if form.get("action") == "fetch" and item["urls"]:
        queued = policies.request(policies.read(db), item["urls"].splitlines())
        check(
            queued,
            "The list updater is unavailable on this installation. You can still save the policy.",
        )
    db.commit()  # Preview never writes application state.
    return policy_index.Rule(item).coverage()
