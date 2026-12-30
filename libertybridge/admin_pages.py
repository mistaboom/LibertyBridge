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
    usage_ranking,
    usage_warnings,
)
from .identity import check
from .ipconfig import IPConfig

# Links and the mode control's return paths share one allowlist.
ADMIN_GROUPS = {
    "Activity": {"overview": "Overview", "inbox": "Inbox"},
    "People": {"people": "Accounts", "patrol": "Patrol"},
    "Settings": {
        "plan": "Data plan",
        "network": "Network",
        "site": "Vessel & services",
        "agreement": "Agreement",
        "alerts": "Policy alerts",
    },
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


def directory_revision(db, cfg, members):
    """Detect roster, allowance and signature changes without scanning usage or reading PDFs."""
    signed = [
        tuple(row)
        for row in db.execute(
            """SELECT account,version FROM acceptance JOIN crew_accounts ON id=account
               WHERE patrol=? ORDER BY account,version""",
            (cfg["patrol"],),
        )
    ]
    return state.digest(
        repr((cfg["patrol"], cfg["start"], cfg["plan"], cfg["terms"]["version"], members, signed))
    )


def balance_revision(usage):
    return state.digest(repr(sorted((uid, used) for uid, used in usage.items() if used)))


def _directory(db, req, ctx):
    """Skip Inbox and HTML rendering for unchanged directory polls."""
    cfg, members = ctx["cfg"], ctx["members"]
    query = req.query_params
    enabled = {a["username"] for a in admins.directory(db) if a["enabled"]}
    for member in members:
        member["management_enabled"] = member["administrator"] in enabled
    revision = directory_revision(db, cfg, members)
    if req.headers.get("x-directory-revision") == revision:
        # Most polls, including the Pending queue, need no ledger reads.
        balances = req.headers.get("x-balance-revision")
        if not balances or balances == balance_revision(accounts.cycle_usage(db, cfg)):
            return False
    for member in members:
        member["revision"] = account_editor.revision(member)
    matches = accounts.directory_details(db, cfg, members)
    # Review links also work without client-side filtering.
    reviewing = review_filter(query.get("status"))
    ctx.update(
        reviewing=reviewing,
        matches=matches,
        directory_revision=revision,
        balance_revision=balance_revision({a["id"]: a["balance"]["used"] for a in members}),
        expanded_account=ctx.get("edit_id") or ctx.get("delete_id", query.get("account", "")),
    )
    if reviewing:
        members.reverse()  # Oldest first, then lowest request number.
    return True


def _overview(db, query, ctx):
    cfg, members = ctx["cfg"], ctx["members"]
    cycle = pace.report(db, cfg, sample=False, now=cfg["as_of"])
    accounts.populate_balances(db, cfg, members)
    active = [a for a in members if a["status"] == "active"]
    ctx.update(
        **update_panel(ctx["traffic"]),
        show_updates=query.get("updates") == "1",
        health=health.snapshot(db),
        cycle=cycle,
        plot=charts.chart(cycle, cfg["plan"].zone),
        usage_ranking=usage_ranking.report(members, query.get("ranking")),
        history=db.execute(
            "SELECT stamp,actor,event FROM audit ORDER BY id DESC LIMIT 10"
        ).fetchall(),
        active=len(active),
        unlimited=sum(a["balance"]["limit"] is None for a in active),
        allocated=sum(a["balance"]["limit"] or 0 for a in active),
    )


def _agreement(query, ctx):
    current = ctx["cfg"]["terms"]["body"]
    draft = terms.with_notice(current)
    ctx.update(
        offer_notice=current != draft,
        draft_terms=draft if query.get("notice") == "1" else current,
    )


def _alerts(db, query, ctx):
    cfg = ctx["cfg"]
    # Keep any form restored after a failed HTML submission.
    ctx.setdefault("warning_form", usage_warnings.read(db).form())
    ctx["show_rapid"] = query.get("rapid") == "1"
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
    ctx["alerts"] = policy_events.recent(db, cfg, limit=250)
    ctx["show_history"] = query.get("history") == "1"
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
        interfaces=None, interface_unavailable="", show_interfaces=query.get("interfaces") == "1"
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
        receipts=patrols.receipts(db, patrol),
    )


def context(db, req, ctx, section, portal_host):
    """Populate page content and shared navigation, or return None for an unchanged poll."""
    check(section in ADMIN_PAGES, "Page not found.", 404)
    cfg = ctx["cfg"]
    query = req.query_params
    members = [
        dict(a)
        for a in db.execute(
            """SELECT id,first_name,middle_name,last_name,full_name,username,person,name_key,
                      created,status,is_sample,administrator,quota_mode,custom_bytes,approved_at
               FROM crew_accounts WHERE patrol=? ORDER BY created DESC,id DESC""",
            (cfg["patrol"],),
        )
    ]
    pending = [a for a in members if a["status"] == "pending"]
    ctx.update(
        members=members,
        pending=pending,
        scope=section,
        groups=ADMIN_GROUPS,
        paths=MODE_PAGES,
        heading=ADMIN_PAGES[section],
        saved=query.get("saved") == "1",
    )
    # Both pages populate balances used by the Inbox. Avoid reading usage twice.
    if section == "people" and not _directory(db, req, ctx):
        return None
    if section == "overview":
        _overview(db, query, ctx)
    notices = inbox.notices(
        db, cfg, ctx["traffic"], len(pending), members, details=section == "inbox"
    )
    ctx["notices"] = notices
    ctx["review"] = next(
        (item.review for item in notices if item.review and section in item.review.sections), None
    )
    if section == "network":
        _network(db, query, ctx, portal_host)
    elif section == "patrol":
        _patrol(db, ctx)
    elif section == "agreement":
        _agreement(query, ctx)
    elif section == "alerts":
        _alerts(db, query, ctx)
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
