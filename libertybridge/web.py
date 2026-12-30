"""Local recovery and direct HTTPS portal. Neither listener forwards network traffic."""

import asyncio
import logging
import os
import re
import secrets
import threading
import time
from collections import deque
from contextlib import asynccontextmanager, nullcontext
from datetime import datetime
from urllib.parse import parse_qsl
from zoneinfo import ZoneInfo

from fastapi import FastAPI, Request
from fastapi.responses import (
    HTMLResponse,
    JSONResponse,
    RedirectResponse,
    Response,
    StreamingResponse,
)
from fastapi.staticfiles import StaticFiles
from jinja2 import Environment, FileSystemLoader, StrictUndefined
from starlette.background import BackgroundTask
from starlette.concurrency import run_in_threadpool
from starlette.middleware.trustedhost import TrustedHostMiddleware

from . import (
    __version__,
    account_editor,
    accounts,
    admins,
    appliance,
    attribution,
    captive,
    catalog,
    charts,
    device_ownership,
    guides,
    identity,
    inbox,
    manual_devices,
    pace,
    patrols,
    policies,
    policy_events,
    policy_index,
    portal_settings,
    reset_requests,
    settings,
    state,
    terms,
    traffic,
    updates,
    usage_ranking,
    usage_warnings,
)
from . import health as appliance_health
from .accounts import Problem, check
from .agreements import render_pdf
from .ipconfig import IPConfig
from .portal import is_lan, portal_address
from .state import HERE, digest


@asynccontextmanager
async def lifespan(app):
    state.init()
    if not CREW_HOST and os.environ.get("LB_ENABLE_NETWORK") == "1":
        # A restored database may refer to a different set of public feeds.
        # Keep the portal usable even if the independent updater is offline.
        with state.database(write=True) as db:
            try:
                policies.request(policies.read(db))
            except Problem:
                logging.getLogger(__name__).warning("Cannot synchronize policy list requests.")
    # Queue writes before taking a worker thread. Otherwise a burst of requests
    # can occupy every worker waiting on the same database lock.
    yield {
        "readers": asyncio.Semaphore(2),
        "probes": asyncio.Semaphore(32),
        "writers": asyncio.Semaphore(1),
        "hashers": asyncio.Semaphore(4),
        # Bound hash work waiting to commit too. A slow writer must not let
        # completed hashes consume every reservation in the failure budget.
        "admissions": asyncio.Semaphore(8),
    }


app = FastAPI(lifespan=lifespan, docs_url=None, redoc_url=None, openapi_url=None)
CREW_HOST = portal_address() if "LB_CREW_HOST" in os.environ else ""
CREW_ONLY = bool(CREW_HOST) and os.environ.get("LB_WEB_ADMIN") != "1"
app.add_middleware(
    TrustedHostMiddleware, allowed_hosts=[CREW_HOST] if CREW_HOST else ["localhost", "127.0.0.1"]
)
session_cookie = "__Host-lb" if CREW_HOST else "lb"
device_cookie = "__Host-lb-browser" if CREW_HOST else "browser"
app.mount("/static", StaticFiles(directory=HERE / "static"), name="static")
templates = Environment(
    loader=FileSystemLoader(HERE / "templates"), autoescape=True, undefined=StrictUndefined
)
templates.globals["crew_only"] = CREW_ONLY
templates.filters["gb"] = state.gigabytes
templates.filters["volume"] = state.volume
templates.filters["compact"] = charts.compact
# Only format names at the point of display. Signatures and editable fields use the original.
templates.filters["admin_name"] = str.upper


def date(stamp, zone="UTC", short=False):
    return (
        datetime.fromisoformat(stamp)
        .astimezone(ZoneInfo(zone))
        .strftime("%b %-d, %Y" if short else "%b %-d, %Y · %-I:%M %p %Z")
    )


templates.filters["date"] = date
attempts = deque()
enrollments = deque()
recovery_requests = deque()
gate = threading.Lock()


def _check_rate_limit(queue, t, maximum, message):
    while queue and queue[0] < t - 60:
        queue.popleft()
    check(len(queue) < maximum, message, 429)


def throttle(*, enrollment=False, recovery=False):
    with gate:
        t = time.monotonic()
        if recovery:
            # Public requests must not consume the budget for sign-in or code redemption.
            _check_rate_limit(recovery_requests, t, 35, "Too many reset requests. Try again in a minute.")
            recovery_requests.append(t)
            return
        _check_rate_limit(attempts, t, 35, "Too many attempts. Try again in a minute.")
        if enrollment:
            _check_rate_limit(enrollments, t, 180, "Registration is busy. Try again in a minute.")
            enrollments.append(t)
        attempts.append(t)
        return t


def successful_attempt(reservation):
    with gate:
        if reservation in attempts:
            attempts.remove(reservation)


def verify_operator(db, operator, form):
    reservation = throttle()
    admins.verify(db, operator, form.get("password", ""))
    successful_attempt(reservation)


@app.middleware("http")
async def protections(request, call_next):
    if CREW_HOST:
        if (
            not request.client
            or not is_lan(request.client.host)
            or request.headers.get("host") not in (CREW_HOST, f"{CREW_HOST}:443")
            or request.url.scheme != "https"
            or (CREW_ONLY and request.url.path.startswith(("/admin", "/operator")))
        ):
            return Response(status_code=404, headers={"Cache-Control": "no-store"})
    resp = await call_next(request)
    resp.headers.update(
        {
            "Cache-Control": "no-store",
            "X-Content-Type-Options": "nosniff",
            "Referrer-Policy": "same-origin",
            "X-Frame-Options": "DENY",
            "Content-Security-Policy": "default-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'",
        }
    )
    return resp


def page(template, *, status_code=200, **context):
    return HTMLResponse(
        templates.get_template(template + ".html").render(**context), status_code=status_code
    )


def pdf(content, filename, *, download=False):
    disposition = "attachment" if download else "inline"
    return Response(
        content,
        media_type="application/pdf",
        headers={"Content-Disposition": f'{disposition}; filename="{filename}.pdf"'},
    )


def inline(req):
    """Opt in only for enhanced submissions. Ordinary forms retain their HTML response."""
    return req.method == "POST" and req.headers.get("accept") == "application/json"


def next_page(response):
    """Expose the normal POST destination without following it or dropping rotated cookies."""
    result = JSONResponse({"location": response.headers["location"]})
    result.raw_headers.extend(pair for pair in response.raw_headers if pair[0] == b"set-cookie")
    return result


def redirect(url):
    return RedirectResponse(url, status_code=303)


def ticket():
    return secrets.token_urlsafe(32)


def session_digest(token):
    return digest("crew:" + token if CREW_HOST else token)


def session(db, token):
    return db.execute(
        # Authority flows only from a verified operator session. The personal
        # account is resolved anew for the current patrol, never the reverse.
        """SELECT s.session_hash,s.csrf,s.operator,s.expires,s.device,
                  coalesce(s.account,linked.id) AS account
           FROM sessions s
           LEFT JOIN accounts linked ON linked.administrator=s.operator
                 AND linked.patrol=(SELECT patrol FROM settings)
                 AND linked.status='active'
           WHERE s.session_hash=? AND s.expires>?
             AND (s.operator IS NULL OR (? AND EXISTS (SELECT 1 FROM administrators
                  WHERE username=s.operator AND enabled=1)))
             AND (? OR NOT EXISTS (SELECT 1 FROM accounts c
                  WHERE c.id=s.account AND c.administrator IS NOT NULL))""",
        (session_digest(token), time.time(), not CREW_ONLY, CREW_ONLY),
    ).fetchone()


def rotate(db, req, resp, *, uid=None, device=None, operator=None):
    token = ticket()
    lifetime = 4 * 3600 if operator else 12 * 3600
    db.execute(
        "DELETE FROM sessions WHERE session_hash=? OR expires<=?",
        (session_digest(req.cookies.get(session_cookie, "")), time.time()),
    )
    db.execute(
        "INSERT INTO sessions VALUES(?,?,?,?,?,?)",
        (session_digest(token), ticket(), uid, device, operator, int(time.time()) + lifetime),
    )
    resp.set_cookie(
        session_cookie,
        token,
        secure=bool(CREW_HOST),
        httponly=True,
        samesite="strict",
        max_age=lifetime,
    )
    return token


def browser_identity(req):
    key = req.cookies.get(device_cookie, "")
    if not re.fullmatch(r"[a-zA-Z0-9_-]{43}", key):
        key = ticket()
    agent = req.headers.get("user-agent", "")
    name = next(
        (n for n in ["iPhone", "iPad", "Android", "Macintosh", "Windows", "Linux"] if n in agent),
        "Browser",
    )
    return key, name


def remember_browser(resp, key):
    resp.set_cookie(
        device_cookie,
        key,
        secure=bool(CREW_HOST),
        httponly=True,
        samesite="strict",
        max_age=31536000,
    )
    return resp


def sign_in(db, req, a, *, operator=None):
    key, name = browser_identity(req)
    device = accounts.bind_browser(db, a["id"], digest(key), name, verify_attachment=bool(CREW_HOST))
    resp = redirect("/dashboard")
    rotate(db, req, resp, uid=None if operator else a["id"], device=device, operator=operator)
    if CREW_HOST:
        traffic.queue_peer(db, device, req.client)
    return remember_browser(resp, key)


def require_session(db, req, form):
    current = session(db, req.cookies.get(session_cookie, ""))
    check(
        current and secrets.compare_digest(current["csrf"].encode(), form.get("csrf", "").encode()),
        "Session expired. Start again from the portal.",
        403,
    )
    return current


def login_record(db, cfg, form):
    """Select the same identity on both sides of password verification."""
    operator = db.execute(
        "SELECT username,password_hash,enabled FROM administrators WHERE username=?",
        (identity.login_name(form),),
    ).fetchone()
    if operator:
        return True, operator if operator["enabled"] else None
    return False, accounts.login_record(db, cfg, form)


def prepare_credentials(req, path, form):
    # Never hold a read or write transaction during expensive Argon2 work.
    with state.database() as db:
        require_session(db, req, form)
        if path == "login":
            operator, row = login_record(db, state.config(db), form)
    reservation = throttle(enrollment=path == "join")
    if path == "join":
        return reservation, identity.password_hash(form)
    identity.verify_password(row["password_hash"] if row else None, form.get("password", ""))
    return reservation, (operator, row)


def login(db, req, cfg, form, verified):
    # Revalidate the session, account identity, patrol and credential under the writer
    # lock. Revocation or a password reset while hashing invalidates this attempt.
    operator, row = login_record(db, cfg, form)
    check(row and (operator, row) == verified, "Account changed. Sign in again.", 409)
    if not operator:
        return sign_in(db, req, accounts.require_available(row))
    username = row["username"]
    if CREW_ONLY:
        return sign_in(db, req, admins.crew_account(db, cfg, username))
    state.audit(db, username, "Signed in with administrator access")
    if CREW_HOST:
        # Establish LAN ownership at authentication, even if the browser goes
        # straight to Administration. Personal suspension must not block management.
        try:
            personal = admins.crew_account(db, cfg, username)
        except Problem:
            pass
        else:
            return sign_in(db, req, personal, operator=username)
    resp = redirect("/dashboard")
    rotate(db, req, resp, operator=username)
    return resp


def review_filter(value):
    return value if value in ("pending", "duplicates") else ""


# Links and the mode control's return paths share one allowlist.
ADMIN_GROUPS = {
    "Activity": {"overview": "Overview", "inbox": "Inbox"},
    "People": {"people": "Accounts", "patrol": "Patrol"},
    "Settings": {
        "plan": "Data plan", "network": "Network", "site": "Vessel & services",
        "agreement": "Agreement", "alerts": "Policy alerts",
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


def request_update(db, operator, form, info):
    """Approve the same version and maintenance impact the operator reviewed."""
    action = form.get("action")
    check(action in ("check", "install"), "Choose an update action.")
    try:
        if action == "check":
            updates.request("check")
            return
        verify_operator(db, operator, form)
        check(form.get("confirm") == "yes", "Confirm the maintenance interruption.")
        mode = update_mode(info)
        check(mode and mode == form.get("mode"), "Review the current internet mode first.", 409)
        offered = updates.status()
        version = offered["version"]
        check(
            offered["phase"] == "available" and version and version == form.get("version"),
            "Check for updates again and review the available version.",
            409,
        )
        updates.request("install", version, mode)
    except ValueError as exc:
        raise Problem(str(exc), 409) from exc
    state.audit(db, operator, f"Requested LibertyBridge {version} installation ({mode})")


def directory_revision(db, cfg, members):
    """Detect roster, allowance and signature changes without scanning usage or reading PDFs."""
    signed = [tuple(row) for row in db.execute(
        """SELECT account,version FROM acceptance JOIN crew_accounts ON id=account
           WHERE patrol=? ORDER BY account,version""", (cfg["patrol"],)
    )]
    return digest(repr((cfg["patrol"], cfg["start"], cfg["plan"], cfg["terms"]["version"], members, signed)))


def balance_revision(usage):
    return digest(repr(sorted((uid, used) for uid, used in usage.items() if used)))


def admin_page(db, req, ctx, path):
    section = path.removeprefix("admin/") if path != "admin" else "overview"
    check(section in ADMIN_PAGES, "Page not found.", 404)
    cfg = ctx["cfg"]
    if section == "overview":
        cycle = pace.report(db, cfg, sample=False, now=cfg["as_of"])
        ctx.update(
            **update_panel(ctx["traffic"]),
            show_updates=req.query_params.get("updates") == "1",
            health=appliance_health.snapshot(db),
            cycle=cycle,
            plot=charts.chart(cycle, cfg["plan"].zone),
        )
    if section == "agreement":
        current = cfg["terms"]["body"]
        draft = terms.with_notice(current)
        ctx.update(offer_notice=current != draft,
                   draft_terms=draft if req.query_params.get("notice") == "1" else current)
    if section == "alerts":
        ctx.setdefault("warning_form", usage_warnings.read(db).form())
        items = policies.read(db)
        ctx.update(known=policies.KNOWN, policies=items, new_policy=policies.blank())
        ctx.setdefault("policy_form", policies.blank())
        ctx.setdefault("policy_delete", False)
        ctx.setdefault("policy_open", False)
        ctx.setdefault("policy_error", "")
        ctx.setdefault("domain", "")
        ctx.setdefault("test_error", "")
        ctx.setdefault("test_results", [])
        ctx["catalog"] = catalog.status()
        ctx["alerts"] = policy_events.recent(db, cfg, limit=250)
        ctx["show_history"] = req.query_params.get("history") == "1"
    if section == "network":
        ctx.update(
            portal=portal_settings.read(db),
            portal_modes=portal_settings.MODES,
            portal_host=CREW_HOST,
            portal_api=captive.API_PATH,
            show_portal=req.query_params.get("portal") == "1",
        )
        host = None
        if os.environ.get("LB_ENABLE_NETWORK") == "1":
            try:
                host = appliance.inspect_host()
            except ValueError:
                pass
        draft = cfg["ipconfig"]
        cfg["interface"] = host.interface if host else ""
        cfg["ipconfig"] = draft or (host.config if host else IPConfig())
        ctx.update(host=host, draft=draft, applied=req.query_params.get("applied") == "1")
    members = [
        dict(a)
        for a in db.execute(
            """SELECT id,first_name,middle_name,last_name,full_name,username,person,name_key,created,status,is_sample,administrator,
        quota_mode,custom_bytes,approved_at FROM crew_accounts WHERE patrol=? ORDER BY created DESC,id DESC""",
            (cfg["patrol"],),
        )
    ]
    pending = [a for a in members if a["status"] == "pending"]
    if section == "people":
        enabled = {a["username"] for a in admins.directory(db) if a["enabled"]}
        for member in members:
            member["management_enabled"] = member["administrator"] in enabled
        revision = directory_revision(db, cfg, members)
        if req.headers.get("x-directory-revision") == revision:
            # Most polls, including the Pending queue, need no ledger reads.
            balances = req.headers.get("x-balance-revision")
            if not balances or balances == balance_revision(accounts.cycle_usage(db, cfg)):
                return Response(status_code=204)
        for member in members:
            member["revision"] = account_editor.revision(member)
        matches = accounts.directory_details(db, cfg, members)
        # Review links also work without client-side filtering.
        reviewing = review_filter(req.query_params.get("status"))
        ctx.update(
            reviewing=reviewing,
            matches=matches,
            directory_revision=revision,
            balance_revision=balance_revision({a["id"]: a["balance"]["used"] for a in members}),
            expanded_account=ctx.get("edit_id") or ctx.get("delete_id", req.query_params.get("account", "")),
        )
        if reviewing:
            members.reverse()  # Oldest first, then lowest request number.
    if section == "overview":
        accounts.populate_balances(db, cfg, members)
        ctx.update(
            usage_ranking=usage_ranking.report(members, req.query_params.get("ranking")),
            history=db.execute(
                "SELECT stamp,actor,event FROM audit ORDER BY id DESC LIMIT 10"
            ).fetchall()
        )
    if section == "patrol":
        ctx["has_records"] = db.execute(
            "SELECT 1 FROM accounts WHERE patrol=? LIMIT 1", (cfg["patrol"],)
        ).fetchone() is not None
        ctx.update(archives=patrols.catalog(db), receipts=patrols.receipts(db, cfg["patrol"]))
    ctx.update(
        members=members,
        pending=pending,
        notices=inbox.notices(db, cfg, ctx["traffic"], len(pending), members),
        scope=section,
        groups=ADMIN_GROUPS,
        paths=MODE_PAGES,
        heading=ADMIN_PAGES[section],
        active=sum(a["status"] == "active" for a in members),
        unlimited=sum(a["status"] == "active" and a["quota_mode"] == "unlimited" for a in members),
        allocated=sum((state.allowance(cfg, a) or 0) for a in members if a["status"] == "active"),
        policy=db.execute("SELECT * FROM policy ORDER BY category,id").fetchall(),
        saved=req.query_params.get("saved") == "1",
    )
    if section == "alerts":
        # All database rows are materialized. A large list merge must never
        # hold a SQLite lock that delays the meter or controller.
        if not db.total_changes:
            db.commit()
        for item in ctx["policies"]:
            item["coverage"] = policy_index.Rule(item).coverage()
    return page("admin", **ctx)


def policy_action(db, req, operator, form, ctx):
    action = form.get("action")
    if action == "test":
        ctx["domain"] = form.get("domain", "").strip()
        try:
            ctx["test_results"] = policy_index.test(policies.read(db), ctx["domain"])
        except Problem as exc:
            ctx.update(status_code=exc.status, test_error=exc.message)
        return admin_page(db, req, ctx, "admin/alerts")
    preview = action in ("preview", "fetch")
    draft = policies.draft(form)
    error = ""
    try:
        if not preview:
            policies.change(db, operator, form)
            return redirect("/admin/alerts?saved=1")
        item = policies.validate(form, preview=True)
        if action == "fetch" and item["urls"]:
            queued = policies.request(policies.read(db), item["urls"].splitlines())
            check(queued, "The list updater is unavailable on this installation. You can still save the policy.")
        db.commit()  # Preview never writes application state.
        draft["coverage"] = policy_index.Rule(item).coverage()
    except Problem as exc:
        if inline(req):
            raise
        ctx["status_code"] = exc.status
        error = exc.message
    if preview and req.headers.get("x-policy-preview") == "1":
        return page("policy_preview", coverage=draft["coverage"], policy_error=error,
                    plan=ctx["plan"], status_code=ctx.get("status_code", 200))
    if action == "delete":
        draft = next((p for p in policies.read(db) if p["id"] == draft["id"]), draft)
        ctx["policy_delete"] = True
    ctx.update(policy_open=True, policy_form=draft, policy_error=error)
    return admin_page(db, req, ctx, "admin/alerts")


def retry_name(db, req, ctx, form, error):
    """Restore only editable identity fields on a script-free registration retry."""
    if inline(req):
        raise error
    profile = {key: form.get(key, "")[:80] for key in ("first_name", "middle_name", "last_name")}
    profile["username"] = form.get("username", "")[:32]
    ctx.update(status_code=error.status, name_error=error, profile=profile)
    return page("join", **ctx)


class NeedsWrite(Exception):
    """A guest needs an initial session or an operator must register a device."""


def handle(db, req, path, form, *, readonly=False, credential=None):
    post = req.method == "POST"
    cfg = state.config(db)
    if CREW_ONLY:
        check(not path.startswith(("admin", "operator")), "Page not found.", 404)
    s = require_session(db, req, form) if post else session(db, req.cookies.get(session_cookie, ""))
    check(not (CREW_ONLY and s and s["operator"]), "Page not found.", 404)
    if post and path == "logout":
        if s["device"] is not None:
            if CREW_HOST:
                # Supply a fresh observed endpoint even if the initial login
                # request expired while waiting for the meter.
                traffic.queue_peer(db, s["device"], req.client, authenticated=False)
            device_ownership.remove(db, s["device"])
        db.execute("DELETE FROM sessions WHERE session_hash=?", (s["session_hash"],))
        resp = redirect("/")
        resp.delete_cookie(session_cookie, secure=bool(CREW_HOST))
        return resp
    if readonly and (not s or (s["operator"] and path == "dashboard" and s["device"] is None)):
        raise NeedsWrite
    if not s:
        resp = Response()
        token = rotate(db, req, resp)
        s = session(db, token)
        # Set the initial cookie in the same response as the sign-in form.
        req.state.initial_cookie = resp.headers["set-cookie"]
    a = db.execute("SELECT * FROM accounts WHERE id=?", (s["account"],)).fetchone()
    ctx = dict(cfg=cfg, plan=cfg["plan"], terms=cfg["terms"], user=a, session=s)
    op = s["operator"]
    overview = path in ("admin", "admin/updates") or (
        path == "admin/traffic-status" and req.query_params.get("section", "overview") == "overview"
    )
    ctx["traffic"] = traffic.status(db, cfg, totals=bool(op and overview))
    if path == "login" and not post:
        return redirect("/")
    if path == "operator":
        check(not post, "Use the main sign-in page.", 404)
        return redirect("/")
    if (op or a) and path in ("", "join", "setup", "login"):
        return redirect("/dashboard")
    if op and path == "dashboard" and not post:
        # Operator access survives a patrol change or a personal quota suspension.
        # A new patrol or a recovery session may still need a personal device.
        try:
            a = admins.crew_account(db, cfg, op)
        except Problem as exc:
            return page("usage_unavailable", **ctx, message=exc.message)
        if s["device"] is None:
            key, name = browser_identity(req)
            device = accounts.bind_browser(db, a["id"], digest(key), name, verify_attachment=bool(CREW_HOST))
            db.execute(
                "UPDATE sessions SET device=? WHERE session_hash=?", (device, s["session_hash"])
            )
            s = dict(s, account=a["id"], device=device)
            req.state.browser_key = key
            if CREW_HOST:
                traffic.queue_peer(db, device, req.client)
        ctx.update(session=s, user=a)
    if path == "dashboard" and not post and CREW_HOST and a and s["device"] and ctx["traffic"]["available"]:
        # A newly approved browser may check status from a different connection.
        # Never let a queued request for an older endpoint block a fresh match.
        if not db.execute("""SELECT 1 FROM traffic_links WHERE device=? AND address=?
                             UNION ALL SELECT 1 FROM traffic_requests
                             WHERE device=? AND address=? AND port=? AND created>?""",
                          (s["device"], req.client.host, s["device"], req.client.host,
                           req.client.port, time.time()-traffic.PEER_SECONDS)).fetchone():
            if readonly:
                raise NeedsWrite
            traffic.queue_peer(db, s["device"], req.client, authenticated=False)
    if path in ("dashboard", "device-address", "accept", "device") and s and s["device"]:
        ctx["address_state"] = traffic.device_status(db, s["device"], req.client.host if req.client else "")
    if path == "device-address" and not post:
        check(a and s["device"], "Sign in to check this device.", 403)
        return page("device_address", **ctx)
    if path == "terms.pdf" and not post:
        t = cfg["terms"]
        return pdf(render_pdf(t["vessel"], t["version"], t["body"]), "internet-agreement")
    if match := re.fullmatch(r"record/(\d{1,10})/(\d{1,10})\.pdf", path):
        uid, v = map(int, match.groups())
        check(not post and (op or (a and uid == a["id"])), "You cannot view this agreement.", 403)
        return pdf(accounts.document(db, uid, v), f"agreement-{uid}-v{v}", download=bool(op))
    if path == "admin" or path.startswith("admin/"):
        if not op:
            check(
                not a,
                "Administrator access is required. Your crew account can still use the dashboard.",
                403,
            )
            return redirect("/")
        if not post:
            if path == "admin/administrators":
                return redirect("/admin/people")
            if path == "admin/people":
                missing = admins.missing_members(db, cfg["patrol"])
                ctx["unlinked"] = [a["username"] for a in missing if a["conflict"]]
                if any(not a["conflict"] for a in missing):
                    if readonly:
                        raise NeedsWrite
                    admins.complete_directory(db, cfg, missing)
            if path == "admin/update-status":
                return page("updates", **update_panel(ctx["traffic"]), session=s, show_updates=True)
            if path == "admin/traffic-status":
                section = req.query_params.get("section", "overview")
                check(section in MODE_PAGES, "Unknown section.", 404)
                if section == "network":
                    ctx.update(portal=portal_settings.read(db), portal_modes=portal_settings.MODES)
                return page("traffic_status", scope=section, **ctx)
            if path == "admin/traffic.csv":
                return Response(traffic.export(db, cfg), media_type="text/csv",
                                headers={"Content-Disposition": 'attachment; filename="libertybridge-traffic.csv"'})
            if match := re.fullmatch(r"admin/archives/([a-f0-9]{64})\.zip", path):
                source, size, name = patrols.download(db, match[1])
                return StreamingResponse(
                    iter(lambda: source.read(patrols.CHUNK), b""),
                    media_type="application/zip",
                    headers={
                        "Content-Disposition": f'attachment; filename="{name}"',
                        "Content-Length": str(size),
                    },
                    background=BackgroundTask(source.close),
                )
            return admin_page(db, req, ctx, path)
        if path in {"admin/traffic-mode", "admin/address-policy"}:
            verify_operator(db, op, form)
        if path == "admin/alerts":
            return policy_action(db, req, op, form, ctx)
        if path == "admin/alerts/usage":
            try:
                usage_warnings.save(db, op, form)
            except Problem as exc:
                if inline(req):
                    raise
                draft = {key: form.get(key, "") for key in usage_warnings.read(db).form()}
                ctx.update(status_code=exc.status, warning_error=exc.message,
                           warning_stale=exc.status == 409, warning_form=draft)
                return admin_page(db, req, ctx, "admin/alerts")
            return redirect("/admin/alerts?saved=1#warning-settings")
        if path == "admin/inbox/review":
            try:
                if form.get("kind") == "policy":
                    policy_events.review(db, cfg, op, form)
                elif "kind" in form:
                    usage_warnings.review(db, cfg, op, form)
                else:
                    inbox.review(db, op, form)
            except Problem as exc:
                if inline(req):
                    raise
                ctx.update(status_code=exc.status, review_error=exc.message)
                if form.get("kind") == "policy" and exc.status == 400:
                    ctx.update(policy_retry=form.get("id"), policy_note=form.get("note", ""))
                if form.get("action") == "remove" and exc.status == 400:
                    ctx.update(remove_conflict=form.get("id"), remove_target=form.get("target"))
                return admin_page(db, req, ctx, "admin/inbox")
            return redirect("/admin/inbox?saved=1")
        if path == "admin/updates":
            try:
                request_update(db, op, form, ctx["traffic"])
            except Problem as exc:
                if inline(req):
                    raise
                ctx.update(status_code=exc.status, update_error=exc.message)
                return admin_page(db, req, ctx, "admin")
            return redirect("/admin?updates=1#software-updates")
        if path == "admin/captive-portal":
            try:
                verify_operator(db, op, form)
                portal_settings.save(db, op, form)
            except Problem as exc:
                if inline(req):
                    raise
                ctx.update(
                    status_code=exc.status, portal_error=exc.message, portal_stale=exc.status == 409,
                    portal_mode=form.get("mode", ""),
                )
                return admin_page(db, req, ctx, "admin/network")
            return redirect("/admin/network?saved=1&portal=1#captive-portal")
        if path == "admin/address-policy":
            required = form.get("hardware_only")
            check(required in ("0","1"), "Choose an address policy.")
            check(form.get("previous") == str(int(ctx["traffic"]["hardware_only"])),
                  "The address policy changed. Refresh first.", 409)
            db.execute("UPDATE traffic_settings SET hardware_only=? WHERE id=1", (int(required),))
            state.audit(db, op, "Quota mode requires hardware addresses" if required == "1"
                        else "Quota mode accepts private addresses")
            return redirect("/admin/network?saved=1")
        if path == "admin/traffic-mode":
            mode = form.get("mode")
            traffic.request_mode(db, op, ctx["traffic"], mode, form.get("previous"))
            section = form.get("section")
            return redirect(MODE_PAGES.get(section, "/admin"))
        if path == "admin/archives/delete":
            throttle()
            admins.verify(db, op, form.get("current_password", ""))
            patrols.delete(db, op, form)
            return redirect("/admin/patrol?saved=1")
        if path == "admin/my-usage":
            return redirect("/dashboard")
        if path == "admin/apply-network":
            throttle()
            check(os.environ.get("LB_ENABLE_NETWORK") == "1", "Network changes unavailable.", 403)
            admins.verify(db, op, form.get("current_password", ""))
            draft = cfg["ipconfig"]
            check(
                form.get("confirm") == "yes" and draft and draft.to_json() == form.get("draft"),
                "Review the saved settings again.",
                409,
            )
            try:
                settings.check_management_target(db, draft)
            except Problem as exc:
                if inline(req):
                    raise
                ctx.update(status_code=exc.status, apply_error=exc.message)
                return admin_page(db, req, ctx, "admin/network")
            try:
                changed = appliance.apply_saved(draft, form.get("revision", ""))
            except ValueError as exc:
                raise Problem(str(exc), 409) from exc
            db.execute("UPDATE settings SET ipconfig=NULL")
            state.audit(
                db,
                op,
                "Applied management IP and DNS settings"
                if changed
                else "Verified unchanged management network",
            )
            return redirect("/admin/network?applied=1")
        if path == "admin/administrators":
            check(form.get("action") == "password", "Manage administrators in Accounts.", 409)
            throttle()
            admins.manage(db, op, form)
            return redirect("/")
        if path == "admin/setup":
            from_inbox = form.get("action") in ("dismiss-request", "recover-request")
            try:
                if form.get("action") == "add" and form.get("administrator") == "yes":
                    throttle()
                    username = admins.manage(db, op, dict(form, action="create"))
                    admins.crew_account(db, cfg, username)
                    return redirect("/admin/people?saved=1")
                if from_inbox:
                    reset_requests.review(db, cfg, op, form)
                    if form["action"] == "dismiss-request":
                        return redirect("/admin/inbox?saved=1")
                    form = dict(form, action="recover")
                member, code = accounts.issue_setup(db, cfg, op, form)
            except Problem as exc:
                if form.get("action") == "add" and not inline(req):
                    ctx.update(status_code=exc.status, profile={
                        k: form.get(k, "")[:80] for k in
                        ("first_name", "middle_name", "last_name", "username", "verified", "administrator")
                    })
                    if isinstance(exc, identity.InvalidName):
                        ctx["name_error"] = exc
                    else:
                        ctx["add_error"] = exc.message
                    return admin_page(db, req, ctx, "admin/people")
                if inline(req) or not from_inbox:
                    raise
                ctx.update(status_code=exc.status, review_error=exc.message, reset_retry=form.get("id"))
                return admin_page(db, req, ctx, "admin/inbox")
            if inline(req):
                receipt = templates.get_template("setup_receipt.html").render(
                    member=member, code=code
                )
                destination = "/admin/inbox" if from_inbox else "/admin/people"
                return JSONResponse({"receipt": receipt, "location": destination})
            return page("setup_code", **ctx, member=member, code=code, from_inbox=from_inbox)
        if path == "admin/review":
            action = form.get("action")
            try:
                if form.get("action") in ("deny", "delete"):
                    # Old open forms promised that signed agreements would be retained.
                    check(form.get("removal") == "erase-agreements",
                          "Removal now deletes signed agreements. Reload Accounts before continuing.", 409)
                if action in ("edit", "suspend", "restore", "delete"):
                    def confirm(password):
                        verify_operator(db, op, {"password": password})

                    account_editor.manage(db, cfg, op, form, confirm)
                else:
                    accounts.review(db, cfg, op, form)
            except Problem as exc:
                if action not in ("edit", "delete") or inline(req):
                    raise
                ctx["status_code"] = exc.status
                if action == "edit":
                    ctx.update(edit_error=exc.message, edit_id=form.get("id", ""), edit_form={
                        k: form.get(k, "")[:80] for k in
                        ("first_name", "middle_name", "last_name", "mode", "amount", "administrator", "revision")
                    })
                else:
                    ctx.update(delete_error=exc.message, delete_id=form.get("id", ""),
                               delete_confirm=form.get("confirm", "")[:32])
                return admin_page(db, req, ctx, "admin/people")
            queue = review_filter(form.get("return_status"))
            return redirect("/admin/people?saved=1" + (f"&status={queue}" if queue else ""))
        if path == "admin/settings":
            try:
                destination = settings.save(db, cfg, op, form)
            except Problem as exc:
                action = form.get("action")
                if inline(req) or action not in ("edit", "remove", "network", "infrastructure"):
                    raise
                # Rule validation precedes any writes. Restore only the visible
                # fields and keep the database version for optimistic locking.
                ctx.update(status_code=exc.status, rule_error=exc.message,
                           rule_category=form.get("category", action),
                           rule_id=form.get("id", ""),
                           rule_fields={key: form.get(key, "")[:60] for key in ("label", "address")}
                           if action != "remove" else {})
                return admin_page(db, req, ctx, "admin/network")
            return redirect("/admin/" + destination + "?saved=1")
        raise Problem("Unknown operation.", 404)
    if path == "setup":
        if not post:
            return page("setup", **ctx, requested=req.query_params.get("requested") == "1")
        if form.get("action") == "request":
            try:
                throttle(recovery=True)
                reset_requests.submit(db, cfg, form)
            except Problem as exc:
                if inline(req):
                    raise
                return page("setup", **ctx, status_code=exc.status, requested=False,
                            request_error=exc.message, username=form.get("username", "")[:32])
            return redirect("/setup?requested=1")
        req.state.setup_reservation = throttle()
        account = accounts.complete_setup(db, cfg, form)
        return sign_in(db, req, account)
    if path == "login" and post:
        return login(db, req, cfg, form, credential)
    if path in ("join", "accept") and post:
        try:
            if path == "join":
                return sign_in(db, req, accounts.register_hashed(db, cfg, form, credential))
            check(a, "Page not found.", 404)
            accounts.accept(db, a, cfg["terms"], form)
            return redirect("/dashboard")
        except identity.InvalidName as exc:
            return retry_name(db, req, ctx, form, exc)
        except accounts.TypedSignatureError as exc:
            if inline(req):
                raise  # Roll back the same transaction as other failed submissions.
            # Validation already confirmed the terms version and consent. Only
            # the typed name and validated identity fields may be repopulated.
            ctx.update(
                status_code=exc.status,
                signature_error=exc.message,
                typed=form.get("typed", "")[:80],
            )
            if path == "join":
                # Registration reserves an account number before validating the signature.
                db.rollback()
                return page("join", **ctx, profile=accounts.registration(form))
            return dashboard(db, ctx)
    if path == "tips" and not post:
        return page("tips", guides=guides.GUIDES, scopes=guides.SCOPES, mode_page="tips", **ctx)
    if path in ("", "join") and not post:
        if a:
            return redirect("/dashboard")
        return page("join" if path else "home", **ctx)
    if not a:
        if path == "dashboard":
            return redirect("/")
        raise Problem("Page not found.", 404)
    if path == "device" and post:
        check(a["status"] == "active" and a["patrol"] == cfg["patrol"], "Unknown device.", 404)
        check(
            accounts.signed(db, a["id"], cfg["terms"]["version"]),
            "Accept the current agreement before changing devices.",
            409,
        )
        action = form.get("action")
        if action == "add":
            try:
                manual_devices.register(db, a, s["device"], req.client.host if req.client else "", form)
            except Problem as exc:
                if inline(req) or exc.status != 400:
                    raise
                ctx.update(status_code=exc.status, device_error=exc.message,
                           device_name=form.get("name", "")[:45], device_mac=form.get("mac", "")[:32])
                return dashboard(db, ctx)
            return redirect("/dashboard?devices=1#devices")
        device = db.execute(
            "SELECT * FROM devices WHERE id=? AND account=? AND revoked=0",
            (s["device"] if form.get("id") == "current" else form.get("id"), a["id"]),
        ).fetchone()
        check(device, "Unknown device.", 404)
        if action == "forget":
            device_ownership.remove(db, device["id"])
        elif action == "name":
            db.execute(
                "UPDATE devices SET name=? WHERE id=?",
                (accounts.text(form.get("name", ""), "device name", 45), device["id"]),
            )
        else:
            check(action in ("pause", "resume"), "Unknown action.")
            db.execute("UPDATE devices SET paused=? WHERE id=?", (action == "pause", device["id"]))
        return redirect("/dashboard")
    check(path == "dashboard" and not post, "Page not found.", 404)
    ctx["show_devices"] = req.query_params.get("devices") == "1"
    return dashboard(db, ctx)


def dashboard(db, ctx):
    a, cfg = ctx["user"], ctx["cfg"]
    current = accounts.signed(db, a["id"], cfg["terms"]["version"])
    rows = db.execute(
        """SELECT d.id,d.name,d.last_login,d.paused,m.mac,l.device IS NOT NULL AS linked
           FROM devices d LEFT JOIN manual_devices m ON m.device=d.id
           LEFT JOIN traffic_links l ON l.device=d.id
           WHERE d.account=? AND d.revoked=0 ORDER BY d.last_login DESC,d.id DESC""", (a["id"],)
    ).fetchall()
    if a["status"] == "active":
        balance = state.balance(db, cfg, a)
        cycle = pace.personal_report(db, cfg, a, now=cfg["as_of"])
        usage = attribution.usage_month(db, cfg, a["person"], balance=balance)
        ctx.update(
            balance=balance,
            cycle=cycle,
            plot=charts.chart(cycle, cfg["plan"].zone),
            usage_month=usage,
            coverage=attribution.coverage(usage),
            device_totals=state.device_totals(db, cfg, a["person"]),
        )
    return page(
        "dashboard",
        **ctx,
        mode_page="dashboard",
        devices=rows,
        local_address=traffic.local_address,
        current=current,
        approvers=admins.approvers(db) if current and a["status"] == "pending" else [],
    )


def read_page(req, path):
    with state.database() as db:
        db.execute("PRAGMA query_only=ON")
        return handle(db, req, path, {}, readonly=True)


def run(req, path, form, credential=None):
    with state.database(write=True) as db:
        resp = handle(db, req, path, form, credential=credential)
        if hasattr(req.state, "browser_key"):
            remember_browser(resp, req.state.browser_key)
        if hasattr(req.state, "initial_cookie"):
            resp.headers.append("set-cookie", req.state.initial_cookie)
        return resp


@app.get("/health")
def health():
    with state.database() as db:
        info = traffic.status(db, state.config(db))
    if not info["enabled"]:
        return {"status": "ok", "mode": "preview", "enforcement": False, "version": __version__}
    mode = info["mode"]
    return {"status": "ok" if info["healthy"] else "degraded",
            "mode": mode, "enforcement": mode in ("quota", "block"),
            "monitoring": info["available"], "version": __version__}


@app.api_route("/{path:path}", methods=["GET", "POST"])
async def dispatch(request: Request, path: str):
    if path == captive.API_PATH:
        return await captive.api(request, CREW_HOST)
    try:
        form = {}
        if request.method == "POST":
            check(
                request.headers.get("origin", str(request.base_url).rstrip("/"))
                == str(request.base_url).rstrip("/"),
                "Use the local portal to submit this form.",
                403,
            )
            check(
                request.headers.get("content-type", "").split(";")[0]
                == "application/x-www-form-urlencoded",
                "Unsupported form format.",
                415,
            )
            body = bytearray()
            async for chunk in request.stream():
                check(len(body) + len(chunk) <= 400000, "Form too large.", 413)
                body.extend(chunk)
            try:
                form = dict(parse_qsl(body.decode(), max_num_fields=30, keep_blank_values=True))
            except ValueError as exc:
                raise Problem("Invalid form.") from exc
        # Some in-process clients do not run ASGI lifespan.
        slots = request.scope.get("state", {})
        read = (
            request.method == "GET"
            and session_cookie in request.cookies
            and not path.startswith("record/")
        )
        if read:
            try:
                async with slots.get("readers", nullcontext()):
                    return await run_in_threadpool(read_page, request, path)
            except NeedsWrite:
                pass
        authenticating = request.method == "POST" and path in ("login", "join")
        admission = slots.get("admissions", nullcontext()) if authenticating else nullcontext()
        async with admission:
            reservation = credential = None
            if authenticating:
                async with slots.get("hashers", nullcontext()):
                    reservation, credential = await run_in_threadpool(
                        prepare_credentials, request, path, form
                    )
            async with slots.get("writers", nullcontext()):
                response = await run_in_threadpool(run, request, path, form, credential)
            if path == "setup":
                reservation = getattr(request.state, "setup_reservation", None)
            if reservation is not None and response.status_code == 303:
                successful_attempt(reservation)
        if inline(request) and response.status_code == 303:
            return next_page(response)
        return response
    except Problem as exc:
        if inline(request):
            return JSONResponse({"message": exc.message}, status_code=exc.status)
        return HTMLResponse(
            templates.get_template("error.html").render(message=exc.message), status_code=exc.status
        )
