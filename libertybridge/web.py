"""Local recovery and direct HTTPS portal. Neither listener forwards network traffic."""

import os
import re
import secrets
import threading
import time
from collections import deque
from contextlib import asynccontextmanager
from datetime import datetime
from ipaddress import ip_address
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
    accounts,
    admins,
    appliance,
    attribution,
    charts,
    guides,
    pace,
    patrols,
    samples,
    settings,
    state,
)
from . import health as appliance_health
from .accounts import Problem, check
from .agreements import render_pdf
from .ipconfig import IPConfig
from .network import canonical_mac, evaluate
from .portal import is_lan, portal_address
from .state import HERE, digest


@asynccontextmanager
async def lifespan(app):
    state.init()
    yield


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


def date(stamp, zone="UTC", short=False):
    return (
        datetime.fromisoformat(stamp)
        .astimezone(ZoneInfo(zone))
        .strftime("%b %-d, %Y" if short else "%b %-d, %Y · %-I:%M %p %Z")
    )


templates.filters["date"] = date
attempts = deque()
gate = threading.Lock()


def throttle():
    with gate:
        t = time.monotonic()
        while attempts and attempts[0] < t - 60:
            attempts.popleft()
        check(len(attempts) < 35, "Too many attempts. Try again in a minute.", 429)
        attempts.append(t)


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
            return Response(status_code=404)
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


def sign_in(db, req, a):
    key, name = browser_identity(req)
    device = accounts.bind_browser(db, a["id"], digest(key), name)
    resp = redirect("/dashboard")
    rotate(db, req, resp, uid=a["id"], device=device)
    return remember_browser(resp, key)


def login(db, req, cfg, form):
    """Authenticate the shared form. Registration and test switching never enter this path."""
    if not CREW_ONLY and admins.registered(db, form):
        operator = admins.authenticate(db, form)
        resp = redirect("/dashboard")
        rotate(db, req, resp, operator=operator)
        return resp
    account = admins.crew_login(db, cfg, form) if CREW_ONLY else None
    return sign_in(db, req, account or accounts.authenticate(db, cfg, form))


def review_filter(value):
    return value if value in ("pending", "duplicates") else ""


def admin_page(db, req, ctx, path):
    section = path.removeprefix("admin/") if path != "admin" else "overview"
    check(
        section
        in (
            "overview",
            "people",
            "plan",
            "network",
            "agreement",
            "patrol",
            "administrators",
            "site",
        ),
        "Page not found.",
        404,
    )
    cfg = ctx["cfg"]
    if section == "overview":
        recorded = pace.report(db, cfg, sample=False, now=cfg["as_of"])
        view = req.query_params.get("view")
        sample = view == "sample" or (view is None and recorded.used == 0)
        cycle = pace.report(db, cfg, sample=True, now=cfg["as_of"]) if sample else recorded
        if sample:
            ctx.update(
                example=samples.service_report(cfg),
                show_example=req.query_params.get("crew") == "1",
            )
        ctx.update(
            health=appliance_health.snapshot(db),
            sample=sample,
            cycle=cycle,
            recorded=recorded,
            plot=charts.chart(cycle, cfg["plan"].zone),
        )
    if section == "network":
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
            """SELECT id,full_name,username,person,name_key,created,status,is_sample,administrator,
        quota_mode,custom_bytes,approved_at FROM accounts WHERE patrol=? ORDER BY created DESC,id DESC""",
            (cfg["patrol"],),
        )
    ]
    pending = [a for a in members if a["status"] == "pending"]
    if section == "people":
        versions = {}
        for uid, version in db.execute(
            """SELECT account, version FROM acceptance JOIN accounts ON accounts.id=account
               WHERE patrol=? ORDER BY version DESC""",
            (cfg["patrol"],),
        ):
            versions.setdefault(uid, []).append(version)
        for a in members:
            a["balance"] = state.balance(db, cfg, a)
            a["versions"] = versions.get(a["id"], [])
            a["signed"] = cfg["terms"]["version"] in a["versions"]
        matches = accounts.request_matches(members)
        for a in pending:
            a["prior"] = accounts.matching_people(db, cfg, a)
        # Review links also work without client-side filtering.
        reviewing = review_filter(req.query_params.get("status"))
        ctx.update(reviewing=reviewing, matches=matches)
        if reviewing:
            members.reverse()  # Oldest first, then lowest request number.
    if section == "overview":
        ctx.update(
            history=db.execute(
                "SELECT stamp,actor,event FROM audit ORDER BY id DESC LIMIT 10"
            ).fetchall()
        )
    if section == "patrol":
        ctx.update(archives=patrols.catalog(db), receipts=patrols.receipts(db, cfg["patrol"]))
    return page(
        "admin",
        **ctx,
        administrators=admins.directory(db) if section == "administrators" else [],
        members=members,
        pending=pending,
        scope=section,
        test_count=sum(a["is_sample"] for a in members),
        active=sum(a["status"] == "active" for a in members),
        unlimited=sum(a["status"] == "active" and a["quota_mode"] == "unlimited" for a in members),
        allocated=sum((state.allowance(cfg, a) or 0) for a in members if a["status"] == "active"),
        devices=db.execute("SELECT count(*) FROM devices WHERE revoked=0").fetchone()[0],
        policy=db.execute("SELECT * FROM policy ORDER BY category,id").fetchall(),
        saved=req.query_params.get("saved") == "1",
    )


def handle(db, req, path, form):
    post = req.method == "POST"
    cfg = state.config(db)
    if CREW_ONLY:
        check(not path.startswith(("admin", "operator")), "Page not found.", 404)
    s = session(db, req.cookies.get(session_cookie, ""))
    check(not (CREW_ONLY and s and s["operator"]), "Page not found.", 404)
    if post:
        check(
            s and secrets.compare_digest(s["csrf"].encode(), form.get("csrf", "").encode()),
            "Session expired. Start again from the portal.",
            403,
        )
        if path == "logout":
            db.execute("DELETE FROM sessions WHERE session_hash=?", (s["session_hash"],))
            resp = redirect("/")
            resp.delete_cookie(session_cookie, secure=bool(CREW_HOST))
            return resp
    if not s:
        resp = Response()
        token = rotate(db, req, resp)
        s = session(db, token)
        # Set the initial cookie in the same response as the sign-in form.
        req.state.initial_cookie = resp.headers["set-cookie"]
    a = db.execute("SELECT * FROM accounts WHERE id=?", (s["account"],)).fetchone()
    ctx = dict(cfg=cfg, plan=cfg["plan"], terms=cfg["terms"], user=a, session=s)
    op = s["operator"]
    if path == "login" and not post:
        return redirect("/")
    if path == "operator":
        check(not post, "Use the main sign-in page.", 404)
        return redirect("/")
    if (op or a) and path in ("", "join", "setup", "login"):
        return redirect("/dashboard")
    if op and path == "dashboard" and not post:
        # Operator access survives a patrol change or a personal quota suspension.
        # Register a personal device only on an actual visit to My usage.
        try:
            a = admins.crew_account(db, cfg, op)
        except Problem as exc:
            return page("usage_unavailable", **ctx, message=exc.message)
        if s["device"] is None:
            key, name = browser_identity(req)
            device = accounts.bind_browser(db, a["id"], digest(key), name)
            db.execute(
                "UPDATE sessions SET device=? WHERE session_hash=?", (device, s["session_hash"])
            )
            s = dict(s, account=a["id"], device=device)
            req.state.browser_key = key
        ctx.update(session=s, user=a)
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
        if path == "admin/archives/delete":
            throttle()
            admins.verify(db, op, form.get("current_password", ""))
            patrols.delete(db, op, form)
            return redirect("/admin/patrol?saved=1")
        if path == "admin/my-usage":
            return redirect("/dashboard")
        if path == "admin/test-crew":
            check(
                form.get("current") == str(cfg["patrol"]),
                "The patrol changed. Reload the page.",
                409,
            )
            action = form.get("action")
            if action == "switch":
                account = db.execute(
                    """SELECT * FROM accounts WHERE id=? AND patrol=? AND is_sample=1 AND administrator IS NULL AND status IN ('pending','active')""",
                    (form.get("id"), cfg["patrol"]),
                ).fetchone()
                check(account, "Choose an active or pending test account.", 409)
                state.audit(db, op, f"Switched to test account {account['username']}")
                return sign_in(db, req, account)
            if action == "create":
                samples.create(db, cfg, op)
            else:
                check(
                    action == "clear" and form.get("confirm") == "yes",
                    "Confirm removal of test accounts.",
                )
                samples.clear(db, cfg, op)
            return redirect("/admin/people?saved=1")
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
            throttle()
            admins.manage(db, op, form)
            return redirect(
                "/" if form.get("action") == "password" else "/admin/administrators?saved=1"
            )
        if path == "admin/setup":
            member, code = accounts.issue_setup(db, cfg, op, form)
            if inline(req):
                receipt = templates.get_template("setup_receipt.html").render(
                    member=member, code=code
                )
                return JSONResponse({"receipt": receipt, "location": "/admin/people"})
            return page("setup_code", **ctx, member=member, code=code)
        if path == "admin/review":
            accounts.review(db, cfg, op, form)
            queue = review_filter(form.get("return_status"))
            return redirect("/admin/people?saved=1" + (f"&status={queue}" if queue else ""))
        if path == "admin/settings":
            return redirect("/admin/" + settings.save(db, cfg, op, form) + "?saved=1")
        if path == "admin/check":
            return simulate(db, cfg, ctx, form, as_json=inline(req))
        raise Problem("Unknown operation.", 404)
    if path == "setup":
        if not post:
            return page("setup", **ctx)
        throttle()
        account = accounts.complete_setup(db, cfg, form)
        return sign_in(db, req, account)
    if path == "login" and post:
        throttle()
        return login(db, req, cfg, form)
    if path in ("join", "accept") and post:
        try:
            if path == "join":
                throttle()
                return sign_in(db, req, accounts.register(db, cfg, form))
            check(a, "Page not found.", 404)
            accounts.accept(db, a, cfg["terms"], form)
            return redirect("/dashboard")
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
        return page("tips", guides=guides.GUIDES, scopes=guides.SCOPES, **ctx)
    if path in ("", "join") and not post:
        if a:
            return redirect("/dashboard")
        return page("join" if path else "home", **ctx)
    if not a:
        if path == "dashboard":
            return redirect("/")
        raise Problem("Page not found.", 404)
    if path == "device" and post:
        device = db.execute(
            "SELECT * FROM devices WHERE id=? AND account=? AND revoked=0",
            (form.get("id"), a["id"]),
        ).fetchone()
        check(a["status"] == "active" and device, "Unknown device.", 404)
        check(
            accounts.signed(db, a["id"], cfg["terms"]["version"]),
            "Accept the current agreement before changing devices.",
            409,
        )
        action = form.get("action")
        if action == "forget":
            db.execute("UPDATE devices SET revoked=1 WHERE id=?", (device["id"],))
            db.execute("DELETE FROM sessions WHERE device=?", (device["id"],))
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
    return dashboard(db, ctx)


def dashboard(db, ctx):
    a, cfg = ctx["user"], ctx["cfg"]
    current = accounts.signed(db, a["id"], cfg["terms"]["version"])
    rows = db.execute(
        "SELECT * FROM devices WHERE account=? AND revoked=0 ORDER BY last_login DESC", (a["id"],)
    ).fetchall()
    usage = state.breakdown(db, cfg, a["person"])
    return page(
        "dashboard",
        **ctx,
        devices=rows,
        usage=usage,
        estimates=attribution.breakdown(db, cfg, a["person"], daily=usage["days"]),
        balance=state.balance(db, cfg, a),
        current=current,
        approvers=admins.approvers(db) if current and a["status"] == "pending" else [],
    )


DECISIONS = {
    "local": "Local traffic passes without metering. Service permissions still apply.",
    "infrastructure": "Crew login and quotas are bypassed. Usage counts as infrastructure.",
    "blocked": "Internet traffic is blocked. External IPv6 is blocked for all devices in this preview.",
    "paused": "Internet access is paused for this device.",
    "exhausted": "The shared allowance is used up. Internet access is blocked on all linked devices.",
    "fault": "External traffic is blocked. Check the address and accounting status.",
    "allowed": "Internet is allowed. Uploads and downloads count toward the shared allowance.",
    "unlimited": "Internet is allowed. Uploads and downloads are metered without a quota.",
}


def simulate(db, cfg, ctx, f, *, as_json=False):
    policy = db.execute("SELECT * FROM policy").fetchall()
    remote = f.get("remote", "").strip()
    try:
        if "%" in remote:
            raise ValueError
        remote = str(ip_address(remote))
    except ValueError as exc:
        raise Problem("Enter a valid remote IPv4 or IPv6 address.") from exc
    mac = ""
    if f.get("mac"):
        try:
            mac = canonical_mac(f["mac"])
        except ValueError as exc:
            raise Problem("Use a valid device MAC address.") from exc
    state_name = f.get("state")
    check(
        state_name in ("guest", "active", "exhausted", "paused", "fault", "unlimited"),
        "Choose a device state.",
    )
    decision = evaluate(
        remote,
        networks=[x["address"] for x in policy if x["category"] == "network"],
        infrastructure=any(
            x["category"] == "infrastructure" and x["address"] == mac for x in policy
        ),
        approved=state_name != "guest",
        paused=state_name == "paused",
        healthy=state_name != "fault",
        bytes_left=None
        if state_name == "unlimited"
        else 0
        if state_name == "exhausted"
        else cfg["plan"].allowance_bytes,
    )
    description = "unlimited" if decision == "allowed" and state_name == "unlimited" else decision
    result = dict(decision=decision, remote=remote, message=DECISIONS[description])
    if as_json:
        return JSONResponse(result)
    return page("decision", **ctx, **result)


def run(req, path, form):
    with state.database(write=True) as db:
        resp = handle(db, req, path, form)
        if hasattr(req.state, "browser_key"):
            remember_browser(resp, req.state.browser_key)
        if hasattr(req.state, "initial_cookie"):
            resp.headers.append("set-cookie", req.state.initial_cookie)
        return resp


@app.get("/health")
def health():
    with state.database() as db:
        db.execute("SELECT id FROM settings").fetchone()
    return {"status": "ok", "mode": "preview", "enforcement": False}


@app.api_route("/{path:path}", methods=["GET", "POST"])
async def dispatch(request: Request, path: str):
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
        response = await run_in_threadpool(run, request, path, form)
        if inline(request) and response.status_code == 303:
            return next_page(response)
        return response
    except Problem as exc:
        if inline(request):
            return JSONResponse({"message": exc.message}, status_code=exc.status)
        return HTMLResponse(
            templates.get_template("error.html").render(message=exc.message), status_code=exc.status
        )
