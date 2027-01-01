"""Exercise the portal end to end with independent in-process browser sessions."""

import asyncio
import importlib.util
import itertools
import os
import re
import time
import unittest
from collections import deque
from datetime import UTC, datetime
from tempfile import TemporaryDirectory
from unittest.mock import patch

from fastapi.testclient import TestClient

from libertybridge import (
    __version__,
    account_editor,
    admins,
    live_meter,
    samples,
    state,
    traffic,
    upstream,
    web,
)
from libertybridge.billing import GB, TB, Plan

ORIGIN = "http://127.0.0.1:8787"
PASSWORD = "test-only passphrase"
APPLICATION = dict(
    username="morgan",
    first_name="Morgan",
    last_name="Stone",
    password=PASSWORD,
    confirm=PASSWORD,
    version="1",
    agree="yes",
    method="typed",
    typed="Morgan Stone",
)
DRAWING = "[[[0,0.8],[0.2,0.1],[0.7,0.7],[1,0.5]]]"
REVIEWED = "/admin/people?saved=1"


class AdmissionTests(unittest.IsolatedAsyncioTestCase):
    async def test_waiting_for_writes_cannot_exhaust_valid_logins(self):
        # Run real dispatch and throttling while a slow commit lets the
        # password workers get ahead. No credentials or database are needed.
        self.enterContext(patch.object(state, "init"))
        self.enterContext(patch.object(web, "attempts", deque()))
        slots = await self.enterAsyncContext(web.lifespan(web.app))
        peak = 0

        async def receive():
            return {"type": "http.request", "body": b""}

        def request():
            return web.Request(
                dict(
                    type="http",
                    method="POST",
                    path="/login",
                    state=slots,
                    headers=[(b"content-type", b"application/x-www-form-urlencoded")],
                ),
                receive,
            )

        async def worker(fn, *args):
            nonlocal peak
            if fn is web.prepare_credentials:
                t = web.throttle()
                peak = max(peak, len(web.attempts))
                return t, None
            self.assertIs(fn, web.run)
            await asyncio.sleep(0)
            return web.redirect("/dashboard")

        with patch.object(web, "run_in_threadpool", worker):
            responses = await asyncio.gather(
                *(web.dispatch(request(), "login") for _ in range(140))
            )
        self.assertEqual({r.status_code for r in responses}, {303})
        self.assertLess(peak, 35)
        self.assertFalse(web.attempts)


class PortalCase(unittest.TestCase):
    portal = web
    origin = ORIGIN

    def setUp(self):
        directory = self.enterContext(TemporaryDirectory())
        self.enterContext(patch.dict(os.environ, LIBERTYBRIDGE_DATA=directory))
        self.enterContext(
            patch.object(self.portal.appliance, "_SOCKET", directory + "/network.sock")
        )
        self.enterContext(patch.object(self.portal, "attempts", deque()))
        self.enterContext(patch.object(self.portal, "enrollments", deque()))
        # Hold the billing cycle fixed across requests, independent of the host clock.
        clock = self.enterContext(patch.object(state, "datetime", wraps=datetime))
        clock.now.return_value = datetime(2026, 1, 15, tzinfo=UTC)
        self.admin = self.browser()
        self.admin_login = dict(username="operator-test", password=PASSWORD)
        with state.database(write=True) as db:
            admins.bootstrap(
                db,
                dict(**self.admin_login, first_name="Test", last_name="Operator", confirm=PASSWORD),
            )
        self.post(self.admin, "/login", "/dashboard", **self.admin_login)
        self.member = self.browser()

    def browser(self, start="/", **options):
        client = self.enterContext(
            TestClient(self.portal.app, base_url=self.origin, follow_redirects=False, **options)
        )
        page = self.get(client, start)
        self.assertIn(self.session(client)["csrf"], page.text)
        return client

    def session(self, client):
        with state.database() as db:
            return self.portal.session(db, client.cookies[self.portal.session_cookie])

    def row(self, query, *args):
        with state.database() as db:
            return db.execute(query, args).fetchone()

    def check_response(self, response, expected):
        status = 303 if isinstance(expected, str) else expected
        self.assertEqual(response.status_code, status, str(response.url))
        if status == 303:
            self.assertEqual(response.headers["location"], expected)
        return response

    def get(self, client, path, expected=200):
        return self.check_response(client.get(path), expected)

    def post(self, client, path, expected, **fields):
        form = {"csrf": self.session(client)["csrf"], **fields}
        return self.check_response(client.post(path, data=form), expected)

    def join(self, client, **fields):
        self.post(client, "/join", "/dashboard", **(APPLICATION | fields))
        return self.session(client)["account"]

    def revision(self, uid):
        return account_editor.revision(self.row("SELECT * FROM accounts WHERE id=?", uid))

    def approve(self, uid, expected=REVIEWED, **fields):
        self.post(
            self.admin,
            "/admin/review",
            expected,
            id=uid,
            action="approve",
            **({"verified": "yes"} | fields),
        )
        return self.row("SELECT * FROM accounts WHERE id=?", uid)["person"]


class PortalTests(PortalCase):
    def test_internet_switch_requires_password_for_every_change(self):
        with state.database(write=True) as db:
            db.execute("UPDATE traffic_state SET capture=?,controller=?", (int(time.time()),) * 2)
            db.execute("INSERT INTO policy VALUES(1,'network','10.0.0.0/24','Lab')")
        path = "/admin/traffic-mode"
        self.assertIn("Confirm internet block", self.get(self.admin, "/admin/traffic-status").text)
        self.assertIn("upload_bytes", self.get(self.admin, "/admin/traffic.csv").text)
        self.get(self.member, "/admin/traffic.csv", "/")
        self.post(self.member, path, "/", mode="block", previous="monitor", password=PASSWORD)
        for previous, mode in (("monitor", "quota"), ("quota", "block"), ("block", "monitor")):
            args = dict(mode=mode, previous=previous, section="people")
            self.post(self.admin, path, 401, **args)
            self.post(self.admin, path, 401, **args, password="incorrect")
            self.post(self.admin, path, 403, **args, password=PASSWORD, csrf="incorrect")
            self.assertEqual(self.row("SELECT requested FROM traffic_state")[0], previous)
            self.post(self.admin, path, "/admin/people", **args, password=PASSWORD)
            self.post(self.admin, path, 409, **args, password=PASSWORD)
            self.assertEqual(self.row("SELECT requested FROM traffic_state")[0], mode)
        self.assertEqual(
            self.row("SELECT count(*) FROM audit WHERE event LIKE 'Requested internet mode%'")[0], 3
        )

    def test_captive_portal_toggle_and_live_status_do_not_change_internet_mode(self):
        from libertybridge import portal_settings

        url = "/admin/captive-portal"
        saved = "/admin/network?saved=1&portal=1#captive-portal"
        status = "/admin/traffic-status?section=network"
        mac = "00:00:5e:00:53:ab"
        with state.database(write=True) as db:
            db.execute("UPDATE traffic_state SET capture=?,controller=?", (int(time.time()),) * 2)
            db.execute("INSERT INTO portal_peers VALUES('10.0.0.2',4321,0,?,123)", (mac,))
            self.assertEqual(portal_settings.read(db), portal_settings.Settings())
        page = self.get(self.admin, "/admin/network").text
        self.assertIn('id="portal-status">Off', page)
        self.assertIn("/captive-portal/api", page)
        self.assertNotIn('value="test"', page)
        self.assertNotIn('name="previous_mac"', page)
        self.assertNotIn('name="mac"', page)
        fields = dict(mode="on", previous="off", password=PASSWORD)
        self.post(self.admin, url, saved, **fields)
        self.assertIn("On for all devices · Inactive", self.get(self.admin, saved).text)
        self.assertIsNone(self.row("SELECT * FROM portal_peers"))
        self.assertEqual(
            tuple(self.row("SELECT mode,requested FROM traffic_state")), ("monitor", "monitor")
        )
        with state.database(write=True) as db:
            prompts = portal_settings.read(db)
            self.assertEqual(prompts, portal_settings.Settings("on"))
            db.execute("UPDATE traffic_state SET mode='quota',requested='quota'")
        self.assertIn("On for all devices · Active", self.get(self.admin, status).text)
        for changes in (dict(ready=False), dict(requested="monitor"), dict(mode="block")):
            self.assertFalse(
                prompts.active(dict(ready=True, mode="quota", requested="quota") | changes)
            )
        stale = self.post(self.admin, url, 409, **fields)
        self.assertIn("Reload saved settings", stale.text)
        self.post(self.admin, url, saved, previous="on", mode="off", password=PASSWORD)
        self.assertEqual(self.row("SELECT mode FROM portal_settings")[0], "off")
        self.assertEqual(
            tuple(self.row("SELECT mode,requested FROM traffic_state")), ("quota", "quota")
        )
        self.assertEqual(
            self.row("SELECT count(*) FROM audit WHERE event LIKE 'Captive portal prompts%'")[0], 2
        )

    def test_captive_portal_permissions_validation_and_html_fallback(self):
        url = "/admin/captive-portal"
        fields = dict(mode="on", previous="off", password=PASSWORD)
        self.approve(self.join(self.member))
        self.post(self.member, url, 403, **fields)
        self.post(self.admin, url, 403, **fields, csrf="")
        unauthorized = self.post(self.admin, url, 401, **dict(fields, password=""))
        self.assertIn('value="on" selected', unauthorized.text)
        self.post(self.admin, url, 400, **dict(fields, mode="other"))
        fields.update(mode="test", mac="00:00:5e:00:53:01")
        failed = self.post(self.admin, url, 400, **fields)
        self.assertIn('id="portal-error"', failed.text)
        self.assertNotIn(fields["mac"], failed.text)
        self.assertNotIn('value="test"', failed.text)
        self.assertNotIn(PASSWORD, failed.text)
        inline = self.admin.post(
            url,
            data=dict(fields, csrf=self.session(self.admin)["csrf"]),
            headers={"Accept": "application/json"},
        )
        self.assertEqual(inline.status_code, 400)
        self.assertIn(inline.json()["message"], failed.text)
        self.assertEqual(self.row("SELECT mode FROM portal_settings")[0], "off")

    def test_signed_profile_receives_only_verified_live_service_usage(self):
        uid = self.join(self.member)
        self.approve(uid)
        device = self.session(self.member)["device"]
        address = "192.168.3.12"
        mac = "02:00:00:00:00:19"
        with state.database(write=True) as db:
            db.execute("INSERT INTO policy VALUES(1,'network','192.168.3.0/24','Lab')")
            db.execute("UPDATE traffic_state SET capture=?,controller=?", (int(time.time()),) * 2)
            cfg = state.config(db)
            policy = traffic.policy(db)
            traffic.queue_peer(db, device, (address, 2345))
            traffic.match_peers(db, {(address, 2345): (4, mac)}, *policy)
            owners = traffic.bindings(db, cfg, *policy)
            readings = {(4, mac, address, "steam"): (101, 202), (0, mac, address, "icloud"): (3, 4)}
            live_meter.record(db, cfg, readings, *policy, owners)
        user = self.get(self.member, "/dashboard").text
        self.assertIn("Steam", user)
        self.assertIn("303 bytes", user)
        self.assertNotIn("iCloud", user)
        self.get(self.member, "/admin/traffic.csv", 403)
        self.get(self.member, "/admin/traffic-status", 403)
        for path in ("/admin", "/admin/traffic-status"):
            result = self.get(self.admin, path).text
            self.assertIn("Steam", result)
            self.assertIn("iCloud", result)
            self.assertIn("310 bytes", result)
            self.assertNotIn(mac, result)
            self.assertNotIn(address, result)
        self.assertIn("assigned,steam,101,202", self.get(self.admin, "/admin/traffic.csv").text)

    def test_personal_domains_and_admin_review_are_isolated(self):
        from libertybridge import policy_events

        uid = self.join(self.member)
        self.approve(uid)
        device = self.session(self.member)["device"]
        link = (4, "02:00:00:00:00:19", "192.168.3.12")
        with state.database(write=True) as db:
            db.execute("INSERT INTO policy VALUES(1,'network','192.168.3.0/24','Lab')")
            db.execute("UPDATE traffic_state SET capture=?,controller=?", (int(time.time()),) * 2)
            cfg, policy = state.config(db), traffic.policy(db)
            live_meter.record(db, cfg, {(*link, "unknown"): (10, 20)}, *policy, {})
            traffic.queue_peer(db, device, (link[-1], 2345))
            traffic.match_peers(db, {(link[-1], 2345): link[:2]}, *policy)
            owners = traffic.bindings(db, cfg, *policy)
            live_meter.record(db, cfg, {(*link, "site"): (10, 20)}, *policy, owners)
            live_meter.sites(db, cfg, {(link, "example.com"): (10, 20)}, owners)
            with patch.object(
                policy_events.policy_domains, "match", return_value=("adult", "example.org")
            ):
                policy_events.record(
                    db, cfg, [(link, "adult", "tls", "example.org", 65536)], owners
                )
        self.assertIn("example.com", self.get(self.member, "/dashboard").text)
        self.assertNotIn("example.com", self.get(self.admin, "/dashboard").text)
        alerts = self.get(self.admin, "/admin/alerts/history").text
        self.assertIn("example.org", alerts)
        self.assertIn("<b>MORGAN STONE</b>", alerts)
        self.get(self.member, "/admin/alerts", 403)
        directory = self.get(self.admin, "/admin/people").text
        self.assertNotIn("earlier-usage", directory)
        self.assertIn("address-policy", self.get(self.admin, "/admin/network").text)
        self.post(
            self.admin,
            "/admin/earlier-usage",
            404,
            device=device,
            reviewed="yes",
            password=PASSWORD,
        )
        self.post(self.admin, "/admin/address-policy", 401, hardware_only="0", previous="1")
        self.post(
            self.admin,
            "/admin/address-policy",
            "/admin/network?saved=1",
            hardware_only="0",
            previous="1",
            password=PASSWORD,
        )
        self.assertFalse(self.row("SELECT hardware_only FROM traffic_settings")[0])
        self.post(
            self.admin,
            "/admin/review",
            REVIEWED,
            id=uid,
            action="delete",
            previous="active",
            confirm="morgan",
            removal="erase-agreements",
            password=PASSWORD,
        )
        alerts = self.get(self.admin, "/admin/alerts/history").text
        self.assertIn("example.org", alerts)
        self.assertIn("<b>Former member</b>", alerts)
        self.assertNotIn("morgan", alerts.lower())
        self.assertNotIn("<small>None</small>", alerts)

    def test_data_guides_are_local_and_start_with_collapsed_topics(self):
        page = self.get(self.member, "/tips").text
        self.assertNotIn("**", page)
        self.assertNotRegex(page, r'<(?:script|link|img) [^>]*(?:src|href)="(?:https?:)?//')
        self.assertIn("Next reset", page)
        self.assertIn("America/Los_Angeles", page)
        for key in ("iphone", "android", "windows", "mac", "games", "consoles", "media"):
            self.assertIn(f'data-guide="{key}"', page)
            self.assertIn(f'id="{key}"', page)
        iphone = page.split('id="iphone"', 1)[1].split("</article>", 1)[0]
        self.assertNotIn('<details class="guide-topic" open', page)
        for title in ("Turn on Low Data Mode", "Turn off iCloud Backup"):
            self.assertRegex(
                iphone, rf'<details class="guide-topic">\s*<summary><span>{title}</span>'
            )
        self.assertIn("Automatically Download", iphone)
        self.assertIn("Back Up Now", iphone)
        self.assertIn("Back ashore", iphone)
        self.assertEqual(self.row("SELECT count(*) FROM accounts")[0], 0)
        for asset in ("guides.css", "guides.js"):
            self.get(self.member, "/static/" + asset)

    def test_correct_logins_free_only_their_own_failure_slot(self):
        previous = web.throttle()
        self.post(self.member, "/login", "/dashboard", **self.admin_login)
        self.assertEqual(list(web.attempts), [previous])
        self.post(self.member, "/logout", "/")
        self.get(self.member, "/")
        self.post(self.member, "/login", 401, username="operator-test", password="invalid")
        self.assertEqual(len(web.attempts), 2)
        for _ in range(33):
            web.throttle()
        with patch.object(web.identity, "verify_password") as verify:
            self.post(self.member, "/login", 429, **self.admin_login)
            verify.assert_not_called()

    def test_enrollment_budget_allows_a_crew_and_preserves_sign_in(self):
        with patch.object(web.time, "monotonic", return_value=100):
            for _ in range(180):
                web.successful_attempt(web.throttle(enrollment=True))
            with self.assertRaises(web.Problem) as exc:
                web.throttle(enrollment=True)
            self.assertEqual(exc.exception.status, 429)
            self.assertFalse(web.attempts)
            web.successful_attempt(web.throttle())
        with patch.object(web.time, "monotonic", return_value=161):
            web.throttle(enrollment=True)
            self.assertEqual(len(web.enrollments), 1)

    def test_operator_disabled_while_hashing_cannot_sign_in(self):
        original = web.identity.verify_password

        def revoke(stored, password):
            original(stored, password)
            # There must be no transaction held by the hash worker at this point.
            with state.database(write=True) as db:
                db.execute("UPDATE administrators SET enabled=0")

        with patch.object(web.identity, "verify_password", side_effect=revoke):
            self.post(self.member, "/login", 409, **self.admin_login)
        self.assertIsNone(self.session(self.member)["operator"])

    def test_password_change_or_signout_during_credential_work(self):
        self.join(self.member)
        self.post(self.member, "/logout", "/")
        self.get(self.member, "/")
        original = web.identity.verify_password

        def reset(stored, password):
            original(stored, password)
            with state.database(write=True) as db:
                db.execute("UPDATE accounts SET password_hash=NULL")

        with patch.object(web.identity, "verify_password", side_effect=reset):
            self.post(self.member, "/login", 409, **APPLICATION)
        self.assertIsNone(self.session(self.member)["account"])

        def expire(stored, password):
            original(stored, password)
            with state.database(write=True) as db:
                db.execute("DELETE FROM sessions")

        with patch.object(web.identity, "verify_password", side_effect=expire):
            self.post(self.member, "/login", 403, **self.admin_login)
        self.assertIsNone(self.session(self.member))

    def test_dashboard_can_read_while_a_writer_is_preparing(self):
        # First open creates any missing administrator patrol memberships.
        self.get(self.admin, "/admin/people")
        uid = self.join(self.member)
        self.approve(uid)
        with state.database(write=True) as db:
            db.execute("UPDATE accounts SET full_name='Uncommitted'")
            response = self.get(self.member, "/dashboard")
            self.assertIn("Morgan Stone", response.text)
            self.assertNotIn("Uncommitted", response.text)
            self.get(self.admin, "/admin/people")
            db.rollback()

    def test_public_pages_and_operator_boundary(self):
        health = self.get(self.member, "/health")
        self.assertEqual(
            health.json(),
            {"status": "ok", "mode": "preview", "enforcement": False, "version": __version__},
        )
        self.assertEqual(health.headers["cache-control"], "no-store")
        self.get(self.member, "/join")
        self.get(self.member, "/tips")
        self.assertTrue(self.get(self.member, "/terms.pdf").content.startswith(b"%PDF-"))
        self.get(self.member, "/dashboard", "/")
        self.get(self.member, "/admin", "/")
        self.post(self.member, "/login", 401, code="obsolete")
        self.post(self.member, "/admin/settings", "/", action="retire", confirm="END PATROL 1")
        self.assertEqual(self.row("SELECT patrol FROM settings")[0], 1)
        for section in (
            "",
            "/people",
            "/plan",
            "/network",
            "/agreement",
            "/patrol",
            "/site",
            "/inbox",
            "/alerts",
            "/alerts/usage",
            "/alerts/history",
            "/status",
        ):
            self.get(self.admin, "/admin" + section)
        self.post(self.admin, "/logout", "/")
        self.get(self.admin, "/admin", "/")

    def test_forms_require_same_origin_and_session_token(self):
        self.post(self.member, "/join", 403, csrf=self.session(self.admin)["csrf"], **APPLICATION)
        self.check_response(self.member.post("/join", data=APPLICATION), 403)
        valid = dict(APPLICATION, csrf=self.session(self.member)["csrf"])
        response = self.member.post("/join", data=valid, headers={"origin": "http://example.test"})
        self.check_response(response, 403)
        self.check_response(self.member.post("/join", json=valid), 415)
        self.check_response(self.member.get("/", headers={"host": "example.test"}), 400)
        self.assertIsNone(self.row("SELECT id FROM accounts"))

    def test_registration_approval_and_private_agreement(self):
        initial_cookie = self.member.cookies["lb"]
        self.post(self.member, "/join", 400, **dict(APPLICATION, typed="Different Name"))
        self.assertIsNone(self.row("SELECT id FROM accounts"))
        uid = self.join(self.member)
        self.assertNotEqual(initial_cookie, self.member.cookies["lb"])
        account = self.row("SELECT * FROM accounts WHERE id=?", uid)
        self.assertEqual(account["status"], "pending")
        self.assertNotEqual(account["password_hash"], PASSWORD)
        self.assertIn("Pending approval", self.get(self.member, "/dashboard").text)
        self.get(self.admin, "/admin/people")
        self.post(self.member, "/admin/review", 403, id=uid, action="approve", verified="yes")
        self.post(
            self.member, "/device", 404, id=self.session(self.member)["device"], action="pause"
        )
        self.assertIsNone(self.approve(uid, 400, verified="no"))
        self.assertIsNotNone(self.approve(uid))
        self.approve(uid, 409)
        self.assertIn("26.78 GB", self.get(self.member, "/dashboard").text)
        path = f"/record/{uid}/1.pdf"
        receipt = self.get(self.member, path)
        self.assertEqual(receipt.headers["content-type"], "application/pdf")
        self.assertTrue(receipt.content.startswith(b"%PDF-"))
        self.assertEqual(receipt.content, self.get(self.admin, path).content)
        self.assertEqual(receipt.content, self.row("SELECT document FROM acceptance")[0])
        visitor = self.browser()
        self.get(visitor, path, 403)
        self.join(visitor, username="tom", first_name="Tom", last_name="Rivers", typed="Tom Rivers")
        self.get(visitor, path, 403)

    def test_admin_names_are_uppercase_without_changing_crew_or_signatures(self):
        name = "zOë J. O’Neil-Straße"
        uid = self.join(
            self.member, first_name="zOë", middle_name="J.", last_name="O’Neil-Straße", typed=name
        )
        self.assertIn(name, self.get(self.member, "/dashboard").text)
        self.approve(uid)
        for path in ("/admin", f"/admin/people?account={uid}", "/admin/agreement"):
            with self.subTest(path=path):
                screen = self.get(self.admin, path).text
                self.assertIn("ZOË J. O’NEIL-STRASSE", screen)
                self.assertNotIn(name, screen)
                self.assertIn("morgan", screen)
        self.assertIn(f"<h1>{name}</h1>", self.get(self.member, "/dashboard").text)
        row = self.row(
            """SELECT a.full_name, p.full_name, s.signature FROM accounts a
               JOIN people p ON p.id=a.person JOIN acceptance s ON s.account=a.id WHERE a.id=?""",
            uid,
        )
        self.assertEqual(tuple(row), (name, name, name))
        self.get(self.admin, "/admin/administrators", "/admin/people")
        self.assertIn("TEST OPERATOR", self.get(self.admin, "/admin/people").text)
        self.assertIn("Sign as Test Operator", self.get(self.admin, "/dashboard").text)

    def test_invalid_name_retains_only_identity_fields_for_all_registration_forms(self):
        fields = dict(
            APPLICATION, middle_name="Kai", last_name="St--one", typed="Morgan Kai St--one"
        )
        for client, path, extra, panel in (
            (self.member, "/join", {}, None),
            (self.admin, "/admin/setup", dict(action="add", verified="yes"), "manual-account"),
            (
                self.admin,
                "/admin/setup",
                dict(action="add", administrator="yes", current_password=PASSWORD),
                "manual-account",
            ),
        ):
            with self.subTest(path=path):
                form = fields | extra
                response = client.post(
                    path,
                    data=dict(form, csrf=self.session(client)["csrf"]),
                    headers={"Accept": "application/json"},
                )
                self.assertEqual(response.status_code, 400)
                message = response.json()["message"]
                self.assertIn("last name", message)
                page = self.post(client, path, 400, **form).text
                self.assertIn(message, page)
                self.assertIn('id="name-error" role="alert"', page)
                self.assertRegex(page, r'<input name="last_name"[^>]*aria-invalid="true" autofocus')
                if panel:
                    self.assertRegex(page, f'<details[^>]*id="{panel}"[^>]* open>')
                for key in ("first_name", "middle_name", "last_name", "username"):
                    self.assertIn(f'name="{key}" value="{fields[key]}"', page)
                self.assertNotIn(PASSWORD, page)
                self.assertNotIn(fields["typed"], page)
        self.assertEqual(self.row("SELECT last_account FROM settings")[0], 0)
        self.assertIsNone(self.row("SELECT 1 FROM accounts"))
        self.assertEqual(self.row("SELECT count(*) FROM administrators")[0], 1)

    def test_signature_fallback_keeps_safe_fields_and_allows_retry(self):
        signup = dict(APPLICATION, middle_name="Kai", typed="Morgan Kai Ston")
        page = self.post(self.member, "/join", 400, **signup).text
        self.assertIn('action="/join"', page)
        self.assertNotIn(PASSWORD, page)
        for field in ("first_name", "middle_name", "last_name", "username"):
            self.assertRegex(page, f'<input(?=[^>]*name="{field}")[^>]*value="{signup[field]}"')
        self.assertIn(self.session(self.member)["csrf"], page)
        for table in ("accounts", "acceptance", "devices"):
            self.assertIsNone(self.row(f"SELECT 1 FROM {table}"))
        self.assertEqual(self.row("SELECT last_account FROM settings")[0], 0)
        uid = self.join(self.member, middle_name="Kai", typed="Morgan Kai Stone")
        self.approve(uid)
        self.post(
            self.admin,
            "/admin/settings",
            "/admin/agreement?saved=1",
            action="publish",
            version="1",
            vessel="Test vessel",
            body="Revised agreement for a new signature.",
            publish="yes",
        )
        renewal = dict(agree="yes", version="2", method="typed", typed="Morgan Kai Ston")
        retry = self.post(self.member, "/accept", 400, **renewal).text
        self.assertRegex(retry, r"<details[^>]*open")
        self.assertIn('action="/accept"', retry)
        for screen in (page, retry):
            self.assertRegex(
                screen,
                r'<\w+(?=[^>]*class="form-result")(?=[^>]*id="signature-error")[^>]*role="alert"',
            )
            self.assertIn("Morgan Kai Stone", screen)
            self.assertIn('value="Morgan Kai Ston"', screen)
            self.assertRegex(
                screen, r'<input(?=[^>]*name="typed")(?=[^>]*aria-invalid="true")[^>]*autofocus'
            )
            self.assertRegex(screen, r'<input(?=[^>]*name="agree")[^>]*checked')
        self.assertIsNone(self.row("SELECT 1 FROM acceptance WHERE version=2"))
        self.post(self.member, "/accept", "/dashboard", **dict(renewal, typed="Morgan Kai Stone"))
        self.assertEqual(self.row("SELECT count(*) FROM acceptance WHERE account=?", uid)[0], 2)

    def test_signed_pending_request_shows_enabled_admin_names_only(self):
        url = "/admin/setup"
        secondary = dict(
            username="extra-reviewer",
            first_name="Robin",
            middle_name="Kai",
            last_name="Example",
            action="add",
            administrator="yes",
            password=PASSWORD,
            confirm=PASSWORD,
            current_password=PASSWORD,
        )
        self.post(self.admin, url, REVIEWED, **secondary)
        self.assertNotIn("Robin Kai Example", self.get(self.member, "/join").text)
        uid = self.join(self.member)
        pending = self.get(self.member, "/dashboard").text
        self.assertIn("Bring your ID", pending)
        self.assertIn("Test Operator", pending)
        self.assertIn("Robin Kai Example", pending)
        self.assertNotIn(self.admin_login["username"], pending)
        self.assertNotIn(secondary["username"], pending)
        second = self.row(
            "SELECT id FROM crew_accounts WHERE administrator=?", secondary["username"]
        )[0]
        self.post(
            self.admin,
            "/admin/review",
            REVIEWED,
            action="suspend",
            id=second,
            revision=self.revision(second),
            current_password=PASSWORD,
        )
        pending = self.get(self.member, "/dashboard").text
        self.assertNotIn("Robin Kai Example", pending)
        self.assertIn("Test Operator", pending)
        self.approve(uid)
        self.assertNotIn("Test Operator", self.get(self.member, "/dashboard").text)

    def test_shared_inbox_groups_work_and_restricts_review(self):
        from libertybridge import inbox

        path = "/admin/inbox"
        self.get(self.member, path, "/")
        first = self.join(self.member)
        self.join(self.browser(), username="second", last_name="Field", typed="Morgan Field")
        self.get(self.member, path, 403)
        mac = "00:00:5e:00:53:ab"
        with state.database(write=True) as db:
            inbox.observe(db, [(1, mac, "10.1.0.2"), (1, mac, "10.1.0.3")], {mac}, ())
        page = self.get(self.admin, path).text
        self.assertEqual(page.count('Account approvals <span class="tag">2</span>'), 1)
        self.assertIn('Device conflicts <span class="tag">1</span>', page)
        self.assertIn(mac.upper(), page)
        self.assertIn('aria-label="3 pending alerts">3</span>', page)
        self.assertEqual(page.count('class="pending-count"'), 1)
        form = dict(self.row("SELECT id,first_seen FROM device_conflicts"))
        self.post(self.member, path + "/review", 403, **form)
        self.post(self.admin, path + "/review", 403, csrf="invalid", **form)
        self.post(self.admin, path + "/review", path + "?saved=1", **form)
        self.assertIn("already reviewed", self.post(self.admin, path + "/review", 409, **form).text)
        person = self.approve(first)
        device = self.session(self.member)["device"]
        with state.database(write=True) as db:
            db.execute(
                "INSERT INTO usage VALUES(?,?,?,?,?)", (person, device, state.now(), 29 * GB, GB)
            )
        page = self.get(self.admin, path).text
        self.assertNotIn(mac.upper(), page)
        self.assertIn('Account approvals <span class="tag">1</span>', page)
        self.assertIn('Allowance reached <span class="tag">1</span>', page)
        self.assertIn('aria-label="2 pending alerts">2</span>', page)
        self.assertIn("30.00 GB used", page)
        with state.database(write=True) as db:
            db.execute("UPDATE accounts SET quota_mode='unlimited' WHERE id=?", (first,))
        self.assertNotIn('id="allowance-reached"', self.get(self.admin, path).text)

    def test_usage_alert_cards_save_and_retry_independently(self):
        path = "/admin/alerts/usage"
        page = self.get(self.admin, path).text

        def card(html, key):
            return html.split(f'id="{key}"', 1)[1].split("</section>", 1)[0]

        def draft(key, **fields):
            section = card(page, key)
            self.assertIn(f'action="{path}#{key}"', section)
            self.assertIn(f'name="section" value="{key}"', section)
            previous = re.search(r'name="previous" value="([^"]+)"', section)[1]
            return dict(section=key, previous=previous, **fields)

        self.assertNotIn('name="percent"', card(page, "rapid-use"))
        self.assertNotIn('name="rapid_gb"', card(page, "allowance"))
        rapid = draft("rapid-use", rapid_mode="on", rapid_gb="0.25", minutes="15")
        near = draft("allowance", near_mode="on", percent="87")
        self.post(self.admin, path, path + "?saved=1#rapid-use", **rapid)
        retry = self.post(self.admin, path, 400, **(near | {"percent": "100"})).text
        self.assertIn('id="warning-error"', card(retry, "allowance"))
        self.assertIn('value="100"', card(retry, "allowance"))
        self.assertIn("0.25 GB in 15 min", card(retry, "rapid-use"))
        self.post(self.admin, path, path + "?saved=1#allowance", **near)
        stale = self.post(self.admin, path, 409, **(rapid | {"minutes": "30"})).text
        self.assertIn("Reload saved settings", card(stale, "rapid-use"))
        self.assertIn('value="30"', card(stale, "rapid-use"))
        self.assertNotIn("Save rapid use", card(stale, "rapid-use"))
        self.assertIn("Save allowance", card(stale, "allowance"))
        self.assertIn("87% of allowance", card(stale, "allowance"))
        self.assertIn("0.25 GB in 15 min", self.get(self.admin, path).text)

    def test_legacy_usage_settings_post_and_html_retry(self):
        path = "/admin/alerts/usage"
        target = "/admin/alerts/usage?saved=1#warning-settings"
        page = self.get(self.admin, path).text
        self.assertIn("warning-settings", page)
        self.assertIn("<h2>Rapid use</h2>", page)
        self.assertIn("<h2>Allowance</h2>", page)
        self.assertIn("2 GB in 60 min", page)
        self.assertIn('<option value="on" selected>On', page)
        form = dict(previous="1", rapid_mode="off", rapid_gb="2", minutes="60", percent="80")
        retry = self.post(self.admin, path, 400, **(form | {"percent": "100"})).text
        self.assertIn('id="warning-error"', retry)
        self.assertIn('<option value="off" selected>Off', retry)
        self.post(self.admin, path, target, **form)
        self.assertIn("Rapid use off", self.get(self.admin, "/admin/alerts/usage").text)
        form.update(previous="2", rapid_mode="on", minutes="25", rapid_gb="")
        retry = self.post(self.admin, path, 400, **form).text
        self.assertIn("Enter a data threshold", retry)
        self.assertIn('value="25"', retry)
        self.post(self.admin, path, target, **(form | {"rapid_gb": "0.075"}))
        self.assertIn("0.075 GB in 25 min", self.get(self.admin, "/admin/alerts/usage").text)

    def test_shared_warning_workflow_with_two_administrators(self):
        from libertybridge import recent_usage

        path = "/admin/inbox"
        saved = path + "?saved=1"
        url = "/admin/setup"
        self.post(
            self.admin,
            url,
            REVIEWED,
            action="add",
            administrator="yes",
            username="second-reviewer",
            first_name="Taylor",
            last_name="Example",
            password=PASSWORD,
            confirm=PASSWORD,
            current_password=PASSWORD,
        )
        other = self.browser()
        self.post(other, "/login", "/dashboard", username="second-reviewer", password=PASSWORD)
        uid = self.join(self.member)
        self.assertIn('id="account-approvals"', self.get(other, path).text)
        person = self.approve(uid)
        self.assertNotIn('id="account-approvals"', self.get(other, path).text)
        device = self.session(self.member)["device"]
        with state.database(write=True) as db:
            db.execute(
                "UPDATE accounts SET quota_mode='custom',custom_bytes=? WHERE id=?", (10 * GB, uid)
            )
            db.execute(
                "INSERT INTO usage VALUES(?,?,?,?,?)", (person, device, state.now(), 2 * GB, 5 * GB)
            )
            recent_usage.record(db, state.config(db), {person: (GB, GB)})
        form = {"previous": "1", "percent": "70", "minutes": "35", "rapid_gb": "2"}
        self.assertNotIn('id="warning-settings"', self.get(self.admin, path).text)
        self.assertIn('id="warning-settings"', self.get(self.admin, "/admin/alerts/usage").text)
        self.post(self.member, "/admin/alerts/usage", 403, **form)
        self.post(other, "/admin/alerts/usage", 403, csrf="invalid", **form)
        invalid = self.post(
            self.admin, "/admin/alerts/usage", 400, **(form | {"percent": "100"})
        ).text
        self.assertIn('id="warning-error"', invalid)
        self.assertIn('value="35"', invalid)
        self.post(
            self.admin,
            "/admin/alerts/usage",
            "/admin/alerts/usage?saved=1#warning-settings",
            **form,
        )
        self.assertIn(
            "Reload saved settings", self.post(other, "/admin/alerts/usage", 409, **form).text
        )
        page = self.get(other, path).text
        self.assertIn('id="near-limit"', page)
        self.assertIn('aria-label="2 pending alerts"', page)
        self.assertIn('Rapid use <span class="tag">1</span>', page)
        token = re.search(r'name="kind" value="near".*?name="token" value="([^"]+)"', page, re.S)[1]
        review = {"kind": "near", "id": str(uid), "token": token}
        self.post(self.member, path + "/review", 403, **review)
        self.post(other, path + "/review", 409, **(review | {"kind": "rapid"}))
        self.post(other, path + "/review", saved, **review)
        after = self.get(self.admin, path).text
        self.assertNotIn('id="near-limit"', after)
        self.assertIn('aria-label="1 pending alert"', after)
        self.assertIn('Rapid use <span class="tag">1</span>', after)
        self.post(self.admin, path + "/review", 409, **review)
        self.assertEqual(
            self.row("SELECT actor FROM audit WHERE event LIKE 'Reviewed allowance%'")[0],
            "second-reviewer",
        )
        self.assertEqual(
            self.row("SELECT used.uploaded+used.downloaded FROM usage used WHERE person=?", person)[
                0
            ],
            7 * GB,
        )
        self.assertEqual(self.row("SELECT requested FROM traffic_state")[0], "monitor")

    def test_missed_rapid_alert_stays_reviewable_alongside_allowance(self):
        from libertybridge import recent_usage, usage_events

        path = "/admin/inbox"
        history = "/admin/alerts/history"
        uid = self.join(self.member)
        person = self.approve(uid)
        device = self.session(self.member)["device"]
        other = self.join(
            self.browser(), username="second", last_name="Field", typed="Morgan Field"
        )
        self.approve(other)
        with state.database(write=True) as db:
            cfg = state.config(db)
            db.execute(
                "UPDATE accounts SET quota_mode='custom',custom_bytes=? WHERE id=?", (10 * GB, uid)
            )
            db.execute(
                "INSERT INTO usage VALUES(?,?,?,?,?)", (person, device, state.now(), GB, 7 * GB)
            )
            recent_usage.record(db, cfg, {person: (GB, 2 * GB)})
            usage_events.observe(db, cfg)
            # The burst ages out before any administrator opens the Inbox.
            db.execute("DELETE FROM recent_usage")
            usage_events.observe(db, cfg)

        def review_form(page, kind):
            form = page.split(f'name="kind" value="{kind}"', 1)[1].split("</form>", 1)[0]
            fields = dict(re.findall(r'name="(id|token)" value="([^"]+)"', form))
            self.assertEqual(fields["id"], str(uid))
            return dict(kind=kind, **fields)

        page = self.get(self.admin, path).text
        self.assertIn('Rapid use <span class="tag">1</span>', page)
        self.assertIn("At alert · ", page)
        self.assertIn("3.00 GB used", page)
        self.assertIn("1.00 GB uploaded · 2.00 GB downloaded", page)
        self.assertIn('id="near-limit"', page)
        for html in (page, self.get(self.admin, "/dashboard").text):
            self.assertIn('aria-label="2 pending alerts">2</span>', html)
        events = self.get(self.admin, history).text
        self.assertEqual(events.count('data-kind="rapid" data-status="pending"'), 1)
        self.assertIn('data-kind="near" data-status="pending"', events)
        self.assertNotIn("MORGAN FIELD", events)
        self.assertNotIn("pending-count", self.get(self.member, "/dashboard").text)
        self.get(self.member, history, 403)

        rapid = review_form(page, "rapid")
        self.post(self.admin, path + "/review", 409, **(rapid | {"id": other}))
        self.post(self.admin, path + "/review", path + "?saved=1", **rapid)
        page = self.get(self.admin, path).text
        self.assertNotIn('id="rapid-use"', page)
        self.assertIn('aria-label="1 pending alert">1</span>', page)
        events = self.get(self.admin, history).text
        self.assertIn('data-kind="rapid" data-status="reviewed"', events)
        self.assertIn('data-kind="near" data-status="pending"', events)
        self.post(self.admin, path + "/review", path + "?saved=1", **review_form(page, "near"))
        self.assertNotIn("pending-count", self.get(self.admin, "/dashboard").text)

        with state.database(write=True) as db:
            db.execute("UPDATE usage SET downloaded=? WHERE person=?", (9 * GB, person))
            usage_events.observe(db, state.config(db))
        page = self.get(self.admin, path).text
        self.assertIn('id="allowance-reached"', page)
        self.assertIn('aria-label="1 pending alert">1</span>', page)
        self.assertIn('data-kind="over" data-status="pending"', self.get(self.admin, history).text)

    def test_custom_monitoring_notice_preview_does_not_publish(self):
        from libertybridge import terms

        original = "Our approved local wording."
        with state.database(write=True) as db:
            db.execute("UPDATE terms SET body=?", (original,))
        uid = self.join(self.member)
        receipt = self.get(self.member, f"/record/{uid}/1.pdf").content
        path = "/admin/agreement"
        self.assertIn("Preview the current agreement", self.get(self.admin, path).text)
        draft = self.get(self.admin, path + "?notice=1").text
        self.assertIn(original, draft)
        self.assertEqual(draft.count("Traffic monitoring and review"), 1)
        self.assertEqual(self.row("SELECT body FROM terms")[0], original)
        self.assertEqual(terms.with_notice(terms.DEFAULT_TERMS), terms.DEFAULT_TERMS)
        self.post(
            self.admin,
            "/admin/settings",
            path + "?saved=1",
            action="publish",
            body=terms.with_notice(original),
            version="1",
            vessel="Test ship",
            publish="yes",
        )
        self.assertNotIn("Preview the current agreement", self.get(self.admin, path).text)
        self.assertEqual(receipt, self.get(self.member, f"/record/{uid}/1.pdf").content)

    def test_missing_heartbeat_degrades_health_and_flags_inbox(self):
        with state.database(write=True) as db:
            db.execute("UPDATE traffic_state SET capture=unixepoch(), controller=0")
        self.assertEqual(self.get(self.admin, "/health").json()["status"], "degraded")
        inbox = self.get(self.admin, "/admin/inbox").text
        self.assertIn("Check internet controls", inbox)
        self.assertIn('href="/admin#traffic-error"', inbox)
        self.assertIn('id="traffic-error"', self.get(self.admin, "/admin").text)
        self.assertIn("How internet usage is monitored", self.get(self.member, "/").text)

    def test_pending_directory_and_review_redirects(self):
        directory = "/admin/people"
        queue = directory + "?status=pending"
        self.get(self.member, queue, "/")
        self.assertNotIn('class="pending-banner"', self.get(self.admin, directory).text)
        first = self.join(self.member)
        second = self.join(
            self.browser(), username="second", last_name="Field", typed="Morgan Field"
        )
        self.get(self.member, queue, 403)
        overview = self.get(self.admin, "/admin").text
        self.assertIn('href="/admin/people?status=pending"', overview)
        self.assertEqual(overview.count('class="pending-count"'), 1)
        self.assertRegex(overview, r'href="/admin/inbox">\s*Inbox\s*<span class="pending-count"')
        page = self.get(self.admin, queue).text
        self.assertIn("2 accounts pending approval", page)
        self.assertIn('aria-sort="ascending"', page)
        self.assertLess(page.index(f'data-id="{first}"'), page.index(f'data-id="{second}"'))
        self.assertIn('name="return_status" data-copy-filter="status" value="pending"', page)
        self.approve(first, REVIEWED + "&status=pending", return_status="pending")
        page = self.get(self.admin, queue).text
        self.assertIn("1 account pending approval", page)
        self.assertRegex(page, f'<tbody data-row data-id="{first}"[^>]*hidden>')
        self.assertNotRegex(page, f'<tbody data-row data-id="{second}"[^>]*hidden>')
        self.post(
            self.admin,
            "/admin/review",
            REVIEWED,
            id=second,
            action="deny",
            removal="erase-agreements",
            return_status="pending&extra=1",
        )
        page = self.get(self.admin, queue).text
        self.assertNotIn('class="pending-count"', page)
        self.assertNotIn('class="pending-banner"', page)
        self.assertIn("No requests waiting for review.", page)
        self.assertIn('href="/admin/people" data-reset', page)

    def test_duplicate_review_and_explicit_namesake(self):
        first = self.join(self.member)
        other = self.browser()
        self.post(other, "/join", 409, **dict(APPLICATION, username="MORGAN"))
        second = self.join(
            other, username="stone", first_name="Stóne,", last_name="Morgan", typed="Stóne, Morgan"
        )
        review = self.get(self.admin, "/admin/people").text
        self.assertIn("Other requests with this name", review)
        self.assertIn("<b>STÓNE, MORGAN</b>", review)
        self.assertNotIn("Stóne, Morgan", review)
        person = self.approve(first)
        self.assertIn(
            "MORGAN STONE · Already active as morgan", self.get(self.admin, "/admin/people").text
        )
        self.assertIsNone(self.approve(second, 409))
        self.assertIsNone(self.approve(second, 409, person=person))
        self.assertNotEqual(self.approve(second, person="new"), person)

    def test_duplicate_filter_follows_pending_pairs_and_suspended_accounts(self):
        queue = "/admin/people?status=duplicates"
        saved = REVIEWED + "&status=duplicates"
        self.get(self.member, queue, "/")
        first = self.join(self.member)
        second = self.join(self.browser(), username="another")
        unrelated = self.join(
            self.browser(), username="third", last_name="Jones", typed="Morgan Jones"
        )
        self.get(self.member, queue, 403)
        page = self.get(self.admin, queue).text
        self.assertIn("2 possible duplicates", page)
        self.assertEqual(page.count('class="duplicate-flag"'), 2)
        self.assertEqual(page.count("Exact full name"), 2)
        for uid in (first, second):
            self.assertNotRegex(page, f'<tbody data-row data-id="{uid}"[^>]*hidden>')
        self.assertRegex(page, f'<tbody data-row data-id="{unrelated}"[^>]*hidden>')
        self.approve(first, saved, return_status="duplicates")
        page = self.get(self.admin, queue).text
        self.assertIn("1 possible duplicate", page)
        self.assertIn("morgan · Active", page)
        self.post(self.admin, "/admin/review", REVIEWED, id=first, action="suspend")
        page = self.get(self.admin, queue).text
        self.assertIn("morgan · Suspended", page)
        self.assertIn("Suspended as morgan", page)
        self.assertNotIn("Already active as morgan", page)
        self.assertIsNone(self.approve(second, 409))
        self.post(
            self.admin,
            "/admin/review",
            saved,
            id=second,
            action="deny",
            removal="erase-agreements",
            return_status="duplicates",
        )
        page = self.get(self.admin, queue).text
        self.assertIn("1 account pending approval", page)
        self.assertNotIn('class="duplicate-flag"', page)
        self.assertNotIn('data-preset="duplicates"', page)

    def test_denial_removes_credentials_and_sessions(self):
        uid = self.join(self.member, method="drawn", drawn=DRAWING)
        self.post(self.admin, "/admin/review", 409, id=uid, action="deny")
        self.post(
            self.admin, "/admin/review", REVIEWED, id=uid, action="deny", removal="erase-agreements"
        )
        self.assertIsNone(self.session(self.member))
        self.get(self.member, "/dashboard", "/")
        self.post(self.member, "/login", 401, username="morgan", password=PASSWORD)
        self.assertIsNone(self.row("SELECT * FROM accounts WHERE id=?", uid))
        self.get(self.admin, f"/record/{uid}/1.pdf", 404)
        self.assertNotIn(f'data-id="{uid}"', self.get(self.admin, "/admin/people").text)
        self.post(self.admin, "/admin/review", 404, id=uid, action="approve", verified="yes")
        again = self.join(self.member)
        self.assertGreater(again, uid)
        self.assertEqual(self.row("SELECT status FROM accounts WHERE id=?", again)[0], "pending")

    def test_crew_deletion_requires_operator_password_and_current_state(self):
        uid = self.join(self.member)
        self.approve(uid)
        pdf = self.get(self.member, f"/record/{uid}/1.pdf").content
        path = "/admin/review"
        form = {"id": uid, "action": "delete", "previous": "active", "confirm": "morgan"}
        self.post(self.member, path, 403, **form)
        self.post(self.admin, path, 403, csrf="invalid", **form)
        stale = self.post(self.admin, path, 409, password=PASSWORD, **form)
        self.assertIn("Suspend account", stale.text)
        self.assertIn("signed agreements", stale.text)
        self.assertIn("Reload account before deleting", stale.text)
        self.assertNotIn('data-saved="Account deleted"', stale.text)
        form["removal"] = "erase-agreements"
        retry = self.post(self.admin, path, 401, **form).text
        self.assertIn('id="delete-error"', retry)
        self.assertIn('value="morgan"', retry)
        self.assertIsNotNone(self.session(self.member))
        self.post(self.admin, path, REVIEWED, action="suspend", id=uid)
        self.post(self.admin, path, 409, password=PASSWORD, **form)
        self.assertEqual(self.get(self.admin, f"/record/{uid}/1.pdf").content, pdf)
        self.post(
            self.admin, path, REVIEWED, password=PASSWORD, **(form | {"previous": "suspended"})
        )
        self.post(self.admin, path, 404, password=PASSWORD, **(form | {"previous": "suspended"}))
        self.assertNotIn(f'data-id="{uid}"', self.get(self.admin, "/admin/people").text)
        self.assertNotIn(f"/record/{uid}/", self.get(self.admin, "/admin/agreement").text)
        self.get(self.admin, f"/record/{uid}/1.pdf", 404)

    def linked_crew(self, peer=("192.168.3.12", 2345), mac="00:00:5e:00:53:01", **profile):
        client = self.browser(client=peer)
        self.approve(self.join(client, **profile))
        device = self.session(client)["device"]
        with state.database(write=True) as db:
            db.execute("INSERT OR IGNORE INTO policy VALUES(1,'network','192.168.3.0/24','Lab')")
            traffic.queue_peer(db, device, peer)
            traffic.match_peers(db, {peer: (4, mac)}, *traffic.policy(db))
        return client

    def test_manual_admin_device_uses_personal_account_and_same_form(self):
        from libertybridge import manual_devices

        peer = ("192.168.3.14", 2347)
        client = self.browser(client=peer)
        self.post(client, "/login", "/dashboard", **self.admin_login)
        self.assertNotIn('id="add-device"', self.get(client, "/dashboard").text)
        self.post(
            client,
            "/accept",
            "/dashboard",
            method="typed",
            typed="Test Operator",
            version="1",
            agree="yes",
        )
        self.assertIn('id="add-device"', self.get(client, "/dashboard").text)
        session = self.session(client)
        with state.database(write=True) as db:
            db.execute("INSERT INTO policy VALUES(1,'network','192.168.3.0/24','Lab')")
            traffic.queue_peer(db, session["device"], peer)
            traffic.match_peers(db, {peer: (0, "00:00:5e:00:53:01")}, *traffic.policy(db))
        mac = "00:00:5e:00:53:ab"
        self.post(
            client, "/device", "/dashboard?devices=1#devices", action="add", name="TV", mac=mac
        )
        with state.database(write=True) as db:
            link = (0, mac, "192.168.3.20")
            policy = traffic.policy(db)
            manual_devices.match(db, manual_devices.watch(db), {link}, *policy)
            _, account = traffic.bindings(db, state.config(db), *policy)[link]
            self.assertEqual(account["account"], session["account"])
            self.assertEqual(account["quota_mode"], "unlimited")
            self.assertFalse(policy[1])
        self.get(client, "/admin")

    def test_manual_device_ownership_and_removal(self):
        owner = self.linked_crew()
        other = self.linked_crew(
            ("192.168.3.13", 2346),
            "00:00:5e:00:53:02",
            username="tom",
            first_name="Tom",
            last_name="Rivers",
            typed="Tom Rivers",
        )
        fields = {"action": "add", "name": "Game console", "mac": "00-00-5E-00-53-AB"}
        location = "/dashboard?devices=1#devices"
        self.post(
            owner,
            "/device",
            location,
            **fields,
            account=self.session(other)["account"],
            vlan=7,
            address="192.168.3.99",
        )
        row = self.row(
            "SELECT * FROM manual_devices JOIN devices ON devices.id=manual_devices.device"
        )
        device = row["device"]
        self.assertEqual(row["account"], self.session(owner)["account"])
        self.assertEqual((row["vlan"], row["mac"]), (4, "00:00:5e:00:53:ab"))
        self.assertIsNone(self.row("SELECT * FROM traffic_links WHERE device=?", device))
        page = self.get(owner, location).text
        self.assertIn("Game console", page)
        self.assertIn("00:00:5E:00:53:AB", page)
        self.assertIn("Waiting for connection", page)
        self.assertNotIn("00:00:5E:00:53:AB", self.get(other, "/dashboard").text)
        self.post(other, "/device", 404, id=device, action="forget")
        self.post(other, "/device", 400, **dict(fields, mac="00005e0053ab"))
        self.post(owner, "/device", "/dashboard", id=device, action="forget")
        self.assertIsNone(self.row("SELECT * FROM manual_devices"))
        self.post(owner, "/device", 404, id=device, action="resume")
        self.post(other, "/device", location, **fields)
        self.assertNotEqual(self.row("SELECT device FROM manual_devices")[0], device)

    def test_manual_device_reused_after_account_deletion_needs_fresh_observation(self):
        from libertybridge import manual_devices

        owner = self.linked_crew()
        other = self.linked_crew(
            ("192.168.3.13", 2346),
            "00:00:5e:00:53:02",
            username="tom",
            first_name="Tom",
            last_name="Rivers",
            typed="Tom Rivers",
        )
        link = (4, "00:00:5e:00:53:ab", "192.168.3.20")
        form = dict(action="add", name="Console", mac=link[1])
        self.post(owner, "/device", "/dashboard?devices=1#devices", **form)
        with state.database() as db:
            watched = manual_devices.watch(db)
            device = db.execute("SELECT device FROM manual_devices").fetchone()[0]
        self.post(
            self.admin,
            "/admin/review",
            REVIEWED,
            id=self.session(owner)["account"],
            action="delete",
            previous="active",
            confirm="morgan",
            removal="erase-agreements",
            password=PASSWORD,
        )
        self.post(other, "/device", "/dashboard?devices=1#devices", **form)
        with state.database(write=True) as db:
            self.assertEqual(db.execute("SELECT device FROM manual_devices").fetchone()[0], device)
            policy = traffic.policy(db)
            fresh = manual_devices.match(db, watched, {link}, *policy)
            self.assertNotIn(link, traffic.bindings(db, state.config(db), *policy))
            manual_devices.match(db, fresh, {link}, *policy)
            self.assertIn(link, traffic.bindings(db, state.config(db), *policy))

    def test_manual_device_validation_and_reserved_addresses(self):
        client = self.linked_crew()
        with state.database(write=True) as db:
            db.execute("INSERT INTO policy VALUES(2,'infrastructure','00:00:5E:00:53:FF','Server')")
        fields = {"action": "add", "name": "TV & games", "mac": "ff:ff:ff:ff:ff:ff"}
        page = self.post(client, "/device", 400, **fields).text
        self.assertIn('id="add-device" open', page)
        self.assertIn('id="device-error"', page)
        self.assertIn('value="TV &amp; games"', page)
        self.assertIn("Hardware MAC address", page)
        for kind in ("Fixed", "Randomized", "Rotating"):
            self.assertIn(kind, page)
        self.assertIn('value="ff:ff:ff:ff:ff:ff"', page)
        fields["csrf"] = self.session(client)["csrf"]
        headers = {"Accept": "application/json"}
        failed = client.post("/device", data=fields, headers=headers)
        self.assertEqual(failed.status_code, 400)
        self.assertIn(failed.json()["message"], page)
        private = client.post(
            "/device", data=dict(fields, mac="02:00:5e:00:53:04"), headers=headers
        )
        self.assertEqual(private.status_code, 400)
        self.assertIn("built-in hardware MAC", private.json()["message"])
        for mac in ("00005e005301", "00-00-5e-00-53-ff"):
            self.post(client, "/device", 400, **dict(fields, mac=mac))
        self.assertIsNone(self.row("SELECT * FROM manual_devices"))
        fields["mac"] = "00005e0053ab"
        self.post(client, "/device", 403, **dict(fields, csrf=""))
        ok = client.post("/device", data=fields, headers=headers)
        self.assertEqual(ok.json(), {"location": "/dashboard?devices=1#devices"})

    def test_manual_device_requires_approval_direct_match_and_current_terms(self):
        uid = self.join(self.member)
        fields = {"action": "add", "name": "TV", "mac": "00:00:5e:00:53:ab"}
        self.post(self.member, "/device", 404, **fields)
        self.approve(uid)
        self.post(self.member, "/device", 400, **fields)
        self.post(
            self.admin,
            "/admin/settings",
            "/admin/agreement?saved=1",
            action="publish",
            version="1",
            vessel="Test vessel",
            body="Updated agreement for this patrol.",
            publish="yes",
        )
        self.post(self.member, "/device", 409, **fields)
        self.assertNotIn('id="add-device"', self.get(self.member, "/dashboard").text)
        self.assertIsNone(self.row("SELECT * FROM manual_devices"))

    def test_device_ownership_pause_forget_and_suspension(self):
        uid = self.join(self.member)
        person = self.approve(uid)
        phone = self.browser()
        credentials = dict(username="morgan", password=PASSWORD)
        self.post(phone, "/login", 401, username="morgan", password="wrong")
        self.post(phone, "/login", "/dashboard", **credentials)
        device = self.session(phone)["device"]
        self.assertNotEqual(self.session(self.member)["device"], device)
        other = self.browser()
        self.approve(
            self.join(
                other, username="tom", first_name="Tom", last_name="Rivers", typed="Tom Rivers"
            )
        )
        self.post(other, "/device", 404, id=device, action="forget")
        self.post(self.member, "/device", "/dashboard", id=device, action="name", name="My phone")
        self.assertIn("My phone", self.get(self.member, "/dashboard").text)
        primary = self.session(self.member)["device"]
        with state.database(write=True) as db:
            start = state.config(db)["start"]
            db.executemany(
                "INSERT INTO usage VALUES(?,?,?,?,?)",
                [
                    (person, primary, start, 2 * GB, 0),
                    (person, device, start, 0, GB),
                ],
            )
        for client in (self.member, phone):
            self.assertIn("23.78 GB", self.get(client, "/dashboard").text)
        for action, paused in (("pause", 1), ("resume", 0)):
            self.post(self.member, "/device", "/dashboard", id=device, action=action)
            self.assertEqual(self.row("SELECT paused FROM devices WHERE id=?", device)[0], paused)
        self.post(self.member, "/device", "/dashboard", id=device, action="forget")
        self.get(phone, "/dashboard", "/")
        dashboard = self.get(self.member, "/dashboard").text
        self.assertNotIn("My phone", dashboard)
        self.assertIn("23.78 GB", dashboard)
        self.assertIn("2.00 GB up · 1.00 GB down", dashboard)
        self.assertIn("2.00 GB this cycle", dashboard)
        self.assertIn('id="usage-stats"', dashboard)
        self.assertIn("Billing cycle usage", dashboard)
        self.assertEqual(dashboard.count('class="ranking"'), 1)
        for hidden in ("Daily usage", "More domains", "Daily figures", "Usage by service"):
            self.assertNotIn(hidden, dashboard)
        self.post(
            self.admin, "/admin/review", REVIEWED, id=uid, action="quota", mode="custom", amount="2"
        )
        self.assertIn("Allowance exhausted", self.get(self.member, "/dashboard").text)
        self.post(self.admin, "/admin/review", REVIEWED, id=uid, action="suspend")
        self.get(self.member, "/dashboard", "/")
        self.post(self.member, "/login", 403, **credentials)
        self.post(self.admin, "/admin/review", REVIEWED, id=uid, action="restore")
        self.post(self.member, "/login", "/dashboard", **credentials)
        self.get(self.member, "/dashboard")

    def test_plan_validation_and_individual_allowances(self):
        fields = dict(
            action="plan",
            total="4",
            unit="TB",
            reserve="1000",
            reserve_unit="GB",
            users="100",
            day="15",
            clock="03:25",
            zone="UTC",
        )
        self.post(self.admin, "/admin/settings", 400, **dict(fields, reserve="4000"))
        with state.database() as db:
            self.assertEqual(state.config(db)["plan"], Plan())
        self.post(self.admin, "/admin/settings", "/admin/plan?saved=1", **fields)
        with state.database() as db:
            expected = Plan(4 * TB, 100, "GB", "1000", "UTC", 15, 3, 25)
            self.assertEqual(state.config(db)["plan"], expected)
        uid = self.join(self.member)
        self.approve(uid)
        for mode, label in (
            ("custom", "1.50 GB"),
            ("unlimited", "Unlimited"),
            ("standard", "30.00 GB"),
        ):
            self.post(
                self.admin,
                "/admin/review",
                REVIEWED,
                id=uid,
                action="quota",
                mode=mode,
                amount="1.50",
            )
            self.assertIn(label, self.get(self.member, "/dashboard").text)

    def test_removed_web_tools_and_protected_settings(self):
        headers = {"Accept": "application/json", "Origin": ORIGIN}
        fields = dict(
            csrf=self.session(self.admin)["csrf"],
            action="network",
            address="192.0.2.0/24",
            label="Example LAN",
        )
        for url in ("/admin/check", "/admin/test-crew"):
            self.post(self.admin, url, 404, action="create", current="1")
        for url in ("/admin", "/admin/network", "/admin/people"):
            html = self.get(self.admin, url).text
            for control in (
                "Test crew",
                "Check decision",
                "Test bypass",
                "Sample data",
                "/admin/check",
                "/admin/test-crew",
                "crew-preview",
            ):
                self.assertNotIn(control, html)
        path = "/admin/settings"
        for changes, origin in ((dict(csrf=""), ORIGIN), ({}, "http://invalid.test")):
            denied = self.admin.post(
                path, data=fields | changes, headers=dict(headers, Origin=origin)
            )
            self.assertEqual(denied.status_code, 403)
            self.assertEqual(set(denied.json()), {"message"})
        self.join(self.member)
        forbidden = self.member.post(
            path, data=dict(fields, csrf=self.session(self.member)["csrf"]), headers=headers
        )
        self.assertEqual(forbidden.status_code, 403)
        self.assertIsNone(self.row("SELECT * FROM policy"))

    def test_inline_errors_roll_back_and_session_cookies_rotate(self):
        headers = {"Accept": "application/json"}
        original = self.member.cookies["lb"]
        fields = dict(APPLICATION, csrf=self.session(self.member)["csrf"])
        last = self.row("SELECT last_account FROM settings")[0]
        failed = self.member.post("/join", headers=headers, data=dict(fields, typed="Wrong name"))
        self.assertEqual(failed.status_code, 400)
        self.assertEqual(set(failed.json()), {"message"})
        self.assertNotIn(PASSWORD, failed.text)
        self.assertEqual(self.row("SELECT last_account FROM settings")[0], last)
        self.assertIsNone(self.row("SELECT id FROM accounts"))
        ok = self.member.post("/join", headers=headers, data=fields)
        self.assertEqual(ok.json(), {"location": "/dashboard"})
        self.assertNotEqual(self.member.cookies["lb"], original)
        self.assertIn("Pending approval", self.get(self.member, "/dashboard").text)

    def test_policy_changes_do_not_record_usage(self):
        saved = "/admin/network?saved=1"
        rule = dict(action="network", label="Crew LAN", address="192.168.5.0/24")
        self.post(self.admin, "/admin/settings", 400, **dict(rule, address="0.0.0.0/0"))
        self.post(self.admin, "/admin/settings", saved, **rule)
        self.post(self.admin, "/admin/settings", 400, **rule)
        self.post(
            self.admin,
            "/admin/settings",
            saved,
            action="infrastructure",
            address="02-ab-00-00-00-01",
            label="Router",
        )
        self.assertIn("02:AB:00:00:00:01", self.get(self.admin, "/admin/network").text)
        rule_id = self.row("SELECT id FROM policy WHERE category='network'")[0]
        self.post(
            self.admin,
            "/admin/settings",
            409,
            action="remove",
            id=rule_id,
            category="network",
            address="192.168.6.0/24",
        )
        self.post(
            self.admin,
            "/admin/settings",
            saved,
            action="remove",
            id=rule_id,
            category="network",
            address=rule["address"],
        )
        self.assertIsNone(self.row("SELECT * FROM policy WHERE category='network'"))
        self.assertIsNotNone(self.row("SELECT * FROM policy WHERE category='infrastructure'"))
        self.assertIsNone(self.row("SELECT * FROM usage"))

    def test_new_terms_require_current_signature_and_preserve_prior_receipt(self):
        uid = self.join(self.member)
        self.approve(uid)
        prior = self.get(self.member, f"/record/{uid}/1.pdf").content
        applicant = self.browser()
        pending = self.join(
            applicant, username="tom", first_name="Tom", last_name="Rivers", typed="Tom Rivers"
        )
        changes = dict(
            action="publish",
            version="1",
            vessel="Test vessel",
            body="Updated agreement for this patrol.",
            publish="yes",
        )
        self.post(self.admin, "/admin/settings", "/admin/agreement?saved=1", **changes)
        self.assertEqual(
            tuple(self.row("SELECT vessel,body FROM terms WHERE version=2")),
            (changes["vessel"], changes["body"]),
        )
        self.assertEqual(self.row("SELECT vessel FROM settings")[0], changes["vessel"])
        self.post(self.admin, "/admin/settings", 409, **changes)
        self.approve(pending, 409)
        self.post(
            self.member, "/device", 409, id=self.session(self.member)["device"], action="pause"
        )
        self.assertIn(changes["body"], self.get(self.member, "/dashboard").text)
        signature = dict(agree="yes", version="2", method="drawn", drawn=DRAWING)
        self.post(self.member, "/accept", 409, **dict(signature, version="1"))
        self.post(self.member, "/accept", 400, **dict(signature, drawn="[]"))
        self.post(self.member, "/accept", "/dashboard", **signature)
        self.post(self.member, "/accept", 409, **signature)
        self.post(applicant, "/accept", "/dashboard", **signature)
        self.approve(pending)
        for account in (uid, pending):
            record = self.row("SELECT * FROM acceptance WHERE account=? AND version=2", account)
            self.assertEqual(record["method"], "drawn")
            self.assertTrue(record["document"].startswith(b"%PDF-"))
        self.assertEqual(prior, self.get(self.member, f"/record/{uid}/1.pdf").content)
        self.post(
            self.admin,
            "/admin/settings",
            "/admin/patrol?saved=1",
            action="retire",
            current="1",
            confirm="END PATROL",
        )
        self.assertNotIn(f"/record/{pending}/1.pdf", self.get(self.admin, "/admin/agreement").text)

    def test_patrol_relink_preserves_only_current_cycle_usage(self):
        uid = self.join(self.member)
        person = self.approve(uid)
        device = self.session(self.member)["device"]
        receipt = f"/record/{uid}/1.pdf"
        original = self.get(self.member, receipt).content
        # Only the future collector writes usage. Seed both cycle boundaries directly.
        with state.database(write=True) as db:
            cfg = state.config(db)
            db.executemany(
                "INSERT INTO usage VALUES(?,?,?,?,?)",
                [
                    (person, device, "2025-12-31T23:59:59+00:00", 10 * GB, 0),
                    (person, device, cfg["start"], GB, 2 * GB),
                    (person, device, cfg["end"], GB, 4 * GB),
                ],
            )
        self.post(self.admin, "/admin/settings", 400, action="retire", confirm="END PATROL 2")
        self.get(self.member, "/dashboard")
        self.post(
            self.admin,
            "/admin/settings",
            "/admin/patrol?saved=1",
            action="retire",
            current="1",
            confirm="END PATROL",
        )
        self.get(self.member, "/dashboard", "/")
        self.post(self.member, "/login", 401, username="morgan", password=PASSWORD)
        self.assertEqual(self.row("SELECT revoked FROM devices WHERE id=?", device)[0], 1)
        old = self.row("SELECT * FROM accounts WHERE id=?", uid)
        self.assertEqual(old["status"], "archived")
        self.assertIsNone(old["password_hash"])
        self.get(self.admin, "/admin/patrol")
        self.assertTrue(original.startswith(b"%PDF-"))
        self.get(self.admin, receipt, 404)
        new_id = self.join(self.member)
        page = self.get(self.admin, "/admin/people").text
        self.assertIn("Returning crew", page)
        self.assertNotIn('class="duplicate-flag"', page)
        self.get(self.member, receipt, 403)
        self.assertIsNone(self.approve(new_id, 409))
        self.assertEqual(self.approve(new_id, person=person), person)
        with state.database() as db:
            account = db.execute("SELECT * FROM accounts WHERE id=?", (new_id,)).fetchone()
            balance = state.balance(db, state.config(db), account)
            self.assertEqual(balance["used"], 3 * GB)
            self.assertEqual(balance["left"], Plan().allowance_bytes - 3 * GB)
        self.assertIn("23.78", self.get(self.member, "/dashboard").text)

    def setup_code(self, **fields):
        receipt = self.post(self.admin, "/admin/setup", 200, verified="yes", **fields)
        return receipt.text.split('id="setup-code" class="box">')[1].split("<")[0]

    def test_operator_creation_still_needs_signature_and_approval(self):
        name = dict(action="add", username="crew", first_name="Test", last_name="Crew")
        self.post(self.member, "/admin/setup", "/", verified="yes", **name)
        self.post(self.admin, "/admin/setup", 400, **name)
        code = self.setup_code(**name)
        uid = self.row("SELECT id FROM accounts")[0]
        self.assertIsNone(self.approve(uid, 409))
        self.get(self.member, "/setup")
        self.post(self.member, "/setup", 403, code="", username="crew")
        failures = list(web.attempts)
        self.assertEqual(len(failures), 1)
        self.post(
            self.member,
            "/setup",
            "/dashboard",
            code=code,
            username="crew",
            password=PASSWORD,
            confirm=PASSWORD,
        )
        self.assertEqual(list(web.attempts), failures)
        self.assertIsNone(self.approve(uid, 409))
        self.post(
            self.member,
            "/accept",
            "/dashboard",
            version=1,
            method="typed",
            agree="yes",
            typed="Test  Crew",
        )
        self.assertIsNotNone(self.approve(uid))

    def test_recovery_ends_old_sessions_and_keeps_allowance(self):
        uid = self.join(self.member)
        person = self.approve(uid)
        device = self.session(self.member)["device"]
        with state.database(write=True) as db:
            db.execute(
                "INSERT INTO usage VALUES(?,?,?,?,?)",
                (person, device, state.config(db)["start"], 2 * GB, GB),
            )
        fields = dict(action="recover", id=uid)
        original = self.setup_code(**fields)
        code = self.setup_code(**fields)
        other = self.browser("/setup")
        new_password = "replacement passphrase"
        creds = dict(username="morgan", password=new_password, confirm=new_password)
        self.post(other, "/setup", 403, code=original, **creds)
        self.post(other, "/setup", "/dashboard", code=code, **creds)
        self.assertIsNone(self.session(self.member))
        self.assertIn("23.78 GB", self.get(other, "/dashboard").text)
        self.assertEqual(self.row("SELECT revoked FROM devices WHERE id=?", device)[0], 1)
        fresh = self.browser()
        self.post(fresh, "/setup", 403, code=code, **creds)
        self.post(fresh, "/login", 401, username="morgan", password=PASSWORD)
        self.post(fresh, "/login", "/dashboard", username="morgan", password=new_password)

    def test_setup_expiry_and_suspension(self):
        uid = self.join(self.member)
        self.approve(uid)
        fields = dict(action="recover", id=uid)
        code = self.setup_code(**fields)
        with state.database(write=True) as db:
            db.execute("UPDATE password_setup SET expires=0")
        self.post(
            self.browser(),
            "/setup",
            403,
            code=code,
            username="morgan",
            password=PASSWORD,
            confirm=PASSWORD,
        )
        self.setup_code(**fields)
        self.post(self.admin, "/admin/review", REVIEWED, id=uid, action="suspend")
        self.assertIsNone(self.row("SELECT * FROM password_setup"))
        self.post(self.admin, "/admin/setup", 409, verified="yes", **fields)

    def test_administrators_persist_and_revocation_ends_sessions(self):
        url = "/admin/setup"
        success = REVIEWED
        secondary = dict(
            username="second",
            first_name="Alex",
            middle_name="Sam",
            last_name="Reed",
            action="add",
            administrator="yes",
            password=PASSWORD,
            confirm=PASSWORD,
            current_password=PASSWORD,
        )
        self.post(self.member, url, "/", **secondary)
        self.post(self.admin, url, 401, **dict(secondary, current_password="bad"))
        self.post(self.admin, url, success, **secondary)
        self.post(self.admin, url, 409, **secondary)
        self.assertIn("ALEX SAM REED", self.get(self.admin, "/admin/people").text)
        with state.database(write=True) as db:
            with self.assertRaises(web.Problem):
                admins.bootstrap(db, dict(secondary, username="nope"))
        second = self.browser()
        self.post(second, "/login", "/dashboard", username="second", password=PASSWORD)
        self.join(self.member)
        self.post(
            self.admin,
            "/admin/settings",
            "/admin/patrol?saved=1",
            action="retire",
            current="1",
            confirm="END PATROL",
        )
        self.get(second, "/admin")
        self.assertIn("ALEX SAM REED", self.get(self.admin, "/admin/people").text)
        uid = self.row("SELECT id FROM crew_accounts WHERE administrator='second'")[0]
        url = "/admin/review"
        self.post(
            second,
            url,
            409,
            action="suspend",
            id=uid,
            revision=self.revision(uid),
            current_password=PASSWORD,
        )
        self.post(self.admin, url, 401, action="suspend", id=uid, revision=self.revision(uid))
        self.post(
            self.admin,
            url,
            success,
            action="suspend",
            id=uid,
            revision=self.revision(uid),
            current_password=PASSWORD,
        )
        self.get(second, "/admin", "/")
        self.post(second, "/login", 401, username="second", password=PASSWORD)
        self.post(
            self.admin,
            url,
            success,
            action="restore",
            id=uid,
            revision=self.revision(uid),
            current_password=PASSWORD,
        )
        self.post(second, "/login", "/dashboard", username="second", password=PASSWORD)

    def test_admin_password_change(self):
        value = "a replacement test credential"
        self.post(
            self.admin,
            "/admin/administrators",
            "/",
            action="password",
            current_password=PASSWORD,
            password=value,
            confirm=value,
        )
        self.assertIsNone(self.session(self.admin))
        client = self.browser()
        self.post(client, "/login", 401, **self.admin_login)
        self.post(client, "/login", "/dashboard", **dict(self.admin_login, password=value))

    def test_agreement_editor_receipts_and_patrol_controls(self):
        services = self.get(self.admin, "/admin/site").text
        self.assertIn("Onboard services", services)
        self.assertNotIn('name="vessel"', services)
        self.assertNotIn('value="publish"', services)
        uid = self.join(self.member)
        agreement = self.get(self.admin, "/admin/agreement").text
        self.assertIn(f"/record/{uid}/1.pdf", agreement)
        self.assertIn(f'src="{web.assets.urls["table.js"]}"', agreement)
        self.assertLess(agreement.index('id="receipts"'), agreement.index("Access agreement"))
        editor = agreement.split('value="publish"', 1)[1].split("</form>", 1)[0]
        self.assertLess(editor.index('name="vessel"'), editor.index('name="body"'))
        patrol = self.get(self.admin, "/admin/patrol").text
        self.assertNotIn('id="receipts"', patrol)
        self.assertNotIn("Current patrol", patrol)
        self.assertIn("Started ", patrol.split('id="close-patrol"', 1)[1].split("</summary>", 1)[0])

    def test_cutter_configuration_keeps_signed_history(self):
        uid = self.join(self.member)
        self.approve(uid)
        prior = self.get(self.member, f"/record/{uid}/1.pdf").content
        self.post(
            self.admin,
            "/admin/settings",
            "/admin/site?saved=1",
            action="service",
            operation="add",
            title="Media library",
            url="https://media.example.org/",
            icon="play",
        )
        old = self.row("SELECT body FROM terms WHERE version=1")[0]
        self.post(
            self.admin,
            "/admin/settings",
            "/admin/agreement?saved=1",
            action="publish",
            origin="site",
            version=1,
            vessel="Test cutter",
            publish="yes",
            body="Should be ignored",
        )
        self.assertEqual(self.row("SELECT body FROM terms WHERE version=2")[0], old)
        new = self.browser()
        page = self.get(new, "/").text
        self.assertIn("Test cutter", page)
        self.assertIn("https://media.example.org/", page)
        self.assertEqual(self.get(self.member, f"/record/{uid}/1.pdf").content, prior)

    def test_apply_needs_valid_saved_settings_confirmation_and_password(self):
        from libertybridge import appliance

        url = "/admin/apply-network"
        draft = dict(
            action="ipconfig",
            mode="static",
            address="192.168.10.8",
            prefix="24",
            gateway="192.168.10.1",
            dns1="192.168.10.2",
        )
        self.post(self.admin, "/admin/settings", "/admin/network?saved=1", **draft)
        raw = self.row("SELECT ipconfig FROM settings")[0]
        form = dict(draft=raw, revision="a" * 64, confirm="yes", current_password=PASSWORD)
        with (
            patch.dict(os.environ, LB_ENABLE_NETWORK="1"),
            patch.object(appliance, "apply_saved", return_value=True) as apply,
        ):
            self.post(self.member, url, "/", **form)
            self.post(self.admin, url, 409, **dict(form, confirm=""))
            self.post(self.admin, url, 409, **dict(form, draft="{}"))
            self.post(self.admin, url, 401, **dict(form, current_password="wrong"))
            apply.assert_not_called()
            self.post(self.admin, url, "/admin/network?applied=1", **form)
            apply.assert_called_once()
            self.assertEqual(apply.call_args.args[0].dns1, "192.168.10.2")
            self.assertIsNone(self.row("SELECT ipconfig FROM settings")[0])

    def test_admin_sign_in_shares_one_session_with_usage(self):
        self.post(self.member, "/login", "/dashboard", **self.admin_login)
        self.get(self.member, "/admin")
        self.get(self.member, "/", "/dashboard")
        screen = self.get(self.member, "/dashboard").text
        self.assertIn("Sign as Test Operator", screen)
        self.assertIn("Total usage", screen)
        self.assertIn("Unlimited", screen)
        self.post(
            self.member,
            "/accept",
            "/dashboard",
            agree="yes",
            version="1",
            method="typed",
            typed="Test Operator",
        )
        sid = self.session(self.member)
        with state.database(write=True) as db:
            person = db.execute(
                "SELECT person FROM accounts WHERE id=?", (sid["account"],)
            ).fetchone()[0]
            db.execute(
                "INSERT INTO usage VALUES(?,?,?,?,?)",
                (person, sid["device"], state.now(), 3 * GB, 2 * GB),
            )
        self.post(self.admin, "/admin/my-usage", "/dashboard")
        self.assertEqual(self.session(self.admin)["account"], sid["account"])
        self.get(self.admin, "/admin")
        screen = self.get(self.admin, "/dashboard").text
        self.assertIn("Unlimited", screen)
        self.assertIn("5.00 GB", screen)
        self.assertNotIn("Sign as", screen)

    def test_zip_access_download_delete_and_no_recycled_records(self):
        import hashlib
        import io
        import json
        import zipfile

        uid = self.join(self.member)
        url = f"/record/{uid}/1.pdf"
        pdf = self.get(self.admin, url)
        self.assertIn("attachment", pdf.headers["content-disposition"])
        self.assertIn(url, self.get(self.admin, "/admin/agreement").text)
        close = dict(action="retire", current="1", confirm="END PATROL", label="Summer / East")
        with state.database(write=True) as db:
            db.execute("INSERT INTO portal_peers VALUES('10.0.0.2',4321,0,'00:00:5e:00:53:ab',123)")
        self.post(self.admin, "/admin/settings", "/admin/patrol?saved=1", **close)
        self.assertIsNone(self.row("SELECT * FROM portal_peers"))
        self.assertNotIn('value="retire"', self.get(self.admin, "/admin/patrol").text)
        self.get(self.admin, url, 404)
        self.assertIsNone(self.row("SELECT * FROM acceptance"))
        self.post(self.admin, "/admin/settings", 409, **close)
        state.init()
        archive = self.row("SELECT label,sha256 FROM patrol_archives")
        self.assertEqual(archive["label"], close["label"])
        path = f"/admin/archives/{archive['sha256']}.zip"
        self.assertIn(path, self.get(self.admin, "/admin/patrol").text)
        self.get(self.member, path, "/")
        response = self.get(self.admin, path)
        self.assertEqual(response.headers["content-type"], "application/zip")
        self.assertEqual(hashlib.sha256(response.content).hexdigest(), archive["sha256"])
        with zipfile.ZipFile(io.BytesIO(response.content)) as bundle:
            self.assertIsNone(bundle.testzip())
            self.assertEqual(json.loads(bundle.read("manifest.json"))["label"], close["label"])
            self.assertIn("patrol.sqlite3", bundle.namelist())
            self.assertEqual(pdf.content, bundle.read(f"agreements/account-{uid:06d}-v0001.pdf"))
        delete = dict(archive=archive["sha256"], confirm="DELETE", current_password=PASSWORD)
        endpoint = "/admin/archives/delete"
        self.post(self.admin, endpoint, 401, **dict(delete, current_password="bad"))
        self.post(self.admin, endpoint, 400, **dict(delete, confirm=""))
        self.post(self.admin, endpoint, 403, **dict(delete, csrf="bad"))
        self.get(self.admin, path)
        self.post(self.admin, endpoint, "/admin/patrol?saved=1", **delete)
        self.get(self.admin, path, 404)
        self.get(self.admin, url, 404)
        self.assertIsNone(self.row("SELECT * FROM patrol_archives"))

    def test_broken_export_keeps_live_patrol(self):
        close = dict(action="retire", current="1", confirm="END PATROL")
        self.post(self.admin, "/admin/settings", 409, **close)
        uid = self.join(self.member)
        self.approve(uid)
        with patch("libertybridge.archive.build_patrol", side_effect=OSError):
            self.post(self.admin, "/admin/settings", 503, **close)
        self.assertIsNone(self.row("SELECT * FROM patrol_archives"))
        self.assertEqual(self.session(self.member)["account"], uid)
        self.get(self.member, f"/record/{uid}/1.pdf")
        self.assertEqual(self.row("SELECT patrol FROM settings")[0], 1)

    def test_status_is_separate_from_usage_and_preserves_old_bookmarks(self):
        uid = self.join(self.member)
        self.approve(uid)
        with state.database(write=True) as db:
            db.execute(
                "UPDATE accounts SET quota_mode='custom',custom_bytes=? WHERE id=?", (5 * TB, uid)
            )
            state.audit(db, "operator-test", "Test log entry")
        with patch("libertybridge.health.snapshot", side_effect=AssertionError):
            home = self.get(self.admin, "/admin").text
        self.assertIn("Active allowances exceed the planned crew allocation", home)
        for removed in ("Plan allocation", "Software updates", "Recent activity", "Test log entry"):
            self.assertNotIn(removed, home)
        self.get(self.member, "/admin/status", 403)
        self.get(self.member, "/admin/alerts/usage", 403)
        self.get(self.admin, "/admin?updates=1", "/admin/status?updates=1#software-updates")
        self.get(self.admin, "/admin/alerts?rapid=1", "/admin/alerts/usage")
        self.get(self.admin, "/admin/alerts?history=1", "/admin/alerts/history")
        with patch("libertybridge.pace.report", side_effect=AssertionError):
            status = self.get(self.admin, "/admin/status").text
        self.assertLess(status.index("Software updates"), status.index("Appliance health"))
        self.assertLess(status.index("Appliance health"), status.index("<h2>Logs</h2>"))
        self.assertIn("Test log entry", status)
        self.assertNotIn("Billing cycle usage", status)

    def test_overview_only_shows_recorded_data_even_for_old_sample_links(self):
        self.get(self.member, "/admin?view=sample&crew=1", "/")
        self.approve(self.join(self.member))
        self.get(self.member, "/admin?view=sample&crew=1", 403)
        home = self.get(self.admin, "/admin").text
        self.assertIn('data-source="recorded"', home)
        self.assertIn("Billing cycle usage", home)
        self.assertNotIn("Appliance health", home)
        for query in ("?view=sample&crew=1", "?view=recorded"):
            recorded = self.get(self.admin, "/admin" + query).text
            self.assertIn("No traffic recorded this cycle", recorded)
            self.assertNotIn("Instagram", recorded)
            self.assertNotIn('id="crew-preview"', recorded)
        for table in ("usage", "service_usage", "infrastructure_usage"):
            self.assertEqual(self.row("SELECT count(*) FROM " + table)[0], 0)
        with state.database(write=True) as db:
            db.execute(
                "INSERT INTO infrastructure_usage VALUES(?,?,?)", (state.now(), 4 * TB, 2 * TB)
            )
        recorded = self.get(self.admin, "/admin").text
        self.assertIn('data-source="recorded"', recorded)
        self.assertIn("Over plan", recorded)
        self.assertIn("6.00 TB", recorded)
        self.assertIn("above pace", recorded)
        self.assertNotIn("Instagram", recorded)
        self.assertIn('data-source="recorded"', self.get(self.admin, "/admin?view=sample").text)
        self.assertEqual(
            tuple(self.row("SELECT uploaded,downloaded FROM infrastructure_usage")),
            (4 * TB, 2 * TB),
        )

    def test_existing_console_samples_still_archive_without_web_switch(self):
        real = self.join(self.member)
        with state.database(write=True) as db:
            samples.create(db, state.config(db), "Local console")
        test = self.row("SELECT id FROM accounts WHERE username='test_over'")[0]
        self.post(self.admin, "/admin/test-crew", 404, current="1", action="switch", id=test)
        self.assertNotIn("Instagram", self.get(self.admin, "/dashboard").text)
        self.post(
            self.admin,
            "/admin/settings",
            "/admin/patrol?saved=1",
            current="1",
            confirm="END PATROL",
            action="retire",
        )
        self.assertEqual(self.row("SELECT agreements FROM patrol_archives")[0], 8)
        self.assertEqual(self.row("SELECT count(*) FROM usage")[0], 0)
        self.assertEqual(self.row("SELECT status FROM accounts WHERE id=?", real)[0], "archived")
        self.assertIsNone(self.row("SELECT * FROM accounts WHERE is_sample=1"))

    def test_common_login_header_and_unprivileged_request_fields(self):
        public = self.get(self.member, "/").text
        self.assertIn('action="/login"', public)
        self.assertIn('href="/join"', public)
        self.assertNotIn('href="/admin"', public)
        self.get(self.member, "/operator", "/")
        self.get(self.member, "/login", "/")
        self.post(self.member, "/operator", 404, **self.admin_login)
        self.post(
            self.member, "/join", 409, **dict(APPLICATION, username=self.admin_login["username"])
        )
        uid = self.join(
            self.member,
            administrator="operator-test",
            operator="operator-test",
            role="admin",
            is_sample="1",
        )
        self.assertIsNone(self.row("SELECT administrator FROM accounts WHERE id=?", uid)[0])
        self.assertIsNone(self.session(self.member)["operator"])
        self.get(self.member, "/", "/dashboard")
        self.approve(uid)
        self.assertNotIn('href="/admin"', self.get(self.member, "/dashboard").text)
        self.get(self.member, "/admin", 403)
        self.get(self.member, "/admin/administrators", 403)
        self.post(
            self.member,
            "/admin/administrators",
            403,
            action="create",
            username="bad",
            current_password=PASSWORD,
        )
        self.post(self.member, "/logout", "/")
        self.get(self.member, "/")
        self.post(
            self.member,
            "/login",
            "/dashboard",
            username="morgan",
            password=PASSWORD,
            operator="operator-test",
        )
        self.get(self.member, "/admin", 403)
        self.get(self.member, "/dashboard")

    def test_upstream_evidence_is_advisory_and_administrator_only(self):
        self.approve(self.join(self.member))
        with patch.object(upstream, "read", side_effect=AssertionError):
            self.assertNotIn("Upstream connectivity", self.get(self.admin, "/admin/status").text)
        now = int(time.time())
        with state.database(write=True) as db:
            db.execute("UPDATE traffic_state SET capture=?,controller=?", (now, now))
        with patch.object(upstream, "read", side_effect=AssertionError):
            self.assertNotIn("upstream-label", self.get(self.member, "/dashboard").text)
            self.get(self.member, "/admin/traffic-status?section=status", 403)
            health = self.get(self.member, "/health").json()
        incident = upstream.Incident(
            now - 75, now, 16, "unreachable", "network", {"dns": 3, "network": 13}
        )
        old = upstream.Incident(now - 143, now - 125, 5, "unknown", "dns")
        outage = upstream.Report(
            now,
            now - 80,
            5,
            "unreachable",
            "network",
            (incident, old),
            now - 100,
            {"ok": 5, "dns": 3, "network": 13},
            online_seconds=20,
            offline_seconds=60,
        )
        with patch.object(upstream, "read", return_value=outage):
            dashboard = self.get(self.admin, "/dashboard").text
            self.assertIn('href="/admin/status?upstream=1#upstream"', dashboard)
            self.assertIn("No reply", dashboard)
            self.assertLess(dashboard.index('class="brand"'), dashboard.index('class="ship"'))
            self.assertLess(dashboard.index('class="ship"'), dashboard.index('id="upstream-label"'))
            self.assertLess(
                dashboard.index('id="upstream-label"'), dashboard.index('id="traffic-control"')
            )
            self.assertEqual(dashboard.count('id="upstream-label"'), 1)
            self.assertNotIn("16 failed checks", dashboard)
            page = self.get(self.admin, "/admin/status?upstream=1").text
            self.assertRegex(page, r'id="upstream"[^>]*\sopen[ >]')
            self.assertIn("Observation only", page)
            self.assertIn("16 failed checks", page)
            self.assertIn("25.00% online · 24 h", page)
            self.assertIn("1 min 20 s", page)
            self.assertNotIn("checks passed", page)
            self.assertIn("Last failure · DNS lookup failed", page)
            self.assertIn("No complete meter intervals available for an estimate.", page)
            self.assertIn("Excluded from the estimate.", page)
            self.assertNotIn("projected ·", page)
            self.assertIn("DNS lookup failed × 3", page)
            fragment = self.get(self.admin, "/admin/traffic-status?section=status").text
            self.assertIn("16 failed checks", fragment)
            self.assertIn('id="upstream-label"', fragment)
            self.assertEqual(health, self.get(self.member, "/health").json())

    def test_outage_credit_settings_are_protected_and_keep_internet_mode(self):
        url = "/admin/outage-credits"
        csv = url + ".csv"
        saved = "/admin/status?saved=1&upstream=1#upstream"
        poll = "/admin/traffic-status?section=status"
        fields = dict(previous="observe", mode="auto", password=PASSWORD)
        self.approve(self.join(self.member))
        self.post(self.member, url, 403, **fields)
        self.get(self.member, csv, 403)
        self.post(self.admin, url, 409, **fields)
        with state.database(write=True) as db:
            db.execute("UPDATE traffic_state SET capture=?,controller=?", (int(time.time()),) * 2)
        page = self.get(self.admin, "/admin/status").text
        self.assertIn('value="observe" selected', page)
        self.assertIn(f'href="{csv}"', page)
        self.assertNotIn('id="credit-settings"', self.get(self.admin, poll).text)
        self.post(self.admin, url, 403, **fields, csrf="")
        failed = self.post(self.admin, url, 401, **dict(fields, password="incorrect"))
        self.assertIn('id="credit-error"', failed.text)
        self.assertIn('value="auto" selected', failed.text)
        self.assertRegex(failed.text, r'id="credit-settings"[^>]*\sopen[ >]')
        self.assertNotIn('value="incorrect"', failed.text)
        invalid = dict(fields, mode="other")
        html = self.post(self.admin, url, 400, **invalid)
        self.assertNotIn(PASSWORD, html.text)
        inline = self.admin.post(
            url,
            data=dict(invalid, csrf=self.session(self.admin)["csrf"]),
            headers={"Accept": "application/json"},
        )
        self.assertEqual(inline.status_code, 400)
        self.assertIn(inline.json()["message"], html.text)
        self.assertEqual(self.row("SELECT mode FROM outage_settings")[0], "observe")
        self.post(self.admin, url, saved, **fields)
        self.assertIn("Applied credits", self.get(self.admin, saved).text)
        self.assertIn("Automatic outage credits", self.get(self.admin, poll).text)
        stale = self.post(self.admin, url, 409, **dict(fields, mode="disabled"))
        self.assertIn("Reload saved settings", stale.text)
        self.assertEqual(self.row("SELECT mode FROM outage_settings")[0], "auto")
        self.post(self.admin, url, saved, previous="auto", mode="disabled", password=PASSWORD)
        self.assertIn("Credits disabled", self.get(self.admin, poll).text)
        self.post(self.admin, url, saved, previous="disabled", mode="observe", password=PASSWORD)
        self.assertEqual(self.row("SELECT mode FROM outage_settings")[0], "observe")
        self.assertEqual(
            tuple(self.row("SELECT mode,requested FROM traffic_state")), ("monitor", "monitor")
        )
        self.assertEqual(self.row("SELECT count(*) FROM outage_credits")[0], 0)
        audit = self.get(self.admin, csv)
        self.assertIn("text/csv", audit.headers["content-type"])
        self.assertIn("Credited upload bytes", audit.text)

    def test_outage_estimates_are_visible_only_in_administrator_status_reports(self):
        self.approve(self.join(self.member))
        now = int(time.time())
        with state.database(write=True) as db:
            db.execute("UPDATE traffic_state SET capture=?,controller=?", (now, now))
        incident = upstream.Incident(now - 25, now, 6, "unreachable", "network", {"network": 6})
        report = upstream.Report(now, now - 30, 5, "unreachable", "network", (incident,))
        account = dict(
            full_name="Sam Example",
            username="sam-test",
            uploaded=3_140_000,
            downloaded=520_025,
            potential=1_260_000,
            applied=440_000,
            legacy_potential=750_000,
        )
        data = dict(
            **account, rows=[account], seconds=18, polls=6, legacy_polls=2, infrastructure_polls=1
        )
        with (
            patch.object(upstream, "read", return_value=report),
            patch(
                "libertybridge.outage_usage.compare", return_value=(data, {incident.first: data})
            ) as compare,
        ):
            for client in (self.admin, self.member):
                self.assertNotIn("sam-test", self.get(client, "/dashboard").text)
            for path in ("/admin/status?upstream=1", "/admin/traffic-status?section=status"):
                self.get(self.member, path, 403)
            self.get(self.admin, "/admin/traffic-status?section=overview")
            compare.assert_not_called()
            for path in ("/admin/status?upstream=1", "/admin/traffic-status?section=status"):
                html = self.get(self.admin, path).text
                self.assertEqual(html.count('id="exposure-total"'), 1)
                self.assertEqual(html.count("1.26 MB projected · 440,000 bytes applied"), 2)
                self.assertEqual(html.count("18 seconds covered · 6 complete meter intervals"), 2)
                self.assertEqual(html.count("Infrastructure downloads excluded 1 interval."), 2)
                self.assertEqual(
                    html.count("750,000 bytes estimated before infrastructure checks"), 2
                )
                self.assertEqual(html.count("750,000 bytes earlier"), 2)
                self.assertEqual(html.count("SAM EXAMPLE"), 2)
                self.assertEqual(html.count("sam-test"), 2)
                self.assertEqual(html.count(">3.14 MB</td>"), 2)
                self.assertEqual(html.count(">440,000 bytes</td>"), 2)
                self.assertEqual(html.count(">520,025 bytes</td>"), 2)

    def test_management_header_and_shared_personal_dashboard(self):
        with state.database(write=True) as db:
            db.execute("UPDATE traffic_state SET capture=?,controller=?", (int(time.time()),) * 2)
        public = self.get(self.member, "/").text
        self.assertNotIn("Monitor only", public)
        self.assertNotIn("policy events", public)
        self.approve(self.join(self.member))
        for client in (self.member, self.admin):
            dashboard = self.get(client, "/dashboard").text
            header, body = dashboard.split("</header>")
            self.assertEqual(dashboard.count('href="/tips"'), 1)
            self.assertNotIn("Monitor only", body)
            self.assertIn("Usage stats", body)
            self.assertIn("Billing cycle usage", body)
            self.assertNotIn("Daily figures", body)
            self.assertNotIn('href="/admin"', body)
            for key in ('href="/admin"', 'id="traffic-control"', ">Administration</a>"):
                self.assertEqual(key in header, client is self.admin)
        status = self.get(self.admin, "/admin/traffic-status?section=dashboard").text
        self.assertIn('name="section" value="dashboard"', status)
        self.assertNotIn('id="traffic-totals"', status)
        self.post(
            self.admin,
            "/admin/traffic-mode",
            "/dashboard",
            mode="monitor",
            previous="monitor",
            password=PASSWORD,
            section="dashboard",
        )
        self.get(self.admin, "/admin/traffic-status?section=invalid", 404)

    def test_single_session_recovers_after_closure_and_rechecks_role(self):
        before = self.get(self.admin, "/dashboard")
        self.assertIn('href="/admin"', before.text)
        previous = self.session(self.admin)
        self.assertIsNotNone(previous["device"])
        self.assertIn('href="/dashboard"', self.get(self.admin, "/admin").text)
        self.post(
            self.admin,
            "/admin/settings",
            "/admin/patrol?saved=1",
            action="retire",
            current="1",
            confirm="END PATROL",
        )
        self.get(self.admin, "/admin/patrol")
        self.assertIsNone(self.session(self.admin)["device"])
        self.get(self.admin, "/", "/dashboard")
        self.assertIn("Unlimited", self.get(self.admin, "/dashboard").text)
        self.assertNotEqual(self.session(self.admin)["device"], previous["device"])
        self.assertNotEqual(self.session(self.admin)["account"], previous["account"])
        self.get(self.admin, "/admin")
        with state.database(write=True) as db:
            db.execute("UPDATE administrators SET enabled=0")
        self.get(self.admin, "/admin", "/")
        self.get(self.admin, "/dashboard", "/")

    def test_admin_can_fix_suspended_personal_access(self):
        self.get(self.admin, "/dashboard")
        uid = self.session(self.admin)["account"]
        self.post(
            self.admin, "/admin/review", 409, id=uid, action="suspend", current_password=PASSWORD
        )
        # Before v0.21 an administrator could suspend only their personal access.
        with state.database(write=True) as db:
            db.execute("UPDATE accounts SET status='suspended' WHERE id=?", (uid,))
        self.assertIn("Personal access unavailable", self.get(self.admin, "/dashboard").text)
        self.post(self.admin, "/logout", "/")
        self.get(self.admin, "/")
        self.post(self.admin, "/login", "/dashboard", **self.admin_login)
        self.get(self.admin, "/admin/people")
        self.post(
            self.admin,
            "/admin/review",
            REVIEWED,
            id=uid,
            action="restore",
            revision=self.revision(uid),
            current_password=PASSWORD,
        )
        self.assertIn("Total usage", self.get(self.admin, "/dashboard").text)

    def test_crew_only_listener_never_grants_admin(self):
        with patch.object(web, "CREW_ONLY", True):
            self.assertIsNone(self.session(self.admin))
            self.post(self.member, "/login", "/dashboard", **self.admin_login)
            self.assertIsNone(self.session(self.member)["operator"])
            self.assertIn("Unlimited", self.get(self.member, "/dashboard").text)
            self.get(self.member, "/admin", 404)
        # Re-enabling administration requires a new sign-in for this user.
        self.assertIsNone(self.session(self.member))
        self.get(self.member, "/admin", "/")


class DeviceOwnershipCase(PortalCase):
    """Independent HTTPS browsers, with LAN observations supplied by the test."""

    host = "192.168.3.2"
    origin = f"https://{host}"
    console = (4, "00:00:5e:00:53:01", "192.168.3.10")
    phone = (4, "00:00:5e:00:53:02", "192.168.3.11")
    tablet = (4, "00:00:5e:00:53:03", "192.168.3.12")
    laptop = (4, "00:00:5e:00:53:04", "192.168.3.13")

    def setUp(self):
        self.enterContext(patch.dict(os.environ, LB_CREW_HOST=self.host, LB_WEB_ADMIN="1"))
        spec = importlib.util.spec_from_file_location("libertybridge.lan_test", web.__file__)
        self.portal = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(self.portal)
        self.peers = {}
        self.ports = itertools.count(41000)
        # PortalCase opens the administrator and first crew browser, in that order.
        self.initial_devices = iter((self.console, self.phone))
        super().setUp()
        with state.database(write=True) as db:
            db.execute("INSERT INTO policy VALUES(1,'network','192.168.3.0/24','Lab')")
            db.execute(
                "UPDATE traffic_state SET mode='quota',requested='quota',capture=?,controller=?",
                (int(time.time()),) * 2,
            )
        self.approve(self.join(self.member))
        self.observe()

    def browser(self, device=None):
        vlan, mac, address = device or next(self.initial_devices)
        client = (address, next(self.ports))
        self.peers[client] = vlan, mac
        return super().browser(client=client)

    def observe(self):
        with state.database(write=True) as db:
            traffic.match_peers(db, self.peers, *traffic.policy(db))

    def sign_in(self, username, client=None):
        client = client or self.browser(self.laptop)
        self.post(client, "/login", "/dashboard", username=username, password=PASSWORD)
        self.get(client, "/dashboard")
        self.observe()
        return client

    def check_access(self, expected):
        expected_accounts = {
            key: self.session(client)["account"] for key, client in expected.items()
        }
        with state.database() as db:
            cfg, policy = state.config(db), traffic.policy(db)
            self.assertEqual(set(traffic.allowed(db, cfg, *policy)), set(expected))
            owners = traffic.bindings(db, cfg, *policy)
            self.assertEqual(
                {key: account["account"] for key, (_, account) in owners.items()}, expected_accounts
            )

    def download(self, amount):
        with state.database(write=True) as db:
            cfg, policy = state.config(db), traffic.policy(db)
            owners = traffic.bindings(db, cfg, *policy)
            live_meter.record(db, cfg, {(*self.laptop, "steam"): (0, amount)}, *policy, owners)

    def check_dashboard(self, client, count, downloaded):
        page = self.get(client, "/dashboard").text
        self.assertEqual(len(re.findall(r'id="device-\d+"', page)), count)
        self.assertIn("This device", page)
        self.assertIn(f"Downloads <b>{state.volume(downloaded)}</b>", page)
        return page


class PortalAliasTests(DeviceOwnershipCase):
    def test_follow_public_entry_through_to_sign_in(self):
        # Follow the redirect using the destination host, as a browser does.
        # Checking only Location misses an empty or rejected final page.
        alias = "https://crew.example/"
        with TestClient(self.portal.app, client=(self.tablet[2], next(self.ports))) as browser:
            with patch.object(state, "database", side_effect=AssertionError):
                probe = browser.head(alias)
            self.assertEqual([r.status_code for r in probe.history], [302])
            self.assertEqual(probe.status_code, 200)
            self.assertEqual(str(probe.url), self.origin + "/")
            self.assertEqual(probe.content, b"")
            self.assertNotIn("content-length", probe.headers)
            self.assertFalse(browser.cookies)

            page = browser.get(alias)
            self.assertEqual([r.status_code for r in page.history], [302])
            self.assertEqual(str(page.url), self.origin + "/")
            self.assertEqual(page.status_code, 200)
            self.assertIn('<form action="/login" method="post"', page.text)
            self.assertIn(self.session(browser)["csrf"], page.text)
            self.assertIn("Secure", page.headers["set-cookie"])
            self.assertNotIn("set-cookie", page.history[0].headers)

    def test_dns_names_redirect_before_session_or_device_handling(self):
        for method, name, path, target in (
            ("GET", "portal", "/", "/"),
            ("HEAD", "Crew.Example.:443", "/dashboard?next=https://other.example", "/"),
            ("GET", "access.example", "/admin/people?filter=active", "/admin"),
            ("GET", "alternate.example:443", "/operator", "/admin"),
        ):
            with (
                self.subTest(name=name),
                patch.object(state, "database", side_effect=AssertionError),
            ):
                response = self.admin.request(method, path, headers={"host": name})
                self.assertEqual(response.status_code, 302)
                self.assertEqual(response.headers["location"], self.origin + target)
                self.assertEqual(response.headers["cache-control"], "no-store")
                self.assertNotIn("set-cookie", response.headers)
                self.assertEqual(response.content, b"")
        self.get(self.admin, "/admin")
        self.get(self.member, "/dashboard")

    def assert_rejected(self, response, status=404):
        self.assertEqual(response.status_code, status)
        self.assertNotIn("location", response.headers)
        self.assertNotIn("set-cookie", response.headers)
        self.assertEqual(response.headers["cache-control"], "no-store")

    def test_malformed_or_ambiguous_hosts_cannot_redirect_or_open_portal(self):
        alias = ("host", "portal.example")
        for headers in (
            [("host", "[invalid")],
            [("host", "bad..name")],
            [("host", "portal.example:80")],
            [("host", "192.168.3.100")],
            [("host", "127.1")],
            [alias, alias],
            [("host", self.host), alias],
        ):
            with self.subTest(headers=headers):
                self.assert_rejected(self.member.get("/", headers=headers))

    def test_aliases_respect_listener_and_method_restrictions(self):
        alias = "https://portal.example"
        self.assert_rejected(self.member.get("http://portal.example/"))
        self.assert_rejected(self.member.get(alias + "/health"))
        self.assert_rejected(self.member.post(alias + "/login"), 405)
        self.assert_rejected(self.member.request("GET", alias + "/", content=b"data"), 400)
        with patch.object(self.portal, "CREW_ONLY", True):
            self.assert_rejected(self.member.get(alias + "/admin"))
            self.assert_rejected(self.member.get(alias + "/operator"))
        with TestClient(
            self.portal.app, client=("203.0.113.1", 42000), follow_redirects=False
        ) as external:
            self.assert_rejected(external.get(alias + "/"))


class DeviceOwnershipTests(DeviceOwnershipCase):
    def test_sign_out_ends_every_browser_on_only_the_shared_device(self):
        first = self.sign_in("morgan")
        device = self.session(first)["device"]
        self.post(first, "/device", "/dashboard", action="name", id=device, name="Shared laptop")
        self.download(5 * GB)
        self.post(first, "/device", "/dashboard", action="pause", id=device)
        second = self.sign_in("morgan")
        self.check_access({self.phone: self.member})
        self.assertNotEqual(
            first.cookies[self.portal.device_cookie], second.cookies[self.portal.device_cookie]
        )
        for browser in (first, second):
            page = self.check_dashboard(browser, 2, 5 * GB)
            self.assertIn("Shared laptop", page)
            self.assertIn("5.00 GB this cycle", page)
        self.assertNotIn(self.laptop[1].upper(), self.get(self.admin, "/admin/inbox").text)
        self.post(second, "/device", "/dashboard", action="resume", id=device)
        self.check_access({self.phone: self.member, self.laptop: first})
        self.post(second, "/logout", "/")
        for browser in (first, second):
            self.get(browser, "/dashboard", "/")
        self.observe()
        self.check_access({self.phone: self.member})
        self.assertNotIn("Shared laptop", self.check_dashboard(self.member, 1, 5 * GB))

    def test_transfer_ends_old_sessions_preserves_both_histories_and_notifies(self):
        tablet = self.browser(self.tablet)
        self.approve(
            self.join(
                tablet, username="tom", first_name="Tom", last_name="Rivers", typed="Tom Rivers"
            )
        )
        first = self.sign_in("morgan")
        second = self.sign_in("morgan")
        self.download(5 * GB)
        stale = {"csrf": self.session(first)["csrf"]}
        other = self.browser(self.laptop)
        self.post(other, "/login", 401, username="tom", password="")
        self.observe()
        other_devices = {self.phone: self.member, self.tablet: tablet}
        self.check_access({**other_devices, self.laptop: first})
        self.sign_in("tom", other)
        self.check_response(first.post("/logout", data=stale), 403)
        for browser in (first, second):
            self.get(browser, "/dashboard", "/")
        self.observe()
        self.check_access({**other_devices, self.laptop: other})
        self.assertIn(self.laptop[1].upper(), self.get(self.admin, "/admin/inbox").text)
        self.download(2 * GB)
        self.check_dashboard(self.member, 1, 5 * GB)
        self.check_dashboard(tablet, 2, 2 * GB)
        # Reusing the original browser cookie requires a fresh sign-in.
        self.sign_in("morgan", first)
        self.get(other, "/dashboard", "/")
        self.check_access({**other_devices, self.laptop: first})
        self.check_dashboard(first, 2, 5 * GB)
        self.check_dashboard(tablet, 1, 2 * GB)

    def test_sign_out_before_second_browser_match_releases_the_verified_owner(self):
        first = self.sign_in("morgan")
        second = self.browser(self.laptop)
        self.post(second, "/login", "/dashboard", username="morgan", password=PASSWORD)
        self.post(second, "/logout", "/")
        self.observe()
        self.get(first, "/dashboard", "/")
        self.check_access({self.phone: self.member})
        self.sign_in("morgan", first)
        self.check_access({self.phone: self.member, self.laptop: first})

    def test_late_observation_cannot_undo_sign_out_from_the_verified_browser(self):
        first = self.sign_in("morgan")
        second = self.browser(self.laptop)
        self.post(second, "/login", "/dashboard", username="morgan", password=PASSWORD)
        self.post(first, "/logout", "/")
        self.observe()
        self.get(second, "/dashboard", "/")
        self.check_access({self.phone: self.member})

    def test_session_expiry_keeps_network_access_until_explicit_removal(self):
        browser = self.sign_in("morgan")
        session = self.session(browser)
        with state.database(write=True) as db:
            db.execute(
                "UPDATE sessions SET expires=0 WHERE session_hash=?", (session["session_hash"],)
            )
        self.get(browser, "/dashboard", "/")
        self.check_access({self.phone: self.member, self.laptop: self.member})
        self.post(self.member, "/device", "/dashboard", action="forget", id=session["device"])
        self.check_access({self.phone: self.member})

    def test_pending_new_owner_cannot_use_the_previous_owners_allowance(self):
        first = self.sign_in("morgan")
        applicant = self.browser(self.laptop)
        uid = self.join(
            applicant, username="tom", first_name="Tom", last_name="Rivers", typed="Tom Rivers"
        )
        self.observe()
        self.get(first, "/dashboard")
        self.assertIn("Pending approval", self.get(applicant, "/dashboard").text)
        self.observe()
        self.check_access({self.phone: self.member})
        self.assertEqual(
            self.row("SELECT device FROM device_owners WHERE mac=?", self.laptop[1])[0],
            self.session(first)["device"],
        )
        self.assertIsNone(self.row("SELECT 1 FROM device_conflicts"))
        self.approve(uid)
        self.observe()
        self.get(first, "/dashboard", "/")
        self.check_access({self.phone: self.member, self.laptop: applicant})
        self.assertEqual(
            self.row("SELECT new_account FROM device_conflicts WHERE kind='owner'")[0], uid
        )

    def test_check_status_still_works_before_new_lan_traffic_after_delayed_approval(self):
        applicant = self.browser(self.laptop)
        uid = self.join(
            applicant, username="tom", first_name="Tom", last_name="Rivers", typed="Tom Rivers"
        )
        self.observe()
        self.assertIsNone(self.row("SELECT 1 FROM device_owners WHERE mac=?", self.laptop[1]))
        with state.database(write=True) as db:
            db.execute("UPDATE traffic_requests SET created=0")
        self.approve(uid)
        self.observe()
        self.check_access({self.phone: self.member})
        self.get(applicant, "/dashboard")
        self.observe()
        self.check_access({self.phone: self.member, self.laptop: applicant})

    def test_check_status_replaces_a_queued_peer_on_a_new_connection(self):
        applicant = self.browser(self.laptop)
        uid = self.join(
            applicant, username="tom", first_name="Tom", last_name="Rivers", typed="Tom Rivers"
        )
        self.observe()
        self.approve(uid)
        # Same browser session and IP, new port and network adapter. The old
        # endpoint is still recent, so an IP-only retry would link the wrong MAC.
        adapter = (*self.tablet[:2], self.laptop[2])
        current = self.browser(adapter)
        current.cookies.update(applicant.cookies)
        self.get(current, "/dashboard")
        self.observe()
        self.check_access({self.phone: self.member, adapter: current})
        self.assertIsNone(self.row("SELECT 1 FROM device_owners WHERE mac=?", self.laptop[1]))

    def test_pending_signout_cannot_release_another_account(self):
        first = self.sign_in("morgan")
        applicant = self.browser(self.laptop)
        self.join(
            applicant, username="tom", first_name="Tom", last_name="Rivers", typed="Tom Rivers"
        )
        self.post(applicant, "/logout", "/")
        self.assertIsNone(self.row("SELECT 1 FROM device_signouts"))
        self.observe()
        self.check_access({self.phone: self.member, self.laptop: first})
        self.assertIsNone(self.row("SELECT 1 FROM device_conflicts"))

    def test_denied_application_and_retry_on_same_device_do_not_conflict(self):
        applicant = self.browser(self.laptop)
        fields = {
            "username": "tom",
            "first_name": "Tom",
            "last_name": "Rivers",
            "typed": "Tom Rivers",
        }
        uid = self.join(applicant, **fields)
        self.observe()
        self.post(
            self.admin, "/admin/review", REVIEWED, action="deny", id=uid, removal="erase-agreements"
        )
        self.get(applicant, "/")
        retry = self.join(applicant, **fields)
        self.assertGreater(retry, uid)
        self.observe()
        self.approve(retry)
        self.observe()
        self.check_access({self.phone: self.member, self.laptop: applicant})
        self.assertIsNone(self.row("SELECT 1 FROM device_conflicts"))

    def test_newer_verified_owner_is_not_disconnected_by_a_pending_retry(self):
        applicant = self.browser(self.laptop)
        self.join(
            applicant, username="tom", first_name="Tom", last_name="Rivers", typed="Tom Rivers"
        )
        self.observe()
        owner = self.sign_in("morgan")
        self.observe()
        self.check_access({self.phone: self.member, self.laptop: owner})
        self.assertIsNone(self.row("SELECT 1 FROM device_conflicts"))

    def test_administrator_sign_out_keeps_other_management_devices(self):
        self.get(self.admin, "/dashboard")
        self.post(
            self.admin,
            "/accept",
            "/dashboard",
            version="1",
            agree="yes",
            method="typed",
            typed="Test Operator",
        )
        # The first browser opens Administration directly without visiting My usage.
        first = self.browser(self.laptop)
        self.post(first, "/login", "/dashboard", **self.admin_login)
        self.get(first, "/admin")
        self.observe()
        second = self.sign_in(self.admin_login["username"])
        self.post(second, "/logout", "/")
        self.get(first, "/admin", "/")
        self.get(self.admin, "/admin")
        self.check_access({self.phone: self.member, self.console: self.admin})

    def test_reauthentication_wins_over_an_earlier_queued_handoff(self):
        returning = self.sign_in("morgan")
        original = self.session(returning)
        with state.database(write=True) as db:
            db.execute(
                "UPDATE sessions SET expires=0 WHERE session_hash=?", (original["session_hash"],)
            )
        self.get(returning, "/")
        intervening = self.browser(self.laptop)
        self.approve(
            self.join(
                intervening,
                username="tom",
                first_name="Tom",
                last_name="Rivers",
                typed="Tom Rivers",
            )
        )
        self.sign_in("morgan", returning)
        self.get(intervening, "/dashboard", "/")
        self.check_access({self.phone: self.member, self.laptop: returning})
        self.assertNotEqual(self.session(returning)["device"], original["device"])
        self.assertEqual(
            self.row("SELECT occurrences FROM device_conflicts WHERE kind='owner'")[0], 2
        )

    def test_delayed_browser_cannot_undo_a_newer_login_even_after_a_refresh(self):
        older = self.browser(self.laptop)
        self.approve(
            self.join(
                older, username="tom", first_name="Tom", last_name="Rivers", typed="Tom Rivers"
            )
        )
        endpoint, attachment = self.peers.popitem()
        newer = self.sign_in("morgan")
        with state.database(write=True) as db:
            db.execute("DELETE FROM traffic_requests")
        self.peers[endpoint] = attachment
        self.get(older, "/dashboard")
        self.observe()
        self.get(older, "/dashboard", "/")
        self.check_access({self.phone: self.member, self.laptop: newer})
        self.assertIn(self.laptop[1].upper(), self.get(self.admin, "/admin/inbox").text)

    def test_old_signout_observed_after_new_login_cannot_disconnect_the_new_owner(self):
        first = self.browser(self.laptop)
        self.approve(
            self.join(
                first, username="tom", first_name="Tom", last_name="Rivers", typed="Tom Rivers"
            )
        )
        self.post(first, "/logout", "/")
        endpoint, attachment = self.peers.popitem()
        newer = self.sign_in("morgan")
        self.peers[endpoint] = attachment
        self.observe()
        self.check_access({self.phone: self.member, self.laptop: newer})

    def test_this_device_form_still_works_after_the_observer_merges_browsers(self):
        first = self.sign_in("morgan")
        second = self.browser(self.laptop)
        self.post(second, "/login", "/dashboard", username="morgan", password=PASSWORD)
        page = self.get(second, "/dashboard").text
        self.assertIn('name="id" value="current"', page)
        self.observe()
        self.post(second, "/device", "/dashboard", action="name", id="current", name="Test laptop")
        self.assertIn("Test laptop", self.check_dashboard(first, 2, 0))
        self.post(second, "/device", "/dashboard", action="forget", id="current")
        for browser in (first, second):
            self.get(browser, "/dashboard", "/")
        self.check_access({self.phone: self.member})

    def test_one_account_can_keep_several_devices_and_remove_one_remotely(self):
        tablet = self.sign_in("morgan", self.browser(self.tablet))
        laptop = self.sign_in("morgan")
        extra_browser = self.sign_in("morgan")
        self.check_access({self.phone: self.member, self.tablet: tablet, self.laptop: laptop})
        self.check_dashboard(self.member, 3, 0)
        self.post(
            tablet, "/device", "/dashboard", action="forget", id=self.session(laptop)["device"]
        )
        for browser in (laptop, extra_browser):
            self.get(browser, "/dashboard", "/")
        self.check_access({self.phone: self.member, self.tablet: tablet})
        self.check_dashboard(tablet, 2, 0)

    def test_reused_ip_does_not_merge_unrelated_devices_or_end_their_sessions(self):
        laptop = self.sign_in("morgan")
        other = self.browser((*self.tablet[:2], self.laptop[2]))
        self.approve(
            self.join(
                other, username="tom", first_name="Tom", last_name="Rivers", typed="Tom Rivers"
            )
        )
        self.observe()
        self.assertIsNotNone(self.session(laptop))
        self.assertIsNone(self.row("SELECT 1 FROM device_conflicts WHERE kind='owner'"))
        self.post(other, "/logout", "/")
        self.get(laptop, "/dashboard")
        self.observe()
        self.check_access({self.phone: self.member, self.laptop: laptop})
