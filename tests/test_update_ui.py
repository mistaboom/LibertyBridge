"""Exercise real administrator sessions with a simulated local update service."""

import os
import secrets
import time
import unittest
from collections import deque
from tempfile import TemporaryDirectory
from unittest.mock import patch

from fastapi.testclient import TestClient

from libertybridge import __version__, admins, state, updates, web

POST = "/admin/updates"
STATUS = "/admin/update-status"
RETURN = "/admin/status?updates=1#software-updates"


class UpdateFormTests(unittest.TestCase):
    def setUp(self):
        work = self.enterContext(TemporaryDirectory())
        self.enterContext(patch.dict(os.environ, LIBERTYBRIDGE_DATA=work))
        self.enterContext(patch.object(web, "attempts", deque()))
        self.status = self.enterContext(patch.object(updates, "status"))
        self.status.return_value = updates.snapshot(
            "available", version="1.2.3", size=2_000_000, notes_url="https://example.test/v1.2.3"
        )
        self.request = self.enterContext(patch.object(updates, "request"))
        self.client = self.enterContext(
            TestClient(web.app, base_url="http://127.0.0.1", follow_redirects=False)
        )
        self.client.get("/")
        password = secrets.token_urlsafe(24)
        login = {"username": "update-test", "password": password}
        with state.database(write=True) as db:
            admins.bootstrap(
                db, dict(**login, first_name="Sample", last_name="Operator", confirm=password)
            )
        self.assertEqual(
            self.client.post("/login", data=dict(**login, csrf=self.csrf())).status_code, 303
        )
        self.install = {
            "action": "install",
            "password": password,
            "confirm": "yes",
            "version": "1.2.3",
            "mode": "preview",
            "csrf": self.csrf(),
        }

    def csrf(self):
        with state.database() as db:
            return web.session(db, self.client.cookies["lb"])["csrf"]

    def bridge(self, mode, requested=None, alive=True):
        now = int(time.time()) if alive else 1
        with state.database(write=True) as db:
            db.execute(
                "UPDATE traffic_state SET mode=?,requested=?,capture=?,controller=?",
                (mode, requested or mode, now, now),
            )

    def test_check_and_progress_can_be_refreshed_without_repeating_the_request(self):
        self.bridge("monitor")
        self.status.return_value = updates.snapshot("idle")
        page = self.client.get("/admin/status").text
        self.assertIn("Check for updates", page)
        self.assertIn(__version__, page)
        self.assertNotIn("Install update", page)
        response = self.client.post(POST, data={"csrf": self.csrf(), "action": "check"})
        self.assertEqual(response.status_code, 303)
        self.assertEqual(response.headers["location"], RETURN)
        for phase in ("checking", "installing", "unavailable"):
            with self.subTest(phase=phase):
                self.status.return_value = updates.snapshot(phase)
                page = self.client.get(RETURN).text
                self.assertIn("Refresh status", page)
                self.assertIn("Internet mode unconfirmed", page)
                self.assertNotIn("Update failed", page)
                panel = self.client.get(STATUS).text
                self.assertIn(f'href="{RETURN}"', panel)
                self.assertIn(f'data-update-progress="{phase}"', panel)
                self.assertEqual("The portal is restarting" in panel, phase == "installing")
                self.assertNotIn("<form", panel)
        self.status.return_value = updates.snapshot("disabled")
        self.assertNotIn("<form", self.client.get(STATUS).text)
        self.request.assert_called_once_with("check")

    def test_only_an_install_failure_shows_update_failed(self):
        for phase, title in (
            ("check_failed", "Couldn’t check for updates"),
            ("unknown", "Update status unknown"),
            ("interrupted", "Maintenance interrupted"),
            ("unverified", "Installation could not be verified"),
        ):
            with self.subTest(phase=phase):
                self.status.return_value = updates.snapshot(phase, "Review the status.")
                panel = self.client.get(STATUS).text
                self.assertIn(title, panel)
                self.assertIn('role="alert"', panel)
                self.assertNotIn("Update failed", panel)
                self.assertNotIn("Install update", panel)
                self.assertIn("Check for updates", panel)
        self.status.return_value = updates.snapshot("failed", "Check the <connection>.")
        panel = self.client.get(STATUS).text
        self.assertIn("<strong>Update failed</strong>", panel)
        self.assertIn("Check the &lt;connection&gt;.", panel)
        self.request.assert_not_called()

    def test_check_and_install_require_admin_session_and_csrf(self):
        for action in ("install", "check"):
            data = self.install | {"action": action, "csrf": ""}
            self.assertEqual(self.client.post(POST, data=data).status_code, 403)
        with patch.object(web, "CREW_ONLY", True):
            self.assertEqual(self.client.get(STATUS).status_code, 404)
            self.assertEqual(self.client.post(POST, data=self.install).status_code, 404)
        self.client.post("/logout", data={"csrf": self.csrf()})
        self.client.get("/")
        password = secrets.token_urlsafe(24)
        member = {
            "csrf": self.csrf(),
            "username": "crew-test",
            "first_name": "Test",
            "last_name": "Member",
            "password": password,
            "confirm": password,
            "version": "1",
            "agree": "yes",
            "method": "typed",
            "typed": "Test Member",
        }
        self.assertEqual(self.client.post("/join", data=member).status_code, 303)
        self.assertEqual(self.client.get(STATUS).status_code, 403)
        for action in ("install", "check"):
            data = self.install | {"action": action, "csrf": self.csrf()}
            self.assertEqual(self.client.post(POST, data=data).status_code, 403)
        self.request.assert_not_called()

    def test_html_and_enhanced_errors_keep_credentials_out_of_feedback(self):
        failed = self.client.post(POST, data=self.install | {"confirm": ""})
        self.assertEqual(failed.status_code, 400)
        self.assertIn('id="update-error"', failed.text)
        self.assertIn("Install update", failed.text)
        self.assertNotIn(self.install["password"], failed.text)
        for changes, code in (
            ({"action": "other"}, 400),
            ({"password": ""}, 401),
            ({"version": "1.0.0"}, 409),
            ({"mode": "quota"}, 409),
        ):
            failed = self.client.post(
                POST, data=self.install | changes, headers={"Accept": "application/json"}
            )
            self.assertEqual(failed.status_code, code)
            self.assertIn("message", failed.json())
        self.request.assert_not_called()
        self.request.side_effect = ValueError("Maintenance already started.")
        rejected = self.client.post(POST, data=self.install)
        self.assertEqual(rejected.status_code, 409)
        self.assertIn("Maintenance already started.", rejected.text)
        with state.database() as db:
            self.assertFalse(
                db.execute(
                    "SELECT 1 FROM audit WHERE event LIKE 'Requested LibertyBridge%'"
                ).fetchone()
            )

    def test_preview_monitor_and_quota_confirm_exact_version_and_impact(self):
        for mode, warning in (
            ("preview", "The portal will restart"),
            ("monitor", "will go uncounted"),
            ("quota", "Internet access will pause"),
        ):
            if mode != "preview":
                self.bridge(mode)
            panel = self.client.get(STATUS).text
            self.assertIn(warning, panel)
            self.assertIn('href="https://example.test/v1.2.3"', panel)
            self.assertIn("2.00 MB", panel)
            self.assertIn(f'name="mode" value="{mode}"', panel)
            self.assertEqual(self.client.get("/health").json()["version"], __version__)
            result = self.client.post(
                POST, data=self.install | {"mode": mode}, headers={"Accept": "application/json"}
            )
            self.assertEqual(result.json(), {"location": RETURN})
            self.request.assert_called_with("install", "1.2.3", mode)
        with state.database() as db:
            events = db.execute(
                "SELECT actor,event FROM audit WHERE event LIKE 'Requested LibertyBridge%'"
            ).fetchall()
        self.assertEqual(len(events), 3)
        self.assertTrue(
            all(row["actor"] == "update-test" and "1.2.3" in row["event"] for row in events)
        )

    def test_install_refused_when_blocked_changing_or_offline(self):
        for mode, requested, alive in (
            ("block", "block", True),
            ("monitor", "quota", True),
            ("unknown", "monitor", True),
            ("monitor", "monitor", False),
        ):
            self.bridge(mode, requested, alive)
            self.assertNotIn("Install update", self.client.get(STATUS).text)
            result = self.client.post(POST, data=self.install | {"mode": mode})
            self.assertEqual(result.status_code, 409)
        self.request.assert_not_called()
