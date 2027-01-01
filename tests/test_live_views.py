"""Live reads must preserve the permissions and exact readings of full pages."""

import json
import sqlite3
from contextlib import closing
from unittest.mock import patch

from test_portal import PortalCase

from libertybridge import accounts, health, live_views, state, web
from libertybridge.portal_readers import PortalReaders


class LiveViewsTests(PortalCase):
    def read(self, client, section, parts, *, revisions=None, status=200, extra="", **headers):
        token = self.session(client)["csrf"]
        response = client.get(
            f"/live?section={section}&parts={parts}" + extra,
            headers={
                "X-Live-Session": token,
                "X-Live-Revisions": json.dumps(revisions or {}),
                **headers,
            },
        )
        self.check_response(response, status)
        self.assertEqual(response.headers["cache-control"], "no-store")
        self.assertNotIn("set-cookie", response.headers)
        if status == 200:
            return response.json()
        if status == 204:
            self.assertFalse(response.content)

    def test_authority_is_rechecked_on_every_read(self):
        path = "/live?section=dashboard&parts=usage"
        self.check_response(self.member.get(path), 403)
        self.read(self.member, "dashboard", "usage", status=403)
        uid = self.join(self.member)
        self.read(self.member, "dashboard", "usage", status=403)
        self.approve(uid)
        self.read(self.member, "status", "logs", status=403)
        self.read(self.member, "dashboard", "usage,badge", status=400)
        self.read(self.admin, "dashboard", "accounts", status=400)
        self.read(self.admin, "nowhere", "badge", status=404)
        self.read(self.admin, "status", "logs", status=400, revisions={"logs": []})
        token = self.session(self.member)["csrf"]
        self.check_response(self.admin.get(path, headers={"X-Live-Session": token}), 403)
        self.read(self.member, "dashboard", "usage")
        with state.database(write=True) as db:
            db.execute("UPDATE accounts SET status='suspended' WHERE id=?", (uid,))
            db.execute("UPDATE administrators SET enabled=0")
        self.read(self.member, "dashboard", "usage", status=403)
        self.check_response(self.admin.get("/live?section=status&parts=logs"), 403)
        self.member.cookies.clear()
        expired = self.member.get(path, headers={"X-Live-Session": token})
        self.check_response(expired, 403)
        self.assertNotIn("set-cookie", expired.headers)

    def test_own_totals_without_device_writes_or_collapsed_stats(self):
        person = self.approve(self.join(self.member))
        device = self.session(self.member)["device"]
        before = self.row("SELECT * FROM devices WHERE id=?", device)
        with (
            patch.object(web.traffic, "queue_peer", side_effect=AssertionError),
            patch.object(accounts, "bind_browser", side_effect=AssertionError),
            patch.object(live_views, "personal_stats", side_effect=AssertionError),
        ):
            initial = self.read(self.member, "dashboard", "usage")["usage"]
            same = {"usage": initial["v"]}
            self.read(self.member, "dashboard", "usage", revisions=same, status=204)
            with state.database(write=True) as db:
                db.execute(
                    "INSERT INTO usage VALUES(?,?,?,?,?)", (person, device, state.now(), 2, 7)
                )
            changed = self.read(
                self.member, "dashboard", "usage", revisions=same, extra="&account=9999"
            )["usage"]
            self.assertEqual((changed["up"], changed["down"]), (2, 7))
            self.assertNotIn("traffic-control", changed["html"])
            self.assertNotIn("csrf", changed["html"])
            with state.database(write=True) as db:
                db.execute("UPDATE traffic_state SET mode='block'")
            warning = self.read(
                self.member, "dashboard", "usage", revisions={"usage": changed["v"]}
            )["usage"]
            self.assertIn("Internet access is off", warning["html"])
        self.assertEqual(before, self.row("SELECT * FROM devices WHERE id=?", device))
        data = self.read(self.member, "dashboard", "usage,stats,daily")
        self.assertIn("Billing cycle usage", data["stats"]["html"])
        self.assertEqual((data["usage"]["up"], data["usage"]["down"]), (2, 7))
        self.assertIn("data-daily-amounts", data["daily"]["html"])

    def test_operator_personal_view_and_shared_inbox(self):
        self.get(self.admin, "/dashboard")
        path = "usage,stats,badge"
        personal = self.read(self.admin, "dashboard", path)
        self.assertIn("Billing cycle usage", personal["stats"]["html"])
        self.assertEqual(personal["badge"]["count"], 0)
        uid = self.join(self.member)
        collapsed = self.read(self.admin, "inbox", "inbox,badge")
        self.assertEqual(collapsed["badge"]["count"], 1)
        self.assertIn("Account approvals", collapsed["inbox"]["html"])
        self.assertNotIn("Requested ", collapsed["inbox"]["html"])
        opened = self.read(
            self.admin,
            "inbox",
            "inbox,badge",
            extra="&open=account-approvals",
            revisions={key: value["v"] for key, value in collapsed.items()},
        )
        self.assertEqual(set(opened), {"inbox"})
        self.assertIn("Requested ", opened["inbox"]["html"])
        self.approve(uid)
        self.assertEqual(self.read(self.admin, "tips", "badge")["badge"]["count"], 0)
        self.assertIn(
            "Recent alerts", self.read(self.admin, "alerts/history", "history")["history"]["html"]
        )

    def test_only_requested_work_and_release_before_slow_probes(self):
        with patch.object(live_views.pace, "report", side_effect=AssertionError):
            data = self.read(self.admin, "overview", "overview,badge")
        self.assertNotIn('class="ranking crew-ranking"', data["overview"]["html"])
        closed = self.read(self.admin, "overview", "pace")["pace"]
        self.assertNotIn("Daily billing cycle figures", closed["html"])
        detailed = self.read(self.admin, "overview", "pace,ranking", extra="&open=figures")
        self.assertIn("Daily billing cycle figures", detailed["pace"]["html"])
        self.assertIn("Crew usage ranking", detailed["ranking"]["html"])
        with patch.object(health, "inspect_system", side_effect=AssertionError):
            self.read(self.admin, "status", "logs,status_summary")
        original = health.inspect_system

        def probe(archives):
            # A second connection must be able to commit during system checks.
            with closing(sqlite3.connect(state.location(), timeout=0)) as writer:
                writer.execute("BEGIN EXCLUSIVE")
            return original(archives)

        with patch.object(health, "inspect_system", side_effect=probe) as check:
            self.get(self.admin, "/admin/status")
            report = self.read(self.admin, "status", "health,logs,updates")
            self.assertEqual(check.call_count, 2)
        self.assertIn("Appliance health", report["health"]["html"])
        self.assertIn("Software updates", report["updates"]["html"])

    def test_reused_reader_cannot_write_and_tracks_replaced_databases(self):
        with closing(PortalReaders()) as readers:
            with readers.snapshot() as db:
                self.assertTrue(db.in_transaction)
                with self.assertRaises(sqlite3.OperationalError):
                    db.execute("DELETE FROM audit")
            self.assertFalse(db.in_transaction)
            with readers.snapshot() as next_db:
                self.assertIs(db, next_db)
            path = state.location()
            copy = path.with_suffix(".new")
            with closing(sqlite3.connect(copy)) as other:
                other.execute("CREATE TABLE replacement (id)")
            copy.replace(path)
            with readers.snapshot() as replacement:
                self.assertIsNot(replacement, db)
                replacement.execute("SELECT * FROM replacement")
