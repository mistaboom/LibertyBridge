"""Inbox evidence uses existing measurements, identities and administrator checks."""

from datetime import timedelta
from unittest.mock import patch

from test_portal import PortalCase

from libertybridge import inbox, recent_usage, state, web
from libertybridge.billing import GB


class AlertDetailsTests(PortalCase):
    def setUp(self):
        super().setUp()
        self.uid = self.join(
            self.member, username="river", middle_name="Kai", typed="Morgan Kai Stone"
        )

    def section(self, title, count=1):
        page = self.get(self.admin, "/admin/inbox").text
        heading = f'<h2>{title} <span class="tag">{count}</span></h2>'
        self.assertEqual(page.count(heading), 1)
        return page.split(heading, 1)[1].split("</details>", 1)[0]

    def check_identity(self, section):
        self.assertIn("MORGAN KAI STONE", section)
        self.assertIn(f"river · #{self.uid}", section)
        self.assertIn(f'/admin/people?account={self.uid}#user-{self.uid}">View account', section)

    def test_requests_show_the_oldest_applicant_and_link_to_the_complete_queue(self):
        self.join(self.browser(), username="second", last_name="Field", typed="Morgan Field")
        with patch.object(inbox, "REQUEST_PREVIEW", 1):
            preview = self.section("Account approvals", 2)
        self.check_identity(preview)
        self.assertIn("Requested ", preview)
        self.assertIn("Showing the oldest 1.", preview)
        self.assertNotIn("MORGAN FIELD", preview)
        self.assertIn("/admin/people?status=pending", preview)
        self.assertIn("MORGAN FIELD", self.section("Account approvals", 2))

    def test_rapid_warning_reports_only_the_current_window_after_an_upgrade(self):
        person = self.approve(self.uid)
        with state.database(write=True) as db:
            cfg = state.config(db)
            for minutes, pair in ((60, (9 * GB, 0)), (59, (GB, 0)), (3, (0, 2 * GB))):
                recorded = cfg["as_of"] - timedelta(minutes=minutes)
                recent_usage.record(db, dict(cfg, as_of=recorded), {person: pair})
            db.execute("UPDATE accounts SET quota_mode='unlimited' WHERE id=?", (self.uid,))
            db.execute("PRAGMA user_version=19")
        state.init()
        rapid = self.section("Rapid use")
        self.check_identity(rapid)
        self.assertIn("3.00 GB used", rapid)
        self.assertIn("1.00 GB uploaded · 2.00 GB downloaded", rapid)
        self.assertIn("2.00 GB threshold", rapid)
        self.assertIn("last 60 minutes", rapid)
        self.assertIn("Last recorded " + web.date(recorded.isoformat(), cfg["plan"].zone), rapid)
        self.assertIn('href="/admin/alerts/usage#rapid-use"', rapid)
        self.assertNotIn("remaining", rapid)
        self.get(self.member, "/admin/inbox", 403)
        self.assertNotIn("Rapid use", self.get(self.member, "/dashboard").text)

    def test_allowance_warning_changes_from_remaining_to_reached_to_over(self):
        person = self.approve(self.uid)
        device = self.session(self.member)["device"]
        with state.database(write=True) as db:
            db.execute(
                "UPDATE accounts SET quota_mode='custom',custom_bytes=? WHERE id=?",
                (10 * GB, self.uid),
            )
            db.execute(
                "INSERT INTO usage VALUES(?,?,?,?,?)", (person, device, state.now(), 3 * GB, 5 * GB)
            )
        near = self.section("Near limit")
        self.check_identity(near)
        self.assertIn('href="/admin/alerts/usage#allowance"', near)
        for text in ("80% used", "2.00 GB remaining", "Next reset", "10.00 GB allowed"):
            self.assertIn(text, near)
        with state.database(write=True) as db:
            db.execute("UPDATE usage SET downloaded=?", (7 * GB,))
        reached = self.section("Allowance reached")
        self.check_identity(reached)
        self.assertIn("Allowance reached", reached)
        with state.database(write=True) as db:
            db.execute("UPDATE usage SET downloaded=?", (8 * GB,))
        over = self.section("Allowance reached")
        self.check_identity(over)
        self.assertIn("1.00 GB over allowance", over)
        self.assertIn("110% used", over)
        with state.database(write=True) as db:
            db.execute("UPDATE accounts SET custom_bytes=0 WHERE id=?", (self.uid,))
        zero = self.section("Allowance reached")
        self.assertNotIn("% used", zero)
        self.assertIn("11.00 GB over allowance", zero)

    def test_conflict_reports_both_observation_times_and_unhealthy_workers(self):
        with state.database(write=True) as db:
            cfg = state.config(db)
            first = cfg["as_of"] - timedelta(minutes=4)
            event = {("addresses", 4, "00:00:5e:00:53:cd")}
            with patch.object(state, "now", return_value=first.isoformat()):
                inbox._record(db, event)
            inbox._record(db, event)
            db.execute("UPDATE traffic_state SET capture=unixepoch(),controller=0")
        conflict = self.section("Device conflicts")
        self.assertIn("First seen " + web.date(first.isoformat(), cfg["plan"].zone), conflict)
        self.assertIn("Last seen " + web.date(state.now(), cfg["plan"].zone), conflict)
        self.assertIn("2 observations", conflict)
        self.assertIn("VLAN 4", conflict)
        issue = self.section("Check internet controls")
        self.assertIn("Controller · No valid heartbeat", issue)
        self.assertIn("Meter · ", issue)
