"""Exercise shared policy alerts with two independent administrators."""

import json
import re
from datetime import timedelta
from unittest.mock import patch

from test_portal import PASSWORD, PortalCase

from libertybridge import (
    admin_pages,
    admins,
    inbox,
    policy_events,
    recent_usage,
    state,
    traffic,
    usage_events,
    web,
)
from libertybridge.billing import GB

INBOX = "/admin/inbox"
REVIEW = INBOX + "/review"
HISTORY = "/admin/alerts/history"
CLIENT = (3, "00:00:5e:00:53:01", "192.0.2.3")


class PolicyInboxTests(PortalCase):
    def setUp(self):
        super().setUp()
        self.uid = self.join(self.member)
        self.approve(self.uid)
        with state.database(write=True) as db:
            db.execute("INSERT INTO policy VALUES(1,'network','192.0.2.0/24','Lab')")
            endpoint = CLIENT[2], 1234
            traffic.queue_peer(db, self.session(self.member)["device"], endpoint)
            traffic.match_peers(db, {endpoint: CLIENT[:2]}, *traffic.policy(db))

    def activity(self, category, *, assigned=True, site=None, minutes_ago=0):
        site = site or category + ".test"
        with state.database(write=True) as db:
            cfg = state.config(db)
            cfg["as_of"] -= timedelta(minutes=minutes_ago)
            owners = traffic.bindings(db, cfg, *traffic.policy(db)) if assigned else {}
            event = (CLIENT, category, "tls", site, 81920)
            policy_events.record(
                db, cfg, [event], owners, policy_match=lambda name: (category, site)
            )

    def review_form(self, page):
        fields = page.split('name="kind" value="policy">', 1)[1].split("</form>", 1)[0]
        return dict(re.findall(r'name="(id|token|confirm)" value="([^"]+)"', fields), kind="policy")

    def test_combined_history_uses_one_limit_and_orders_by_observation(self):
        device = self.session(self.member)["device"]
        self.activity("adult", minutes_ago=4)
        with state.database(write=True) as db:
            cfg = state.config(db)
            person = db.execute("SELECT person FROM accounts WHERE id=?", (self.uid,)).fetchone()[0]
            early = dict(cfg, as_of=cfg["as_of"] - timedelta(minutes=5))
            db.execute(
                "INSERT INTO usage VALUES(?,?,?,?,?)",
                (person, device, early["as_of"].isoformat(), 0, 23 * GB),
            )
            usage_events.observe(db, early)
            later = dict(cfg, as_of=cfg["as_of"] - timedelta(minutes=2))
            recent_usage.record(db, later, {person: (GB, 2 * GB)})
            usage_events.observe(db, later)
            db.execute("UPDATE usage SET downloaded=?", (27 * GB,))
            usage_events.observe(db, dict(cfg, as_of=cfg["as_of"] - timedelta(minutes=1)))
        self.activity("gambling")
        with state.database() as db:
            self.assertEqual(
                [item["kind"] for item in admin_pages.alert_history(db, state.config(db), None, 3)],
                ["domain", "over", "rapid"],
            )
        self.get(self.member, HISTORY, 403)
        with patch("libertybridge.policy_index.Rule", side_effect=AssertionError):
            history = self.get(self.admin, HISTORY).text
        self.assertLess(history.index("gambling.test"), history.index("3.00 GB used"))
        self.assertLess(history.index("3.00 GB used"), history.index("adult.test"))
        self.assertIn('data-kind="near" data-status="inactive"', history)
        self.assertIn('data-kind="over" data-status="pending"', history)
        self.assertIn("80% threshold", history)
        self.assertNotIn('action="/admin/inbox/review"', history)
        self.assertNotIn("gambling.test", self.get(self.admin, "/admin/alerts").text)

    def test_custom_matches_share_one_alert_with_two_step_review_and_optional_note(self):
        category = json.dumps(
            [
                dict(name="Bets & games", lists=["Sports list", "Manual domains"], total=3),
                dict(name="Gaming", lists=["Curated"], total=1),
            ]
        )
        self.activity(category, site="example.test")
        page = self.get(self.admin, INBOX).text
        self.assertEqual(page.count('name="kind" value="policy"'), 1)
        self.assertIn("Bets &amp; games", page)
        self.assertIn("2 of 3 lists matched · Sports list, Manual domains", page)
        self.assertIn("Gaming", page)
        self.assertIn("1 of 1 list matched · Curated", page)
        self.assertIn(
            f'/admin/people?account={self.uid}#user-{self.uid}"><b>MORGAN STONE</b></a>', page
        )
        self.assertIn(">Review</summary>", page)
        self.assertIn(">Cancel</a>", page)
        self.assertIn(">Mark reviewed for all admins</button>", page)
        self.assertIn('maxlength="500"', page)
        form = self.review_form(page)
        self.assertEqual(form.pop("confirm"), "yes")
        retry = self.post(self.admin, REVIEW, 400, **form, note="A <draft> note").text
        self.assertIn('id="review-error"', retry)
        self.assertRegex(retry, r'<details[^>]+id="policy-reviews"[^>]* open>')
        self.assertIn("A &lt;draft&gt; note</textarea>", retry)
        self.assertRegex(retry, r"<details[^>]* open>\s*<summary[^>]*>Review</summary>")
        form["confirm"] = "yes"
        retry = self.post(self.admin, REVIEW, 400, **form, note="x" * 501).text
        self.assertIn("up to 500 characters", retry)
        self.assertIn("x" * 501 + "</textarea>", retry)
        self.assertIn("example.test", self.get(self.admin, INBOX).text)
        note = "A <private> note"
        self.post(self.admin, REVIEW, INBOX + "?saved=1", **form, note=note)
        self.assertNotIn("example.test", self.get(self.admin, INBOX).text)
        history = self.get(self.admin, HISTORY).text
        self.assertIn("Reviewed by operator-test", history)
        self.assertIn("A &lt;private&gt; note", history)
        self.assertIn("Sports list", history)
        self.assertNotIn(note, history)
        self.assertNotIn("private&gt; note", self.get(self.member, "/dashboard").text)
        self.activity(category, site="example.test")
        reopened = self.get(self.admin, INBOX).text
        self.assertIn("New activity since review", reopened)
        self.assertIn("A &lt;private&gt; note", reopened)
        self.post(self.admin, REVIEW, INBOX + "?saved=1", **self.review_form(reopened))
        history = self.get(self.admin, HISTORY).text
        self.assertEqual(history.count("Reviewed by operator-test"), 2)
        self.assertIn("A &lt;private&gt; note", history)

    def test_shared_review_preserves_history_and_reopens_on_fresh_activity(self):
        with state.database(write=True) as db:
            admins.manage(
                db,
                self.admin_login["username"],
                dict(
                    action="create",
                    username="reviewer",
                    first_name="Riley",
                    last_name="Example",
                    password=PASSWORD,
                    confirm=PASSWORD,
                    current_password=PASSWORD,
                ),
            )
        other = self.browser()
        self.post(other, "/login", "/dashboard", username="reviewer", password=PASSWORD)
        self.activity("adult")
        self.activity("adult")
        page = self.get(self.admin, INBOX).text
        self.assertIn('Domain alerts <span class="tag">1</span>', page)
        self.assertEqual(page.count('name="kind" value="policy"'), 1)
        self.assertIn("adult.test", page)
        self.assertIn("MORGAN STONE", page)
        self.assertIn(f"/admin/people?account={self.uid}#user-{self.uid}", page)
        self.assertIn(HISTORY, page)
        self.assertIn("View alert history", page)
        self.assertNotIn(CLIENT[1], page)
        self.assertNotIn("adult.test", self.get(self.admin, "/admin").text)
        self.assertNotIn("adult.test", self.get(self.member, "/dashboard").text)
        form = self.review_form(page)
        self.post(self.member, REVIEW, 403, **form)
        self.post(self.admin, REVIEW, 403, csrf="invalid", **form)
        self.assertIn("adult.test", self.get(other, INBOX).text)
        self.post(other, REVIEW, INBOX + "?saved=1", **form)
        self.assertNotIn("adult.test", self.get(self.admin, INBOX).text)
        self.assertIn('id="review-error"', self.post(self.admin, REVIEW, 409, **form).text)
        result = self.admin.post(
            REVIEW,
            headers={"Accept": "application/json"},
            data=dict(form, csrf=self.session(self.admin)["csrf"]),
        )
        self.assertEqual(result.status_code, 409)
        self.assertIn("already reviewed", result.json()["message"])
        history = self.get(self.admin, HISTORY).text
        self.assertIn('id="alert-history"', history)
        self.assertIn("Alert history", history)
        self.assertIn("adult.test", history)
        self.assertNotIn('name="kind" value="policy"', history)
        self.activity("adult")
        self.assertIn('id="policy-reviews"', self.get(other, INBOX).text)

    def test_alerts_link_and_bounded_batch_for_unassigned_downloads(self):
        self.assertIn("alerts", web.ADMIN_GROUPS["Alerts"])
        self.assertNotIn("alerts", web.ADMIN_GROUPS["Settings"])
        self.activity("adult")
        self.activity("gambling", assigned=False)
        with patch.object(inbox, "POLICY_BATCH", 1):
            page = self.get(self.admin, INBOX).text
            self.assertIn('Domain alerts <span class="tag">2</span>', page)
            self.assertIn('aria-label="2 pending alerts"', page)
            self.assertIn("gambling.test", page)
            self.assertIn(CLIENT[2], page)
            self.assertIn("Unassigned", page)
            self.assertNotIn("adult.test", page)
            self.post(self.admin, REVIEW, INBOX + "?saved=1", **self.review_form(page))
            updated = self.get(self.admin, INBOX).text
            self.assertIn('Domain alerts <span class="tag">1</span>', updated)
            self.assertIn("adult.test", updated)
            self.assertNotIn("gambling.test", updated)

    def test_banner_counts_pending_groups_and_returns_after_activity(self):
        path = "/admin/review-banner?section=alerts"
        self.get(self.member, path, 403)
        empty = self.get(self.admin, path).text
        self.assertIn(f'data-review-url="{path}"></div>', empty)
        self.assertIn(empty, self.get(self.admin, "/admin/alerts").text)
        self.activity("adult")
        with (
            patch.object(inbox, "notices", side_effect=AssertionError),
            patch.object(policy_events, "recent", side_effect=AssertionError),
        ):
            link = self.get(self.admin, path).text
        self.assertIn('href="/admin/inbox#policy-reviews"', link)
        self.assertIn("1 policy alert", link)
        self.assertNotIn("adult.test", link)
        page = self.get(self.admin, "/admin/alerts").text
        self.assertIn(link, page)
        self.assertLess(page.index('id="review-banner"'), page.index('id="policy-directory"'))
        review = self.get(self.admin, INBOX).text
        self.assertIn('id="policy-reviews"', review)
        self.post(self.admin, REVIEW, INBOX + "?saved=1", **self.review_form(review))
        self.assertEqual(self.get(self.admin, path).text, empty)
        history = self.get(self.admin, HISTORY).text
        self.assertIn("adult.test", history)
        self.assertIn(empty, self.get(self.admin, "/admin/alerts").text)
        self.activity("adult")
        self.assertEqual(self.get(self.admin, path).text, link)
        self.activity("gambling")
        self.assertIn("2 policy alerts", self.get(self.admin, path).text)
        with patch.object(inbox, "POLICY_BATCH", 1):
            self.assertIn("1+ policy alerts", self.get(self.admin, path).text)
        with state.database(write=True) as db:
            db.execute("UPDATE policy_events SET first='2025-11-15T12:00:00+00:00'")
        self.assertEqual(self.get(self.admin, path).text, empty)
