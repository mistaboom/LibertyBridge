"""Exercise shared policy alerts with two independent administrators."""

import re
from unittest.mock import patch

from test_portal import PASSWORD, PortalCase

from libertybridge import admins, inbox, policy_events, state, traffic, web

INBOX = "/admin/inbox"
REVIEW = INBOX + "/review"
HISTORY = "/admin/alerts?history=1"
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

    def activity(self, category, *, assigned=True):
        site = category + ".test"
        with state.database(write=True) as db:
            cfg = state.config(db)
            owners = traffic.bindings(db, cfg, *traffic.policy(db)) if assigned else {}
            event = (CLIENT, category, "tls", site, 81920)
            policy_events.record(db, cfg, [event], owners, policy_match=lambda name: (category, site))

    def review_form(self, page):
        fields = page.split('name="kind" value="policy">', 1)[1].split("</form>", 1)[0]
        return dict(re.findall(r'name="(id|token)" value="([^"]+)"', fields), kind="policy")

    def test_shared_review_preserves_history_and_reopens_on_fresh_activity(self):
        with state.database(write=True) as db:
            admins.manage(db, self.admin_login["username"], dict(
                action="create", username="reviewer", first_name="Riley", last_name="Example",
                password=PASSWORD, confirm=PASSWORD, current_password=PASSWORD,
            ))
        other = self.browser()
        self.post(other, "/login", "/dashboard", username="reviewer", password=PASSWORD)
        self.activity("adult")
        self.activity("adult")
        page = self.get(self.admin, INBOX).text
        self.assertIn("1 policy alert", page)
        self.assertEqual(page.count('name="kind" value="policy"'), 1)
        self.assertIn("adult.test", page)
        self.assertIn("MORGAN STONE", page)
        self.assertIn(f'/admin/people?account={self.uid}#user-{self.uid}', page)
        self.assertIn(HISTORY + "#policy-history", page)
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
        result = self.admin.post(REVIEW, headers={"Accept": "application/json"},
                                 data=dict(form, csrf=self.session(self.admin)["csrf"]))
        self.assertEqual(result.status_code, 409)
        self.assertIn("already reviewed", result.json()["message"])
        history = self.get(self.admin, HISTORY).text
        self.assertIn('id="policy-history" open', history)
        self.assertIn("adult.test", history)
        self.assertNotIn('name="kind" value="policy"', history)
        self.activity("adult")
        self.assertIn("1 policy alert", self.get(other, INBOX).text)

    def test_settings_link_and_bounded_batch_for_unassigned_downloads(self):
        self.assertIn("alerts", web.ADMIN_GROUPS["Settings"])
        self.assertNotIn("alerts", web.ADMIN_GROUPS["Activity"])
        self.activity("adult")
        self.activity("gambling", assigned=False)
        with patch.object(inbox, "POLICY_BATCH", 1):
            page = self.get(self.admin, INBOX).text
            self.assertIn("1+ policy alerts", page)
            self.assertIn("gambling.test", page)
            self.assertIn(CLIENT[2], page)
            self.assertIn("Unassigned", page)
            self.assertNotIn("adult.test", page)
            self.post(self.admin, REVIEW, INBOX + "?saved=1", **self.review_form(page))
            updated = self.get(self.admin, INBOX).text
            self.assertIn("1 policy alert", updated)
            self.assertIn("adult.test", updated)
            self.assertNotIn("gambling.test", updated)
