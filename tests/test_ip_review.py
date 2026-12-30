"""IP and DNS review, retry and discard through isolated portal sessions."""

import os
from html import unescape
from unittest.mock import patch

from test_portal import PASSWORD, PortalCase

from libertybridge import appliance
from libertybridge.ipconfig import IPConfig


class NetworkReviewTests(PortalCase):
    def setUp(self):
        super().setUp()
        self.enterContext(patch.dict(os.environ, LB_ENABLE_NETWORK="1"))
        self.host = appliance.Host("test0", IPConfig(), "a" * 64)
        self.inspect = self.enterContext(
            patch.object(appliance, "inspect_host", return_value=self.host)
        )
        self.apply = self.enterContext(patch.object(appliance, "apply_saved"))
        self.fields = dict(action="ipconfig", mode="static", address="192.0.2.10", prefix="24")

    def pending(self):
        return self.row("SELECT ipconfig FROM settings")[0]

    def save(self, **changes):
        self.post(
            self.admin, "/admin/settings", "/admin/network?saved=1", **(self.fields | changes)
        )
        return self.pending()

    def test_review_edit_and_discard_never_apply_or_replace_a_newer_change(self):
        page = self.get(self.admin, "/admin/network").text
        self.assertIn("Installed settings · test0", page)
        self.assertIn("Review changes", page)
        self.assertNotIn("/admin/apply-network", page)
        first = self.save(previous="")
        page = self.get(self.admin, "/admin/network").text
        self.assertIn("Pending changes", page)
        self.assertIn("192.0.2.10/24", page)
        self.assertIn("Apply IP and DNS", page)
        self.assertIn("Discard changes", page)
        self.assertNotIn('name="dns1"', page)
        edit = self.get(self.admin, "/admin/network?edit_ip=1").text
        self.assertIn('name="dns1"', edit)
        self.assertIn(f'name="previous" value="{first}"', unescape(edit))
        self.assertNotIn("/admin/apply-network", edit)
        latest = self.save(previous=first, address="192.0.2.20")
        stale = self.post(self.admin, "/admin/settings", 409, previous=first, **self.fields)
        self.assertIn("Reload IP and DNS", stale.text)
        self.assertIn('value="192.0.2.10"', stale.text)
        self.assertNotIn("/admin/apply-network", stale.text)
        url = "/admin/discard-network"
        self.post(self.member, url, "/", draft=latest)
        self.post(self.admin, url, 403, draft=latest, csrf="")
        self.post(self.admin, url, 409, draft=first)
        self.assertEqual(self.pending(), latest)
        self.post(self.admin, url, "/admin/network?discarded=1#network-draft", draft=latest)
        self.assertIsNone(self.pending())
        self.post(self.admin, url, 409, draft=latest)
        self.assertEqual(
            self.row("SELECT count(*) FROM audit WHERE event LIKE 'Discarded pending%'")[0], 1
        )
        self.apply.assert_not_called()

    def test_helper_error_keeps_pending_review_in_html_and_json(self):
        draft = self.save()
        message = "Network files changed. Review the current settings again."
        self.apply.side_effect = ValueError(message)
        url = "/admin/apply-network"
        form = dict(
            draft=draft, revision=self.host.revision, confirm="yes", current_password=PASSWORD
        )
        page = self.post(self.admin, url, 409, **form).text
        self.assertIn('id="apply-error" role="alert"', page)
        self.assertIn(message, page)
        self.assertIn("192.0.2.10/24", page)
        self.assertNotIn(PASSWORD, page)
        response = self.admin.post(
            url,
            data=dict(form, csrf=self.session(self.admin)["csrf"]),
            headers={"Accept": "application/json"},
        )
        self.assertEqual(response.status_code, 409)
        self.assertEqual(response.json(), {"message": message})
        self.assertEqual(self.pending(), draft)

    def test_unsupported_host_explains_copy_only_and_allows_discard(self):
        self.inspect.side_effect = ValueError("Network files are unavailable or busy.")
        page = self.get(self.admin, "/admin/network").text
        self.assertIn("Network files are unavailable or busy.", page)
        self.assertIn("Save for copying", page)
        draft = self.save()
        with patch.dict(os.environ, LB_ENABLE_NETWORK="0"):
            page = self.get(self.admin, "/admin/network").text
            self.assertIn("Copy only", page)
            self.assertIn("Copy saved settings", page)
            self.assertNotIn("/admin/apply-network", page)
            self.post(self.admin, "/admin/apply-network", 403, draft=draft)
            self.post(
                self.admin,
                "/admin/discard-network",
                "/admin/network?discarded=1#network-draft",
                draft=draft,
            )
        self.assertIsNone(self.pending())
        self.apply.assert_not_called()
