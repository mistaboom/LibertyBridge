"""Conditional directory updates require an operator and skip unchanged data."""

import re
from unittest.mock import patch

from test_portal import PortalCase

from libertybridge import accounts, state


class DirectoryRefreshTests(PortalCase):
    path = "/admin/people?status=pending"

    def revisions(self, page):
        return {
            "X-" + kind + "-Revision": re.search(
                f'data-{kind}-revision="([0-9a-f]+)"', page.text
            )[1]
            for kind in ("directory", "balance")
        }

    def test_waiting_queue_polls_without_rendering_or_recalculating_usage(self):
        page = self.get(self.admin, self.path)
        self.assertIn('data-poll="10000"', page.text)
        self.assertIn("No requests waiting for review.", page.text)
        headers = self.revisions(page)
        del headers["X-balance-Revision"]
        with patch.object(accounts, "cycle_usage", side_effect=AssertionError), \
                patch.object(accounts, "directory_details", side_effect=AssertionError):
            unchanged = self.admin.get(self.path, headers=headers)
            self.assertEqual(unchanged.status_code, 204)
            self.assertFalse(unchanged.content)
        self.check_response(self.member.get(self.path, headers=headers), "/")
        uid = self.join(self.member)
        self.check_response(self.member.get(self.path, headers=headers), 403)
        applicant = self.check_response(self.admin.get(self.path, headers=headers), 200)
        self.assertIn(f'data-id="{uid}"', applicant.text)
        self.assertIn("1 account pending approval", applicant.text)
        headers = self.revisions(applicant)
        self.approve(uid)
        cleared = self.check_response(self.admin.get(self.path, headers=headers), 200)
        self.assertIn("No requests waiting for review.", cleared.text)
        self.assertIn('data-status="active"', cleared.text)

    def test_signature_and_quota_changes_invalidate_revision(self):
        with state.database(write=True) as db:
            user = accounts.insert_pending(db, state.config(db), {
                "username": "applicant", "first_name": "Sam", "last_name": "Example"
            }, None)
        unsigned = self.get(self.admin, self.path)
        self.assertIn("Signature needed", unsigned.text)
        with state.database(write=True) as db:
            accounts.accept(db, user, state.config(db)["terms"], {
                "agree": "yes", "version": "1", "method": "typed", "typed": user["full_name"]
            })
        signed = self.admin.get(self.path, headers=self.revisions(unsigned))
        self.assertEqual(signed.status_code, 200)
        self.assertIn("Approve</button>", signed.text)
        self.approve(user["id"])
        before = self.get(self.admin, self.path)
        with state.database(write=True) as db:
            db.execute("UPDATE accounts SET quota_mode='unlimited' WHERE id=?", (user["id"],))
        changed = self.admin.get(self.path, headers=self.revisions(before))
        self.assertEqual(changed.status_code, 200)
        self.assertIn('data-quota="unlimited"', changed.text)

    def test_optional_balance_check_notices_updates_to_existing_usage_rows(self):
        uid = self.join(self.member)
        person = self.approve(uid)
        with state.database(write=True) as db:
            db.execute("INSERT INTO usage VALUES(?,?,?,?,?)",
                       (person, self.session(self.member)["device"], state.now(), 3, 4))
        headers = self.revisions(self.get(self.admin, self.path))
        self.check_response(self.admin.get(self.path, headers=headers), 204)
        with state.database(write=True) as db:
            db.execute("UPDATE usage SET uploaded=30")
        changed = self.check_response(self.admin.get(self.path, headers=headers), 200)
        self.assertIn('data-used="34"', changed.text)
