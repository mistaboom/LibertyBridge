"""Conditional directory updates require an operator and skip unchanged data."""

import re
from unittest.mock import patch

from test_portal import PortalCase

from libertybridge import accounts, state, web


class DirectoryRefreshTests(PortalCase):
    path = "/admin/people?status=pending"
    live = "/live?section=people&parts=accounts"

    def revisions(self, page):
        return {
            "X-" + kind + "-Revision": re.search(f'data-{kind}-revision="([0-9a-f]+)"', page.text)[
                1
            ]
            for kind in ("directory", "balance")
        }

    def test_rendering_releases_only_read_only_snapshots(self):
        with patch.object(web, "page") as render:
            for write in (False, True):
                with state.database(write=write) as db:
                    if not write:
                        db.execute("PRAGMA query_only=ON")
                    db.execute("SELECT 1 FROM settings").fetchone()
                    render.side_effect = lambda *args, **kwargs: self.assertEqual(
                        db.in_transaction, write
                    )
                    web.portal_page(db, "admin", session={"operator": "operator"}, inbox_count=0)
            self.assertEqual(render.call_count, 2)

    def test_waiting_queue_polls_without_rendering_or_recalculating_usage(self):
        page = self.get(self.admin, self.path)
        self.assertIn('data-poll="10000"', page.text)
        self.assertIn("No requests waiting for review.", page.text)
        headers = self.revisions(page)
        del headers["X-balance-Revision"]
        with (
            patch.object(accounts, "cycle_usage", side_effect=AssertionError),
            patch.object(accounts, "directory_details", side_effect=AssertionError),
        ):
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
            user = accounts.insert_pending(
                db,
                state.config(db),
                {"username": "applicant", "first_name": "Sam", "last_name": "Example"},
                None,
            )
        unsigned = self.get(self.admin, self.path)
        self.assertIn("Signature needed", unsigned.text)
        with state.database(write=True) as db:
            accounts.accept(
                db,
                user,
                state.config(db)["terms"],
                {"agree": "yes", "version": "1", "method": "typed", "typed": user["full_name"]},
            )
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
            db.execute(
                "INSERT INTO usage VALUES(?,?,?,?,?)",
                (person, self.session(self.member)["device"], state.now(), 3, 4),
            )
        headers = self.revisions(self.get(self.admin, self.path))
        self.check_response(self.admin.get(self.path, headers=headers), 204)
        with state.database(write=True) as db:
            db.execute("UPDATE usage SET uploaded=30")
        with (
            patch.object(accounts, "cycle_usage", wraps=accounts.cycle_usage) as usage,
            patch.object(
                accounts, "signature_versions", wraps=accounts.signature_versions
            ) as signed,
        ):
            changed = self.check_response(self.admin.get(self.path, headers=headers), 200)
        usage.assert_called_once()
        signed.assert_called_once()
        self.assertIn('data-used="34"', changed.text)

    def test_live_changes_only_replace_the_directory_when_ready_for_a_new_roster(self):
        path = self.live + "&status=pending"
        headers = self.revisions(self.get(self.admin, self.path))
        headers["X-Live-Session"] = self.session(self.admin)["csrf"]
        del headers["X-balance-Revision"]
        uid = self.join(self.member)
        other = headers | {"X-Live-Session": self.session(self.member)["csrf"]}
        self.check_response(self.member.get(path, headers=other), 403)
        with patch.object(accounts, "cycle_usage", side_effect=AssertionError):
            self.check_response(
                self.admin.get(path, headers=headers | {"X-Directory-Busy": "1"}), 204
            )
        fresh = self.check_response(self.admin.get(path, headers=headers), 200).json()["accounts"]
        self.assertIn('id="directory-region"', fresh["html"])
        self.assertIn(f'data-id="{uid}"', fresh["html"])
        self.assertIn("1 account pending approval", fresh["html"])
        self.assertIn(headers["X-Live-Session"], fresh["html"])
        self.assertNotIn("data-add-account", fresh["html"])
        self.assertNotIn("<html", fresh["html"])

    def test_live_balances_update_open_editors_without_replacing_them(self):
        uid = self.join(self.member)
        person = self.approve(uid)
        headers = self.revisions(self.get(self.admin, "/admin/people"))
        headers.update(
            {"X-Live-Session": self.session(self.admin)["csrf"], "X-Directory-Busy": "1"}
        )
        device = self.session(self.member)["device"]
        # Preserve exact byte counts beyond JavaScript's safe integer range.
        amount = 2**53 + 1
        with state.database(write=True) as db:
            db.execute(
                "INSERT INTO usage VALUES(?,?,?,?,?)", (person, device, state.now(), 0, amount)
            )
        with patch.object(accounts, "directory_details", side_effect=AssertionError):

            def balances():
                data = self.check_response(self.admin.get(self.live, headers=headers), 200).json()[
                    "accounts"
                ]
                self.assertNotIn("html", data)
                headers["X-balance-Revision"] = data["revision"]
                return data

            self.assertEqual(
                balances()["balances"], {str(uid): [str(amount), state.volume(amount)]}
            )
            self.check_response(self.admin.get(self.live, headers=headers), 204)
            with state.database(write=True) as db:
                db.execute("DELETE FROM usage")
            reset = balances()
            self.assertEqual(reset["balances"], {})
            self.assertEqual(reset["zero"], state.volume(0))

    def test_overview_banner_matches_accounts_without_loading_directory_or_inbox(self):
        path = "/admin/review-banner?section=overview"
        self.get(self.member, path, "/")
        self.get(self.admin, "/admin/review-banner?section=people", 404)
        self.post(self.admin, path, 404)
        empty = self.get(self.admin, path).text
        self.assertIn(f'data-review-url="{path}"></div>', empty)
        uid = self.join(self.member)
        self.get(self.member, path, 403)
        with (
            patch("libertybridge.inbox.notices", side_effect=AssertionError),
            patch.object(accounts, "cycle_usage", side_effect=AssertionError),
        ):
            link = self.get(self.admin, path).text
        self.assertIn('href="/admin/people?status=pending"', link)
        self.assertIn("1 account pending approval", link)
        self.assertIn(link, self.get(self.admin, "/admin").text)
        accounts_page = self.get(self.admin, "/admin/people").text
        self.assertIn("1 account pending approval", accounts_page)
        self.assertNotIn("data-review-url=", accounts_page)
        self.approve(uid)
        self.assertEqual(self.get(self.admin, path).text, empty)
