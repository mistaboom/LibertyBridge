"""A request alerts the crew administrator but never authorizes a password change."""

import re
import sqlite3
from collections import deque
from contextlib import closing
from unittest.mock import patch

from test_portal import PASSWORD, REVIEWED, PortalCase

from libertybridge import account_editor, cli, state, web


class ResetRequestTests(PortalCase):
    destination = "/setup?requested=1"

    def setUp(self):
        super().setUp()
        self.enterContext(patch.object(web, "recovery_requests", deque()))
        self.uid = self.join(self.member)
        self.guest = self.browser("/setup")

    def request(self, username="morgan", expected=None, **fields):
        return self.post(
            self.guest,
            "/setup",
            expected or self.destination,
            action="request",
            username=username,
            **fields,
        )

    def pending(self):
        return self.row("SELECT * FROM password_requests")

    def review_fields(self):
        page = self.get(self.admin, "/admin/inbox").text
        token = re.search(r'name="request_token" value="([0-9a-f]+)"', page)[1]
        return {"id": str(self.uid), "request_token": token, "action": "recover-request"}

    def test_guest_request_preserves_access_and_keeps_replies_indistinguishable(self):
        self.approve(self.uid)
        session = self.session(self.member)
        password = self.row("SELECT password_hash FROM accounts WHERE id=?", self.uid)
        self.assertIn("Request a password reset", self.get(self.guest, "/setup").text)
        self.request(csrf="invalid", expected=403)
        self.request("missing")
        self.request(self.admin_login["username"])
        self.assertIsNone(self.pending())
        response = self.get(self.guest, self.destination)
        self.assertIn("Bring your ID", response.text)
        self.request("  MORGAN  ")
        first = self.pending()
        self.request()
        self.assertEqual(self.pending(), first)
        self.assertEqual(first["account"], self.uid)
        self.assertEqual(self.row("SELECT count(*) FROM password_requests")[0], 1)
        self.assertEqual(response.text, self.get(self.guest, self.destination).text)
        self.assertEqual(self.session(self.member), session)
        self.assertEqual(
            self.row("SELECT password_hash FROM accounts WHERE id=?", self.uid), password
        )
        self.assertIsNone(self.row("SELECT * FROM password_setup"))
        inbox = self.get(self.admin, "/admin/inbox").text
        for item in (
            'Password reset requests <span class="tag">1</span>',
            "MORGAN STONE",
            "Issue one-time setup code",
            "Dismiss request",
        ):
            self.assertIn(item, inbox)

    def test_inbox_checks_identity_and_csrf_before_issuing_a_code(self):
        self.request()
        fields = self.review_fields()
        self.post(self.member, "/admin/setup", 403, verified="yes", **fields)
        self.post(self.admin, "/admin/setup", 403, csrf="invalid", verified="yes", **fields)
        retry = self.post(self.admin, "/admin/setup", 400, **fields)
        self.assertIn('id="review-error"', retry.text)
        self.assertRegex(retry.text, r'<details[^>]+id="password-resets"[^>]* open>')
        self.assertIn("<details open><summary>Help with password setup", retry.text)
        self.assertIsNone(self.row("SELECT * FROM password_setup"))
        receipt = self.post(self.admin, "/admin/setup", 200, **fields, verified="yes").text
        self.assertIn('href="/admin/inbox">Return to inbox', receipt)
        code = re.search('id="setup-code" class="box">([^<]+)', receipt)[1]
        self.assertIsNone(self.pending())
        inbox = self.get(self.admin, "/admin/inbox").text
        self.assertNotIn('id="password-resets"', inbox)
        self.assertNotIn(code, inbox)
        self.post(self.admin, "/admin/setup", 409, **fields, verified="yes")
        self.post(
            self.guest,
            "/setup",
            "/dashboard",
            username="morgan",
            code=code,
            password=PASSWORD,
            confirm=PASSWORD,
        )
        self.assertEqual(self.session(self.guest)["account"], self.uid)
        self.assertIsNone(self.session(self.member))

    def test_discard_and_later_request_invalidate_stale_approvals(self):
        self.request()
        fields = self.review_fields()
        self.post(
            self.admin,
            "/admin/setup",
            "/admin/inbox?saved=1",
            **(fields | {"action": "dismiss-request"}),
        )
        self.assertIsNone(self.pending())
        self.assertIsNone(self.row("SELECT * FROM password_setup"))
        self.request()
        self.post(self.admin, "/admin/setup", 409, verified="yes", **fields)
        self.assertIsNotNone(self.pending())
        fields = self.review_fields()
        with state.database(write=True) as db:
            db.execute("UPDATE accounts SET full_name='Morgan S Stone' WHERE id=?", (self.uid,))
        self.post(self.admin, "/admin/setup", 409, verified="yes", **fields)
        self.assertIsNone(self.row("SELECT * FROM password_setup"))
        fields = self.review_fields()
        response = self.admin.post(
            "/admin/setup",
            headers={"accept": "application/json"},
            data=dict(fields, csrf=self.session(self.admin)["csrf"], verified="yes"),
        )
        self.assertEqual(response.status_code, 200)
        self.assertIn('id="setup-code"', response.json()["receipt"])
        self.assertEqual(response.json()["location"], "/admin/inbox")
        self.assertIsNone(self.pending())

    def test_accounts_recovery_and_setup_redemption_both_clear_requests(self):
        self.request()
        receipt = self.post(
            self.admin, "/admin/setup", 200, id=self.uid, action="recover", verified="yes"
        ).text
        self.assertIn("Return to accounts", receipt)
        self.assertIsNone(self.pending())
        code = re.search('id="setup-code" class="box">([^<]+)', receipt)[1]
        self.request()
        self.post(
            self.guest,
            "/setup",
            "/dashboard",
            username="morgan",
            code=code,
            password=PASSWORD,
            confirm=PASSWORD,
        )
        self.assertIsNone(self.pending())

    def test_suspension_and_deletion_drop_requests(self):
        self.approve(self.uid)
        self.request()
        self.post(self.admin, "/admin/review", REVIEWED, id=self.uid, action="suspend")
        self.assertIsNone(self.pending())
        self.request()
        self.assertIsNone(self.pending())
        self.post(self.admin, "/admin/review", REVIEWED, id=self.uid, action="restore")
        self.request()
        self.assertIsNotNone(self.pending())
        self.post(
            self.admin,
            "/admin/review",
            REVIEWED,
            id=self.uid,
            action="delete",
            previous="active",
            confirm="morgan",
            password=PASSWORD,
            removal="erase-agreements",
        )
        self.assertIsNone(self.pending())

    def test_promotion_clears_request_and_excludes_administrator_from_recovery(self):
        self.approve(self.uid)
        self.request()
        fields = self.review_fields()
        account = self.row("SELECT * FROM accounts WHERE id=?", self.uid)
        self.post(
            self.admin,
            "/admin/review",
            REVIEWED,
            id=self.uid,
            action="edit",
            first_name=account["first_name"],
            last_name=account["last_name"],
            administrator="yes",
            mode="standard",
            current_password=PASSWORD,
            revision=account_editor.revision(account),
        )
        self.assertIsNone(self.pending())
        self.request()
        self.assertIsNone(self.pending())
        self.post(self.admin, "/admin/setup", 409, verified="yes", **fields)
        self.assertIsNone(self.row("SELECT * FROM password_setup"))

    def test_bounded_requests_do_not_hold_signin_slots(self):
        invalid = self.request("ab", 400)
        self.assertIn('id="request-error"', invalid.text)
        self.assertIn('value="ab"', invalid.text)
        for _ in range(34):
            self.request()
        self.request("missing", 429)
        self.request(expected=429)
        self.assertEqual(self.row("SELECT count(*) FROM password_requests")[0], 1)
        self.assertFalse(web.attempts)

    def test_upgrade_backup_and_closure(self):
        with state.database(write=True) as db:
            db.execute("DROP TRIGGER close_password_request")
            db.execute("DROP TABLE password_requests")
            db.execute("PRAGMA user_version=17")
        state.init()
        self.request()
        state.init()
        with closing(sqlite3.connect(cli.backup())) as db:
            self.assertIsNone(db.execute("SELECT * FROM password_requests").fetchone())
        self.assertIsNotNone(self.pending())
        self.post(
            self.admin,
            "/admin/settings",
            "/admin/patrol?saved=1",
            action="retire",
            confirm="END PATROL",
            current="1",
        )
        self.assertIsNone(self.pending())
