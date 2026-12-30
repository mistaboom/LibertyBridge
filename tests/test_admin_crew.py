"""An administrator's personal usage belongs to an ordinary patrol account."""

import os
import secrets
import unittest
from tempfile import TemporaryDirectory
from unittest.mock import patch

from libertybridge import accounts, admins, identity, state


def profile(username):
    password = secrets.token_urlsafe(24)
    return dict(
        first_name="Robin",
        middle_name="Alex",
        last_name="Example",
        username=username,
        password=password,
        confirm=password,
    )


class AdminCrewTests(unittest.TestCase):
    def setUp(self):
        tmp = self.enterContext(TemporaryDirectory())
        self.enterContext(patch.dict(os.environ, LIBERTYBRIDGE_DATA=tmp))
        state.init()
        self.db = self.enterContext(state.database(write=True))
        self.cfg = state.config(self.db)
        self.form = profile("operator")
        self.operator = admins.bootstrap(self.db, self.form)

    def login(self, **fields):
        return admins.crew_login(self.db, self.cfg, self.form | fields)

    def manage(self, action, **fields):
        admins.manage(
            self.db,
            self.operator,
            dict(action=action, current_password=self.form["password"], **fields),
        )

    def sessions(self, user):
        uid = user["id"]
        device = accounts.bind_browser(self.db, uid, secrets.token_hex(), "Laptop")
        self.db.executemany(
            "INSERT INTO sessions VALUES(?,?,?,?,?,?)",
            [
                (secrets.token_hex(), secrets.token_hex(), uid, device, None, 3000000000),
                (
                    secrets.token_hex(),
                    secrets.token_hex(),
                    None,
                    None,
                    user["username"],
                    3000000000,
                ),
            ],
        )
        return device

    def test_crew_login_uses_admin_identity_without_signing_or_storing_credentials(self):
        self.assertIsNone(self.login(username="crew"))
        with self.assertRaises(identity.Problem):
            self.login(password=secrets.token_urlsafe())
        self.assertIsNone(self.db.execute("SELECT 1 FROM accounts").fetchone())
        user = self.login(username=" OPERATOR ", first_name="Untrusted")
        self.assertEqual(user["full_name"], "Robin Alex Example")
        self.assertEqual(user["administrator"], self.operator)
        self.assertEqual(user["status"], "active")
        self.assertEqual(user["quota_mode"], "unlimited")
        self.assertIsNone(user["password_hash"])
        self.assertFalse(accounts.signed(self.db, user["id"], self.cfg["terms"]["version"]))
        self.assertIsNone(self.db.execute("SELECT 1 FROM sessions").fetchone())
        with self.assertRaises(identity.Problem):
            accounts.issue_setup(
                self.db,
                self.cfg,
                self.operator,
                dict(id=user["id"], verified="yes", action="recover"),
            )

    def test_quota_and_suspension_are_respected_on_later_logins(self):
        user = self.login()
        accounts.review(
            self.db,
            self.cfg,
            self.operator,
            dict(id=user["id"], action="quota", mode="custom", amount="10"),
        )
        updated = self.login()
        self.assertEqual(updated["id"], user["id"])
        self.assertEqual(updated["quota_mode"], "custom")
        with self.assertRaises(identity.Problem):
            accounts.review(self.db, self.cfg, self.operator, dict(id=user["id"], action="suspend"))
        self.assertEqual(self.login()["status"], "active")
        self.assertEqual(admins.authenticate(self.db, self.form), self.operator)

    def test_person_and_billing_history_span_patrols_but_acceptance_does_not(self):
        user = self.login()
        terms = self.cfg["terms"]
        accounts.accept(
            self.db,
            user,
            terms,
            dict(
                version=str(terms["version"]), method="typed", typed=user["full_name"], agree="yes"
            ),
        )
        device = accounts.bind_browser(self.db, user["id"], secrets.token_hex(), "Phone")
        self.db.execute(
            "INSERT INTO usage VALUES(?,?,?,?,?)",
            (user["person"], device, self.cfg["start"], 23, 47),
        )
        self.db.execute("UPDATE accounts SET status='archived'")
        self.db.execute("UPDATE settings SET patrol=17")
        self.cfg = state.config(self.db)
        other = self.login()
        self.assertNotEqual(other["id"], user["id"])
        self.assertEqual(other["person"], user["person"])
        self.assertFalse(accounts.signed(self.db, other["id"], terms["version"]))
        balance = state.balance(self.db, self.cfg, other)
        self.assertEqual(balance["used"], 70)
        self.assertIsNone(balance["limit"])

    def test_disable_revokes_both_sessions_and_devices_only_for_that_admin(self):
        second = profile("second")
        self.manage("create", **second)
        first = self.login()
        self.sessions(first)
        other = self.login(**second)
        self.assertNotEqual(first["person"], other["person"])
        device = self.sessions(other)
        self.manage("disable", username="second")
        remaining = self.db.execute("SELECT account,operator FROM sessions").fetchall()
        self.assertCountEqual(
            [tuple(row) for row in remaining], [(first["id"], None), (None, self.operator)]
        )
        self.assertEqual(
            self.db.execute("SELECT revoked FROM devices WHERE id=?", (device,)).fetchone()[0], 1
        )
        with self.assertRaises(identity.Problem):
            self.login(**second)
        with self.assertRaises(identity.Problem):
            admins.crew_account(self.db, self.cfg, "second")
        self.manage("enable", username="second")
        self.assertEqual(other["id"], self.login(**second)["id"])

    def test_password_change_signs_out_both_sessions(self):
        user = self.login()
        self.sessions(user)
        new_password = secrets.token_urlsafe()
        self.manage("password", password=new_password, confirm=new_password)
        self.assertIsNone(self.db.execute("SELECT 1 FROM sessions").fetchone())
        with self.assertRaises(identity.Problem):
            self.login()
        self.assertEqual(self.login(password=new_password)["id"], user["id"])

    def test_conflicts_never_merge_administrator_and_crew(self):
        with self.assertRaises(identity.Problem):
            accounts.insert_pending(self.db, self.cfg, self.form, None)
        ordinary = profile("member")
        account = accounts.insert_pending(self.db, self.cfg, ordinary, None)
        with self.assertRaises(identity.Problem):
            self.manage("create", **ordinary)
        # A legacy installation may already have used one login in both directories.
        self.db.execute("UPDATE accounts SET username=? WHERE id=?", (self.operator, account["id"]))
        with self.assertRaises(identity.Problem) as exc:
            self.login()
        self.assertEqual(exc.exception.status, 409)
        self.assertIsNone(self.db.execute("SELECT 1 FROM admin_people").fetchone())
        self.assertEqual(admins.authenticate(self.db, self.form), self.operator)
