"""Exercise the sample roster in an isolated installation."""

import os
import secrets
import unittest
from datetime import UTC, datetime
from tempfile import TemporaryDirectory
from unittest.mock import patch

from libertybridge import accounts, admins, meter, samples, state
from libertybridge.billing import GB
from libertybridge.identity import Problem


class SampleCrewTests(unittest.TestCase):
    def setUp(self):
        directory = self.enterContext(TemporaryDirectory())
        self.enterContext(patch.dict(os.environ, LIBERTYBRIDGE_DATA=directory))
        clock = self.enterContext(patch.object(state, "datetime", wraps=datetime))
        clock.now.return_value = datetime(2025, 1, 15, tzinfo=UTC)
        state.init()
        self.db = self.enterContext(state.database(write=True))
        self.cfg = state.config(self.db)

    def create(self):
        return samples.create(self.db, self.cfg, "operator")

    def clear(self):
        return samples.clear(self.db, self.cfg, "operator")

    def row(self, sql, *args):
        return self.db.execute(sql, args).fetchone()

    def test_enrollment_signatures_and_allowance_scenarios(self):
        usernames = self.create()
        crew = {a["username"]: a for a in self.db.execute("SELECT * FROM accounts")}
        self.assertEqual(set(usernames), set(crew))
        self.assertEqual(len(usernames), 7)
        self.assertEqual(len({a["password_hash"] for a in crew.values()}), 7)
        self.assertEqual(crew["test_pending"]["status"], "pending")
        self.assertEqual(crew["test_standard"]["name_key"], crew["test_pending"]["name_key"])
        self.assertNotEqual(
            crew["test_standard"]["middle_name"], crew["test_pending"]["middle_name"]
        )
        self.assertEqual(crew["test_suspended"]["status"], "suspended")
        self.assertEqual(self.row("SELECT count(*) FROM people WHERE is_sample=1")[0], 6)
        for name, a in crew.items():
            with self.subTest(name=name):
                self.assertTrue(a["is_sample"])
                signed = self.row("SELECT * FROM acceptance WHERE account=?", a["id"])
                self.assertIn("Test", signed["signature"])
                self.assertEqual(a["full_name"], signed["signature"])
                if a["status"] == "pending":
                    self.assertIsNone(a["person"])
                    continue
                self.assertTrue(signed["document"].startswith(b"%PDF-"))
                details = state.breakdown(self.db, self.cfg, a["person"])
                self.assertEqual(len(details["devices"]), 2)
                balance = state.balance(self.db, self.cfg, a)
                self.assertGreater(balance["up"], 0)
                self.assertGreater(balance["down"], 0)
                self.assertEqual(sum(details["devices"].values()), balance["used"])
        balances = {n: state.balance(self.db, self.cfg, a) for n, a in crew.items()}
        self.assertEqual(balances["test_over"]["left"], 0)
        self.assertGreater(balances["test_over"]["used"], self.cfg["plan"].allowance_bytes)
        self.assertIsNone(balances["test_unlimited"]["limit"])
        self.assertEqual(balances["test_custom"]["limit"], 125 * GB // 10)
        self.assertGreater(balances["test_near"]["left"], 0)
        self.assertLess(balances["test_near"]["left"], balances["test_standard"]["left"])
        with self.assertRaises(Problem):
            self.create()

    def test_pending_matches_do_not_mix_test_and_real_identities(self):
        self.create()
        real = accounts.insert_pending(
            self.db, self.cfg, dict(username="regular", first_name="Riley", last_name="Test"), None
        )
        members = self.db.execute("SELECT * FROM accounts").fetchall()
        pending = next(row for row in members if row["username"] == "test_pending")
        matches = accounts.request_matches(members)
        self.assertEqual(list(matches), [pending["id"]])
        self.assertEqual([m["username"] for m in matches[pending["id"]]], ["test_standard"])
        self.assertFalse(matches[pending["id"]][0]["exact"])
        self.assertEqual(accounts.matching_people(self.db, self.cfg, real), [])

    def test_occupied_username_never_repurposed(self):
        accounts.insert_pending(
            self.db,
            self.cfg,
            dict(username="test_pending", first_name="Other", last_name="Crew"),
            None,
        )
        with self.assertRaises(Problem) as ctx:
            self.create()
        self.assertEqual(ctx.exception.status, 409)
        self.assertEqual(self.clear(), 0)
        self.assertEqual(self.row("SELECT count(*) FROM accounts")[0], 1)
        self.assertEqual(self.row("SELECT is_sample FROM accounts")[0], 0)

    def test_administrator_name_collision_prevents_any_inserts(self):
        credential = secrets.token_urlsafe(32)
        admins.bootstrap(
            self.db,
            dict(
                username="test_pending",
                first_name="Example",
                last_name="Operator",
                password=credential,
                confirm=credential,
            ),
        )
        with self.assertRaises(Problem):
            self.create()
        self.assertEqual(self.row("SELECT count(*) FROM accounts")[0], 0)
        self.assertEqual(self.row("SELECT count(*) FROM administrators")[0], 1)

    def test_clear_after_approval_preserves_unmarked_namesake(self):
        db = self.db
        other, _ = accounts.issue_setup(
            db,
            self.cfg,
            "operator",
            dict(
                action="add",
                username="test_other",
                first_name="Riley",
                last_name="Test",
                verified="yes",
            ),
        )
        terms = self.cfg["terms"]
        accounts.accept(
            db,
            other,
            terms,
            dict(
                agree="yes", method="typed", typed=other["full_name"], version=str(terms["version"])
            ),
        )
        accounts.review(
            db, self.cfg, "operator", dict(id=other["id"], action="approve", verified="yes")
        )
        person = self.row("SELECT person FROM accounts WHERE id=?", other["id"])[0]
        device = accounts.bind_browser(db, other["id"], "unrelated", "Laptop")
        stamp = datetime.fromisoformat(state.now())
        meter.import_usage(db, [meter.Sample(person, device, stamp, 8, 19)])
        db.execute(
            "INSERT INTO sessions(session_hash,csrf,account,device,expires) VALUES('other','csrf',?,?,1)",
            (other["id"], device),
        )
        tables = (
            "accounts",
            "people",
            "usage",
            "devices",
            "acceptance",
            "sessions",
            "password_setup",
        )
        before = {t: db.execute(f"SELECT * FROM {t}").fetchall() for t in tables}
        self.create()
        pending = self.row("SELECT * FROM accounts WHERE username='test_pending'")
        accounts.review(
            db,
            self.cfg,
            "operator",
            dict(id=pending["id"], action="approve", verified="yes", person="new"),
        )
        accounts.issue_setup(
            db, self.cfg, "operator", dict(id=pending["id"], action="recover", verified="yes")
        )
        db.execute(
            "INSERT INTO sessions(session_hash,csrf,account,expires) VALUES('example','csrf',?,1)",
            (pending["id"],),
        )
        self.assertEqual(self.clear(), 7)
        self.assertEqual(self.clear(), 0)
        self.assertIsNone(self.row("PRAGMA foreign_key_check"))
        for table, records in before.items():
            self.assertEqual(records, db.execute(f"SELECT * FROM {table}").fetchall(), table)
        self.assertIsNotNone(
            self.row("SELECT 1 FROM audit WHERE event LIKE 'Removed %test accounts%'")
        )
        next_request = accounts.insert_pending(
            db, self.cfg, dict(username="another", first_name="Morgan", last_name="Example"), None
        )
        self.assertGreater(next_request["id"], pending["id"])

    def test_stale_patrol_cannot_add_or_remove_samples(self):
        account = accounts.insert_pending(
            self.db, self.cfg, dict(username="test_old", first_name="Prior", last_name="Test"), None
        )
        self.db.execute("UPDATE accounts SET is_sample=1 WHERE id=?", (account["id"],))
        self.db.execute("UPDATE settings SET patrol=patrol+1")
        with self.assertRaises(Problem):
            self.create()
        with self.assertRaises(Problem):
            self.clear()
        self.cfg = state.config(self.db)
        self.assertEqual(self.clear(), 0)
        self.assertEqual(self.row("SELECT id FROM accounts")[0], account["id"])

    def test_clear_refuses_sample_linked_to_non_sample_identity(self):
        self.db.execute("INSERT INTO people(name_key,full_name) VALUES('other crew','Other Crew')")
        person = self.row("SELECT id FROM people")[0]
        account = accounts.insert_pending(
            self.db,
            self.cfg,
            dict(username="test_mixed", first_name="Other", last_name="Crew"),
            None,
        )
        self.db.execute(
            "UPDATE accounts SET person=?,is_sample=1 WHERE id=?", (person, account["id"])
        )
        with self.assertRaises(Problem):
            self.clear()
        self.assertEqual(self.row("SELECT id FROM accounts")[0], account["id"])
        self.assertEqual(self.row("SELECT id FROM people")[0], person)
