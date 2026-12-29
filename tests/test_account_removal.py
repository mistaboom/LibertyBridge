"""Login deletion must never reassign a signature, registration or billed byte."""

import io
import os
import sqlite3
import unittest
import zipfile
from contextlib import closing
from tempfile import TemporaryDirectory
from unittest.mock import patch

from libertybridge import accounts, admins, patrols, state, traffic
from libertybridge.identity import Problem

CREW = {"first_name": "Alex", "last_name": "Example", "username": "alex"}


class RemovalTests(unittest.TestCase):
    def setUp(self):
        work = self.enterContext(TemporaryDirectory())
        self.enterContext(patch.dict(os.environ, LIBERTYBRIDGE_DATA=work))
        state.init()
        self.db = self.enterContext(state.database(write=True))
        self.cfg = state.config(self.db)
        self.uid = self.apply()

    def apply(self):
        user = accounts.insert_pending(self.db, self.cfg, CREW, None)
        accounts.accept(self.db, user, self.cfg["terms"], {
            "agree": "yes", "version": "1", "method": "typed", "typed": user["full_name"]
        })
        return user["id"]

    def act(self, action, **fields):
        accounts.review(self.db, self.cfg, "operator", {
            "id": self.uid, "action": action, "verified": "yes", "confirm": "alex", "previous": "active", **fields
        })

    def approved(self):
        self.act("approve")
        person = self.db.execute("SELECT person FROM accounts WHERE id=?", (self.uid,)).fetchone()[0]
        device = accounts.bind_browser(self.db, self.uid, "browser", "Tablet")
        self.db.execute("INSERT INTO usage VALUES(?,?,?,?,?)", (person, device, state.now(), 200, 300))
        self.db.execute("INSERT INTO policy(category,address,label) VALUES('network','192.0.2.0/24','Test')")
        self.db.execute("INSERT INTO traffic_links VALUES(?,0,'00:00:5e:00:53:01','192.0.2.9')", (device,))
        self.db.execute("INSERT INTO manual_devices VALUES(?,0,'00:00:5e:00:53:01')", (device,))
        self.db.execute("INSERT INTO traffic_requests VALUES(?,'192.0.2.9',123,1000)", (device,))
        self.db.execute("INSERT INTO sessions VALUES('test','test',?,?,NULL,0)", (self.uid, device))
        self.db.execute("INSERT INTO password_setup VALUES(?,'test',1000)", (self.uid,))
        self.db.execute("INSERT INTO usage_reviews VALUES(?,'near','example',123)", (self.uid,))
        return person

    def test_denial_frees_name_preserves_receipt_and_invalidates_old_forms(self):
        original = accounts.document(self.db, self.uid, 1)
        self.act("deny")
        self.assertIsNone(accounts.login_record(self.db, self.cfg, CREW))
        self.assertFalse(self.db.execute("SELECT 1 FROM crew_accounts").fetchone())
        new = self.apply()
        self.assertGreater(new, self.uid)
        self.assertEqual(accounts.login_record(self.db, self.cfg, CREW)["id"], new)
        self.assertEqual(accounts.document(self.db, self.uid, 1), original)
        for action in ("approve", "deny", "restore", "delete", "suspend"):
            with self.subTest(action=action), self.assertRaises(Problem):
                self.act(action)
        self.assertEqual(self.db.execute("SELECT status FROM crew_accounts").fetchone()[0], "pending")

    def test_revocation_and_confirmed_same_patrol_return(self):
        person = self.approved()
        self.cfg = state.config(self.db)
        self.assertTrue(list(traffic.allowed(self.db, self.cfg, *traffic.policy(self.db))))
        self.act("delete")
        self.assertFalse(list(traffic.allowed(self.db, self.cfg, *traffic.policy(self.db))))
        for table in ("crew_accounts", "sessions", "password_setup", "traffic_requests", "manual_devices",
                      "traffic_links", "usage_reviews"):
            self.assertFalse(self.db.execute(f"SELECT 1 FROM {table}").fetchone(), table)
        self.assertEqual(self.db.execute("SELECT revoked FROM devices").fetchone()[0], 1)
        self.assertIsNone(accounts.login_record(self.db, self.cfg, CREW))
        new = self.apply()
        with self.assertRaises(Problem):
            self.act("approve", id=new)
        self.act("approve", id=new, person=str(person))
        self.assertEqual(accounts.cycle_usage(self.db, self.cfg), {new: 500})
        self.assertFalse(self.db.execute("PRAGMA foreign_key_check").fetchall())

    def test_last_deletion_keeps_patrol_export_and_original_signature(self):
        person = self.approved()
        original = accounts.document(self.db, self.uid, 1)
        self.act("delete")
        row, = patrols.receipts(self.db, self.cfg["patrol"])
        self.assertEqual((row["username"], row["record_status"]), ("alex", "deleted"))
        patrols.close(self.db, self.cfg, "operator", {"confirm": "END PATROL", "current": "1"})
        with zipfile.ZipFile(io.BytesIO(self.db.execute("SELECT content FROM patrol_archives").fetchone()[0])) as z:
            self.assertEqual(z.read(f"agreements/account-{self.uid:06d}-v0001.pdf"), original)
            self.assertNotIn(b"removed:", z.read("index.csv"))
            with closing(sqlite3.connect(":memory:")) as saved:
                saved.deserialize(z.read("patrol.sqlite3"))
                self.assertEqual(saved.execute("SELECT person,username,status FROM accounts").fetchone(),
                                 (person, "alex", "deleted"))
                self.assertEqual(saved.execute("SELECT uploaded+downloaded FROM usage").fetchone()[0], 500)
                self.assertFalse(saved.execute("PRAGMA foreign_key_check").fetchall())

    def test_suspend_remains_reversible_and_stale_deletion_cannot_follow_it(self):
        self.approved()
        self.act("suspend")
        with self.assertRaises(Problem):
            self.act("delete")
        self.act("restore")
        with self.assertRaises(Problem):
            self.act("delete", confirm="another")
        self.assertEqual(accounts.login_record(self.db, self.cfg, CREW)["status"], "active")
        self.act("suspend")
        self.act("delete", previous="suspended")
        self.assertFalse(self.db.execute("SELECT 1 FROM crew_accounts").fetchone())

    def test_removal_cannot_target_pending_or_linked_administrator(self):
        with self.assertRaises(Problem):
            self.act("delete", previous="pending")
        self.db.execute("""INSERT INTO administrators VALUES
                           ('operator','Test','','Operator','Test Operator',zeroblob(0),?,1)""", (state.now(),))
        admin = admins.crew_account(self.db, self.cfg, "operator")
        with self.assertRaises(Problem):
            self.act("delete", id=admin["id"], confirm="operator")
        self.assertEqual(admins.crew_account(self.db, self.cfg, "operator")["id"], admin["id"])


class UpgradeTests(unittest.TestCase):
    def test_migrate_legacy_denials_only_once(self):
        work = self.enterContext(TemporaryDirectory())
        self.enterContext(patch.dict(os.environ, LIBERTYBRIDGE_DATA=work))
        state.init()
        with state.database(write=True) as db:
            db.execute("DROP VIEW account_records")
            db.execute("DROP VIEW crew_accounts")
            db.execute("DROP TABLE account_removals")
            db.execute("PRAGMA user_version=14")
            cfg = state.config(db)
            old = accounts.insert_pending(db, cfg, CREW, None)
            db.execute("UPDATE accounts SET status='denied'")
            db.execute("INSERT INTO acceptance VALUES(?,1,?,'typed','Alex Example',NULL)", (old["id"], state.now()))
        state.init()
        state.init()
        with state.database(write=True) as db:
            self.assertEqual(db.execute("PRAGMA user_version").fetchone()[0], 15)
            self.assertIsNone(accounts.login_record(db, cfg, CREW))
            self.assertEqual(db.execute("SELECT count(*) FROM account_removals").fetchone()[0], 1)
            self.assertTrue(accounts.document(db, old["id"], 1).startswith(b"%PDF-"))
            self.assertGreater(accounts.insert_pending(db, cfg, CREW, None)["id"], old["id"])
