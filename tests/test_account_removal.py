"""Erase registrations and receipts without destroying monitoring history."""

import io
import sqlite3
import unittest
import zipfile
from contextlib import closing

from isolated_state import fresh_state, writable_database

from libertybridge import accounts, admins, patrols, state, traffic, unassigned, usage_events
from libertybridge.identity import Problem

CREW = {"first_name": "Alex", "last_name": "Example", "username": "alex"}


class RemovalTests(unittest.TestCase):
    def setUp(self):
        self.db = writable_database(self)
        self.cfg = state.config(self.db)
        self.uid = self.apply()

    def apply(self):
        user = accounts.insert_pending(self.db, self.cfg, CREW, None)
        accounts.accept(
            self.db,
            user,
            self.cfg["terms"],
            {"agree": "yes", "version": "1", "method": "typed", "typed": user["full_name"]},
        )
        return user["id"]

    def act(self, action, **fields):
        accounts.review(
            self.db,
            self.cfg,
            "operator",
            {
                "id": self.uid,
                "action": action,
                "verified": "yes",
                "confirm": "alex",
                "previous": "active",
                **fields,
            },
        )

    def approved(self):
        self.act("approve")
        person = self.db.execute("SELECT person FROM accounts WHERE id=?", (self.uid,)).fetchone()[
            0
        ]
        device = accounts.bind_browser(self.db, self.uid, "browser", "Tablet")
        self.db.execute(
            "INSERT INTO usage VALUES(?,?,?,?,?)", (person, device, state.now(), 200, 300)
        )
        self.db.execute(
            "INSERT INTO policy(category,address,label) VALUES('network','192.0.2.0/24','Test')"
        )
        self.db.execute(
            "INSERT INTO traffic_links VALUES(?,0,'00:00:5e:00:53:01','192.0.2.9')", (device,)
        )
        self.db.execute("INSERT INTO manual_devices VALUES(?,0,'00:00:5e:00:53:01')", (device,))
        self.db.execute("INSERT INTO traffic_requests VALUES(?,'192.0.2.9',123,1000,0)", (device,))
        self.db.execute("INSERT INTO sessions VALUES('test','test',?,?,NULL,0)", (self.uid, device))
        self.db.execute("INSERT INTO password_setup VALUES(?,'test',1000)", (self.uid,))
        self.db.execute("INSERT INTO usage_reviews VALUES(?,'near','example',123)", (self.uid,))
        return person

    def test_denial_frees_name_erases_all_signatures_and_invalidates_old_forms(self):
        self.db.execute(
            "INSERT INTO terms SELECT 2,vessel,body,published FROM terms WHERE version=1"
        )
        self.db.execute(
            "INSERT INTO acceptance SELECT account,2,accepted_at,method,signature,document FROM acceptance"
        )
        state.audit(self.db, "alex", f"Requested access, account #{self.uid}")
        device = accounts.bind_browser(self.db, self.uid, "browser", "Phone")
        self.db.execute("INSERT INTO device_owners VALUES(0,'00:00:5e:00:53:01',?,1,-1)", (device,))
        self.act("deny")
        self.assertIsNone(accounts.login_record(self.db, self.cfg, CREW))
        for table in ("accounts", "devices", "device_owners", "account_removals", "acceptance"):
            self.assertFalse(self.db.execute(f"SELECT 1 FROM {table}").fetchone(), table)
        self.assertFalse(
            self.db.execute(
                "SELECT 1 FROM audit WHERE actor='alex' OR event LIKE '%alex%'"
            ).fetchone()
        )
        new = self.apply()
        self.assertGreater(new, self.uid)
        self.assertEqual(accounts.login_record(self.db, self.cfg, CREW)["id"], new)
        with self.assertRaises(Problem):
            accounts.document(self.db, self.uid, 1)
        for action in ("approve", "deny", "restore", "delete", "suspend"):
            with self.subTest(action=action), self.assertRaises(Problem):
                self.act(action)
        self.assertEqual(
            self.db.execute("SELECT status FROM crew_accounts").fetchone()[0], "pending"
        )

    def test_revocation_and_same_patrol_return_keep_monitoring_anonymous(self):
        person = self.approved()
        self.cfg = state.config(self.db)
        self.assertTrue(list(traffic.allowed(self.db, self.cfg, *traffic.policy(self.db))))
        self.act("delete")
        self.assertFalse(list(traffic.allowed(self.db, self.cfg, *traffic.policy(self.db))))
        for table in (
            "crew_accounts",
            "sessions",
            "password_setup",
            "traffic_requests",
            "manual_devices",
            "traffic_links",
            "usage_reviews",
        ):
            self.assertFalse(self.db.execute(f"SELECT 1 FROM {table}").fetchone(), table)
        self.assertEqual(self.db.execute("SELECT revoked FROM devices").fetchone()[0], 1)
        self.assertIsNone(accounts.login_record(self.db, self.cfg, CREW))
        self.assertEqual(state.totals(self.db, self.cfg, person), {"up": 200, "down": 300})
        new = self.apply()
        self.act("approve", id=new)
        self.assertNotEqual(
            self.db.execute("SELECT person FROM accounts WHERE id=?", (new,)).fetchone()[0], person
        )
        self.assertEqual(accounts.cycle_usage(self.db, self.cfg), {})
        self.assertEqual(state.totals(self.db, self.cfg), {"up": 200, "down": 300})
        self.assertFalse(self.db.execute("PRAGMA foreign_key_check").fetchall())

    def test_deletion_releases_pin_without_losing_unassigned_usage(self):
        self.approved()
        mac = "00:00:5e:00:53:01"
        unassigned.record(
            self.db,
            self.cfg,
            "first",
            self.cfg["as_of"],
            [((0, mac, "192.0.2.9", "unknown"), (23, 17))],
        )
        self.assertEqual(
            self.db.execute("SELECT account FROM unassigned_devices").fetchone()[0], self.uid
        )
        self.act("delete")
        self.assertIsNone(self.db.execute("SELECT account FROM unassigned_devices").fetchone()[0])
        self.assertEqual(
            tuple(self.db.execute("SELECT uploaded,downloaded FROM unassigned_hours").fetchone()),
            (23, 17),
        )
        replacement = self.apply()
        self.act("approve", id=replacement)
        device = accounts.bind_browser(self.db, replacement, "browser", "Phone")
        unassigned.linked(self.db, device, 0, mac)
        self.assertEqual(
            self.db.execute("SELECT account FROM unassigned_devices").fetchone()[0], replacement
        )

    def test_last_deletion_keeps_patrol_measurements_without_personal_data(self):
        person = self.approved()
        self.db.execute("UPDATE accounts SET quota_mode='custom',custom_bytes=500")
        usage_events.observe(self.db, self.cfg)
        self.db.execute(
            "INSERT INTO service_usage SELECT person,device,stamp,'steam',20,30 FROM usage"
        )
        self.db.execute(
            """INSERT INTO policy_events(id,fingerprint,first,last,count,category,evidence,
                                                     downloaded,site,vlan,address,account,device)
                           SELECT 1,x'01',stamp,stamp,1,'adult','tls',100000,'example.org',0,NULL,?,device
                           FROM usage""",
            (self.uid,),
        )
        self.act("delete")
        (event,) = usage_events.recent(self.db, self.cfg)
        self.assertEqual(
            (event.status, event.used, event.username, event.full_name), ("inactive", 500, "", "")
        )
        self.assertFalse(patrols.receipts(self.db, self.cfg["patrol"]))
        self.assertEqual(
            self.db.execute("SELECT downloaded FROM policy_events").fetchone()[0], 100000
        )
        self.assertEqual(self.db.execute("SELECT downloaded FROM service_usage").fetchone()[0], 30)
        patrols.close(self.db, self.cfg, "operator", {"confirm": "END PATROL", "current": "1"})
        self.assertFalse(self.db.execute("SELECT 1 FROM usage_events").fetchone())
        with zipfile.ZipFile(
            io.BytesIO(self.db.execute("SELECT content FROM patrol_archives").fetchone()[0])
        ) as z:
            self.assertFalse(any(name.endswith(".pdf") for name in z.namelist()))
            self.assertNotIn(b"alex", z.read("index.csv").lower())
            with closing(sqlite3.connect(":memory:")) as saved:
                saved.deserialize(z.read("patrol.sqlite3"))
                self.assertEqual(
                    saved.execute("SELECT person,username,status FROM accounts").fetchone(),
                    (person, "", "deleted"),
                )
                contents = " ".join(saved.iterdump()).lower()
                self.assertNotIn("alex", contents)
                self.assertNotIn("tablet", contents)
                self.assertNotIn("usage_events", contents)
                self.assertEqual(
                    saved.execute("SELECT uploaded+downloaded FROM usage").fetchone()[0], 500
                )
                self.assertFalse(saved.execute("PRAGMA foreign_key_check").fetchall())

    def test_suspend_remains_reversible_and_stale_deletion_cannot_follow_it(self):
        self.approved()
        pdf = accounts.document(self.db, self.uid, 1)
        self.act("suspend")
        self.assertEqual(accounts.document(self.db, self.uid, 1), pdf)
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
        self.db.execute(
            """INSERT INTO administrators VALUES
                           ('operator','Test','','Operator','Test Operator',zeroblob(0),?,1)""",
            (state.now(),),
        )
        admin = admins.crew_account(self.db, self.cfg, "operator")
        with self.assertRaises(Problem):
            self.act("delete", id=admin["id"], confirm="operator")
        self.assertEqual(admins.crew_account(self.db, self.cfg, "operator")["id"], admin["id"])


class UpgradeTests(unittest.TestCase):
    def test_v16_cleanup_protects_reused_login_identity_and_pending_signature(self):
        fresh_state(self)
        with state.database(write=True) as db:
            cfg = state.config(db)
            for reason in ("denied", "deleted", "active", "pending"):
                form = dict(CREW, username="waiting") if reason == "pending" else CREW
                user = accounts.insert_pending(db, cfg, form, None)
                uid = user["id"]
                state.audit(db, user["username"], f"Requested access, account #{uid}")
                accounts.accept(
                    db,
                    user,
                    cfg["terms"],
                    {"agree": "yes", "version": "1", "method": "typed", "typed": user["full_name"]},
                )
                if reason in ("deleted", "active"):
                    accounts.review(
                        db,
                        cfg,
                        "operator",
                        {"id": uid, "action": "approve", "verified": "yes", "person": "1"},
                    )
                device = accounts.bind_browser(db, uid, "browser", "Phone")
                if reason in ("denied", "deleted"):
                    if reason == "deleted":
                        db.execute("INSERT INTO usage VALUES(1,?,?,23,17)", (device, state.now()))
                    db.execute(
                        """INSERT INTO account_removals SELECT id,username,person,?,?
                                  FROM accounts WHERE id=?""",
                        (reason, state.now(), uid),
                    )
                    db.execute(
                        """UPDATE accounts SET status='archived',username='removed:'||id,
                                  person=NULL WHERE id=?""",
                        (uid,),
                    )
                else:
                    db.execute(
                        "INSERT INTO device_owners VALUES(?,'00:00:5e:00:53:01',?,1,-1)",
                        (uid, device),
                    )
            db.execute(
                """INSERT INTO device_conflicts(kind,vlan,mac,first_seen,last_seen,occurrences,
                          previous_account,new_account) VALUES('owner',3,'00:00:5e:00:53:01',?,?,1,1,3)""",
                (state.now(), state.now()),
            )
            db.execute("PRAGMA user_version=16")
            expected = [
                tuple(r)
                for r in db.execute("SELECT * FROM acceptance WHERE account>=3 ORDER BY account")
            ]
        state.init()
        state.init()
        with state.database() as db:
            self.assertEqual(
                [tuple(r) for r in db.execute("SELECT * FROM acceptance ORDER BY account")],
                expected,
            )
            self.assertEqual(
                db.execute("SELECT full_name FROM people WHERE id=1").fetchone()[0], "Alex Example"
            )
            self.assertEqual(
                db.execute("SELECT person FROM crew_accounts WHERE username='alex'").fetchone()[0],
                1,
            )
            self.assertEqual(db.execute("SELECT uploaded+downloaded FROM usage").fetchone()[0], 40)
            self.assertEqual([r[0] for r in db.execute("SELECT vlan FROM device_owners")], [3])
            self.assertFalse(db.execute("SELECT 1 FROM device_conflicts").fetchone())
            self.assertEqual(
                [r[0] for r in db.execute("SELECT event FROM audit WHERE actor='alex'")],
                ["Requested access, account #3"],
            )
            self.assertFalse(db.execute("PRAGMA foreign_key_check").fetchall())

    def test_migrate_legacy_denials_only_once(self):
        fresh_state(self)
        with state.database(write=True) as db:
            db.execute("DROP VIEW account_records")
            db.execute("DROP VIEW crew_accounts")
            db.execute("DROP TABLE account_removals")
            db.execute("PRAGMA user_version=14")
            cfg = state.config(db)
            old = accounts.insert_pending(db, cfg, CREW, None)
            db.execute("UPDATE accounts SET status='denied'")
            db.execute(
                "INSERT INTO acceptance VALUES(?,1,?,'typed','Alex Example',NULL)",
                (old["id"], state.now()),
            )
        state.init()
        state.init()
        with state.database(write=True) as db:
            self.assertEqual(db.execute("PRAGMA user_version").fetchone()[0], state.SCHEMA_VERSION)
            self.assertIsNone(accounts.login_record(db, cfg, CREW))
            self.assertEqual(db.execute("SELECT count(*) FROM account_removals").fetchone()[0], 0)
            self.assertFalse(db.execute("SELECT 1 FROM acceptance").fetchone())
            self.assertGreater(accounts.insert_pending(db, cfg, CREW, None)["id"], old["id"])
