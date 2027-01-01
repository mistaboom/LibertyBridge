"""Exercise the maintenance transaction against disposable meter data."""

import unittest
from datetime import UTC, datetime, timedelta

from isolated_state import writable_database

from libertybridge import (
    accounts,
    admins,
    collector,
    live_meter,
    outage_usage,
    policy_events,
    recent_usage,
    state,
    traffic,
    usage_events,
    usage_reset,
)


class UsageResetTests(unittest.TestCase):
    def setUp(self):
        self.db = writable_database(self)

    def test_reset_all_cycles_preserves_accounts_and_meter_can_resume(self):
        db = self.db
        cfg = state.config(db)
        for uid, name in enumerate(("Taylor", "Casey"), 1):
            person = accounts.insert_pending(
                db, cfg, dict(username=name.lower(), first_name=name, last_name="Example"), None
            )
            db.execute("UPDATE accounts SET is_sample=? WHERE id=?", (uid == 2, uid))
            accounts.accept(
                db,
                person,
                cfg["terms"],
                dict(agree="yes", version="1", method="typed", typed=person["full_name"]),
            )
            accounts.review(db, cfg, "operator", dict(id=uid, action="approve", verified="yes"))
            accounts.bind_browser(db, uid, "browser", "Phone")
        db.execute("INSERT INTO usage VALUES(2,2,'2001-01-01T00:00:00+00:00',5,7)")
        db.execute(
            """INSERT INTO administrators VALUES
                      ('operator','Alex','','Example','Alex Example',zeroblob(0),?,1)""",
            (state.now(),),
        )
        admins.crew_account(db, cfg, "operator")
        db.execute("INSERT INTO sessions VALUES('test','test',1,1,NULL,0)")
        db.execute(
            "INSERT INTO patrol_archives VALUES(9,'Test',?,'operator',1,1,1,'test',x'01')",
            (state.now(),),
        )
        db.execute("INSERT INTO policy VALUES(1,'network','10.0.0.0/24','Lab')")
        db.execute("INSERT INTO policy VALUES(2,'infrastructure','00:00:00:00:00:02','Server')")
        db.execute("""UPDATE traffic_state SET requested='quota',mode='quota',capture=30,
                      controller=31,drops=9,unsupported=10,last_unsupported=30,fault=1""")
        link = (1, "00:00:00:00:00:01", "10.0.0.1")
        db.execute("INSERT INTO traffic_links VALUES(1,?,?,?)", link)
        traffic.queue_peer(db, 1, (link[2], 9000))
        cfg = state.config(db)
        policy = traffic.policy(db)
        owners = traffic.bindings(db, cfg, *policy)
        live_meter.record(
            db,
            cfg,
            {
                (*link, "site"): (1, 2),
                (1, "00:00:00:00:00:02", "10.0.0.2", "youtube"): (3, 4),
                (1, "00:00:00:00:00:03", "10.0.0.3", "unknown"): (5, 6),
            },
            *policy,
            owners,
        )
        live_meter.sites(db, cfg, {(link, "example.org"): (1, 2)}, owners)
        live_meter.diagnostics(
            db, cfg, dict(queries=2, replies=2, matches=1, dns_bytes=7, missed_events=1)
        )
        policy_events.record(
            db,
            cfg,
            [(link, "gambling", "tls", "gaming.test", 50000)],
            owners,
            policy_match=lambda host: ("gambling", "gaming.test"),
        )

        db.execute("UPDATE accounts SET quota_mode='custom',custom_bytes=2 WHERE id=1")
        recent_usage.record(db, cfg, {1: (1_000_000_000, 1_000_000_000)})
        usage_events.observe(db, cfg)
        outage_usage.record(db, cfg, cfg["as_of"], None, {}, {})
        db.execute("INSERT INTO usage_reviews VALUES(1,'near','example',123)")
        cleared = (
            "usage",
            "usage_days",
            "recent_usage",
            "outage_polls",
            "usage_reviews",
            "rapid_inbox",
            "usage_events",
            "service_usage",
            "traffic_anchors",
            "infrastructure_usage",
            "infrastructure_patrols",
            "traffic_hours",
            "detection_hours",
            "personal_sites",
            "unassigned_scope",
            "unassigned_devices",
            "unassigned_hours",
            "policy_event_scope",
            "policy_events",
        )
        retained = (
            "settings",
            "traffic_settings",
            "usage_warning_settings",
            "policy",
            "terms",
            "people",
            "accounts",
            "administrators",
            "admin_people",
            "acceptance",
            "devices",
            "sessions",
            "traffic_links",
            "traffic_requests",
            "patrol_archives",
        )
        previous = {table: list(db.execute(f"SELECT * FROM {table}")) for table in retained}
        audit = list(db.execute("SELECT * FROM audit ORDER BY id"))
        for table in cleared:
            self.assertIsNotNone(db.execute(f"SELECT 1 FROM {table}").fetchone(), table)
        usage_reset.clear(db)
        for table in cleared:
            self.assertIsNone(db.execute(f"SELECT 1 FROM {table}").fetchone(), table)
        for table, rows in previous.items():
            self.assertTrue(rows, table)
            self.assertEqual(list(db.execute(f"SELECT * FROM {table}")), rows, table)
        updated = list(db.execute("SELECT * FROM audit ORDER BY id"))
        self.assertEqual(updated[:-1], audit)
        self.assertIn("Reset all usage", updated[-1]["event"])
        self.assertEqual(
            tuple(
                db.execute(
                    "SELECT id,requested,mode,capture,controller,drops,unsupported,"
                    "last_unsupported,fault FROM traffic_state"
                ).fetchone()
            ),
            (1, "quota", "quota", 30, 31, 0, 0, 0, 1),
        )
        live_meter.record(db, cfg, {(*link, "youtube"): (7, 8)}, *policy, owners)
        self.assertEqual(state.totals(db, cfg), dict(up=7, down=8))
        self.assertEqual(traffic.status(db, cfg, totals=True)["observed"], 15)

    def test_open_generation_blocks_reset_and_closed_retry_stays_idempotent(self):
        db = self.db
        start = datetime(2025, 1, 10, tzinfo=UTC)
        end = start + timedelta(seconds=2)
        collector.begin(db, "first", {}, start)
        collector.ingest(db, "first", {}, end, infrastructure=(2, 3))
        with self.assertRaisesRegex(ValueError, "active collector"):
            usage_reset.clear(db)
        self.assertIsNotNone(db.execute("SELECT 1 FROM infrastructure_usage").fetchone())
        collector.finish(db, "first", {}, end, infrastructure=(2, 3))
        usage_reset.clear(db)
        self.assertEqual(collector.finish(db, "first", {}, end, infrastructure=(2, 3)), 0)
        self.assertIsNone(db.execute("SELECT 1 FROM infrastructure_usage").fetchone())

    def test_failed_checks_roll_back_before_caller_commits(self):
        db = self.db
        db.execute("INSERT INTO infrastructure_usage VALUES(?,4,5)", (state.now(),))
        db.execute("UPDATE traffic_state SET drops=2")
        db.execute(
            "CREATE TEMP TRIGGER keep_counter BEFORE UPDATE ON traffic_state BEGIN SELECT RAISE(IGNORE); END"
        )
        with self.assertRaisesRegex(RuntimeError, "totals"):
            usage_reset.clear(db)
        db.execute("DROP TRIGGER keep_counter")
        db.execute("PRAGMA defer_foreign_keys=ON")
        db.execute("INSERT INTO traffic_links VALUES(999,1,'00:00:00:00:00:01','10.0.0.1')")
        with self.assertRaisesRegex(RuntimeError, "foreign key"):
            usage_reset.clear(db)
        db.execute("DELETE FROM traffic_links")
        self.assertTrue(db.in_transaction)
        self.assertIsNotNone(db.execute("SELECT 1 FROM infrastructure_usage").fetchone())
        self.assertEqual(db.execute("SELECT drops FROM traffic_state").fetchone()[0], 2)
        self.assertIsNone(db.execute("SELECT 1 FROM audit").fetchone())

    def test_requires_transaction_and_foreign_keys(self):
        self.db.commit()
        with self.assertRaises(ValueError):
            usage_reset.clear(self.db)
        self.db.execute("PRAGMA foreign_keys=OFF")
        self.db.execute("BEGIN IMMEDIATE")
        with self.assertRaises(ValueError):
            usage_reset.clear(self.db)
