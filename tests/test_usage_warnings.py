"""Shared warnings on synthetic accounts, independent of access and billing."""

import sqlite3
import unittest
from contextlib import closing
from datetime import UTC, datetime, timedelta

from isolated_state import fresh_state, writable_database

from libertybridge import cli, recent_usage, state, usage_warnings
from libertybridge.billing import GB
from libertybridge.identity import Problem


class WarningTests(unittest.TestCase):
    def setUp(self):
        self.db = writable_database(self)
        self.cfg = state.config(self.db)
        self.cfg.update(
            start="2026-01-01T00:00:00+00:00",
            end="2026-02-01T00:00:00+00:00",
            as_of=datetime(2026, 1, 15, tzinfo=UTC),
        )
        self.db.execute(
            "INSERT INTO people(id,name_key,full_name) VALUES(1,'alex example','Alex Example')"
        )
        self.db.execute(
            """INSERT INTO accounts(id,patrol,person,username,full_name,name_key,created,status,
                                                quota_mode,custom_bytes)
                           VALUES(1,1,1,'example','Alex Example','alex example',?,'active','custom',?)""",
            (self.cfg["start"], 10 * GB),
        )
        self.db.execute(
            """INSERT INTO devices(id,account,browser_key,name,last_login)
                           VALUES(1,1,'synthetic','Tablet',?)""",
            (self.cfg["start"],),
        )

    def pending(self):
        members = [dict(row) for row in self.db.execute("SELECT * FROM accounts")]
        return {
            w.kind: w
            for w in usage_warnings.pending(
                self.db, self.cfg, members, usage_warnings.read(self.db)
            )
        }

    def review(self, warning):
        form = {"id": str(warning.account), "kind": warning.kind, "token": warning.token}
        usage_warnings.review(self.db, self.cfg, "reviewer", form)

    def save(self, **changes):
        form = usage_warnings.read(self.db).form() | changes
        usage_warnings.save(self.db, "editor", form)

    def test_thresholds_validate_and_preserve_last_good_values(self):
        original = usage_warnings.read(self.db)
        self.assertEqual(
            original.form(),
            {
                "previous": "1",
                "percent": "80",
                "rapid_mode": "on",
                "rapid_gb": "2",
                "minutes": "60",
            },
        )
        for key, values in (
            ("percent", ("0", "-1", "1.5", "100")),
            ("minutes", ("", "0", "1441", "-1")),
            ("rapid_mode", ("", "yes", "no")),
            ("rapid_gb", ("", "0", "-1", "1.0012", "1e2", "NaN", "10000.001", "9" * 8000)),
        ):
            for value in values:
                with self.subTest(key=key, value=value[:10]), self.assertRaises(Problem):
                    self.save(**{key: value})
        self.assertEqual(usage_warnings.read(self.db), original)
        self.save(percent="1", rapid_gb=".001", minutes="1440")
        self.assertEqual(usage_warnings.read(self.db).rapid_bytes, 1_000_000)
        self.save(percent="99", rapid_gb="10000", minutes="1")
        with self.assertRaises(Problem) as blocked:
            self.save(previous="1")
        self.assertEqual(blocked.exception.status, 409)
        self.assertEqual(usage_warnings.read(self.db).revision, 3)

    def test_exact_threshold_review_escalation_and_cycle_rollover(self):
        self.db.execute(
            "INSERT INTO usage VALUES(1,1,?,?,?)", (self.cfg["start"], 3 * GB, 5 * GB - 1)
        )
        self.assertFalse(self.pending())
        self.db.execute("UPDATE usage SET uploaded=uploaded+1")
        first = self.pending()["near"]
        self.assertEqual(first.used, 8 * GB)
        self.review(first)
        self.assertFalse(self.pending())
        with self.assertRaises(Problem):
            self.review(first)
        self.save(rapid_gb="1")
        self.assertFalse(self.pending())
        self.db.execute("UPDATE usage SET uploaded=uploaded+?", (2 * GB,))
        self.assertEqual(set(self.pending()), {"over"})
        self.review(self.pending()["over"])
        self.assertFalse(self.pending())
        self.cfg.update(
            start=self.cfg["end"],
            end="2026-03-01T00:00:00+00:00",
            as_of=datetime(2026, 2, 2, tzinfo=UTC),
        )
        self.db.execute("INSERT INTO usage VALUES(1,1,?,?,?)", (self.cfg["start"], 2 * GB, 6 * GB))
        self.assertIn("near", self.pending())
        with self.assertRaises(Problem):
            self.review(first)
        self.db.execute("UPDATE accounts SET custom_bytes=?", (7 * GB,))
        self.assertIn("over", self.pending())

    def test_rapid_window_and_independent_reviews(self):
        self.db.execute("INSERT INTO usage VALUES(1,1,?,?,?)", (self.cfg["start"], 2 * GB, 6 * GB))
        recent_usage.record(self.db, self.cfg, {1: (GB, GB)})
        self.assertEqual(set(self.pending()), {"near", "rapid"})
        warning = self.pending()["rapid"]
        self.review(warning)
        self.cfg["as_of"] += timedelta(minutes=59)
        recent_usage.record(self.db, self.cfg, {1: (GB, GB)})
        self.assertEqual(set(self.pending()), {"near"})
        self.cfg["as_of"] += timedelta(minutes=1)
        self.assertEqual(self.pending()["rapid"].used, 2 * GB)
        with self.assertRaises(Problem):
            self.review(warning)
        self.review(self.pending()["rapid"])
        self.save(percent="75")
        self.assertNotIn("rapid", self.pending())
        self.save(rapid_gb="1.999")
        self.assertIn("rapid", self.pending())
        self.save(percent="", rapid_mode="off")
        self.assertFalse(self.pending())
        self.db.execute("UPDATE usage SET downloaded=?", (12 * GB,))
        self.assertIn("over", self.pending())

    def test_rapid_switch_amount_and_window_reuse_existing_reviews(self):
        recent_usage.record(self.db, self.cfg, {1: (GB, GB)})
        self.cfg["as_of"] += timedelta(minutes=5)
        self.save(rapid_mode="off")
        self.assertFalse(self.pending())
        self.assertIsNone(usage_warnings.read(self.db).rapid_bytes)
        self.assertEqual(usage_warnings.read(self.db).percent, 80)
        self.save(rapid_mode="on", rapid_gb="1.5", minutes="5")
        self.assertFalse(self.pending())
        self.save(minutes="6")
        warning = self.pending()["rapid"]
        self.assertEqual(warning.limit, 1_500_000_000)
        self.review(warning)
        self.save(rapid_mode="on", rapid_gb="1.500", minutes="6")
        self.assertFalse(self.pending())
        legacy = usage_warnings.read(self.db).form()
        del legacy["rapid_mode"]
        usage_warnings.save(self.db, "editor", legacy | {"rapid_gb": ""})
        self.assertEqual(usage_warnings.read(self.db).form()["rapid_mode"], "off")

    def test_unlimited_accounts_and_ineligible_accounts(self):
        recent_usage.record(self.db, self.cfg, {1: (GB, GB)})
        self.db.execute("UPDATE accounts SET quota_mode='unlimited'")
        self.assertEqual(set(self.pending()), {"rapid"})
        self.db.execute("UPDATE accounts SET is_sample=1")
        self.assertFalse(self.pending())
        self.db.execute("UPDATE accounts SET is_sample=0, status='suspended'")
        self.assertFalse(self.pending())


class WarningUpgradeTests(unittest.TestCase):
    def test_upgrade_and_snapshot_keep_settings_without_short_lived_activity(self):
        fresh_state(self)
        transient = ("recent_usage", "usage_reviews")
        with state.database(write=True) as db:
            for table in (*transient, "usage_warning_settings"):
                db.execute(f"DROP TABLE {table}")
            db.execute("ALTER TABLE traffic_state DROP COLUMN last_unsupported")
            db.execute("UPDATE traffic_state SET unsupported=2")
            db.execute("PRAGMA user_version=13")
        cli.backup()
        state.init()
        with state.database(write=True) as db:
            self.assertEqual(db.execute("PRAGMA user_version").fetchone()[0], 20)
            self.assertEqual(
                tuple(
                    db.execute("SELECT unsupported,last_unsupported FROM traffic_state").fetchone()
                ),
                (2, 0),
            )
            usage_warnings.save(db, "editor", usage_warnings.read(db).form() | {"percent": "67"})
            db.execute(
                "INSERT INTO people(id,name_key,full_name) VALUES(1,'alex example','Alex Example')"
            )
            db.execute(
                """INSERT INTO accounts(id,patrol,person,username,full_name,name_key,created,status)
                          VALUES(1,1,1,'alex','Alex Example','alex example',?,'active')""",
                (state.now(),),
            )
            recent_usage.record(db, state.config(db), {1: (GB, GB)})
            db.execute("INSERT INTO usage_reviews VALUES(1,'rapid','example',123)")
        state.init()
        with closing(sqlite3.connect(cli.backup())) as copy, state.database() as db:
            for table in transient:
                self.assertIsNone(copy.execute(f"SELECT 1 FROM {table}").fetchone())
                self.assertIsNotNone(db.execute(f"SELECT 1 FROM {table}").fetchone())
            self.assertEqual(usage_warnings.read(copy).percent, 67)
            self.assertEqual(usage_warnings.read(db), usage_warnings.read(copy))
