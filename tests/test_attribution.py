"""Service estimates in an isolated installation with existing usage records."""

import os
import sqlite3
import unittest
from datetime import UTC, date, datetime, timedelta, timezone
from tempfile import TemporaryDirectory
from unittest.mock import patch

from libertybridge import attribution, samples, state
from libertybridge.attribution import Entry, attach, breakdown

START = datetime(2024, 3, 1, tzinfo=UTC)
MIDNIGHT = datetime(2024, 3, 10, 8, tzinfo=UTC)


class AttributionTests(unittest.TestCase):
    def setUp(self):
        directory = self.enterContext(TemporaryDirectory())
        self.enterContext(patch.dict(os.environ, LIBERTYBRIDGE_DATA=directory))
        clock = self.enterContext(patch.object(state, "datetime", wraps=datetime))
        clock.now.return_value = datetime(2024, 3, 15, tzinfo=UTC)
        state.init()
        self.db = db = self.enterContext(state.database(write=True))
        self.cfg = state.config(db)
        for i in (1, 2):
            name = f"Test Member {i}"
            db.execute("INSERT INTO people(id,name_key,full_name) VALUES(?,?,?)", (i, name, name))
            db.execute(
                """INSERT INTO accounts(id,patrol,person,username,full_name,name_key,created,status)
                   VALUES(?,1,?,?,?,?,?,'active')""",
                (i, i, f"tester{i}", name, name, START.isoformat()),
            )
        db.executemany(
            """INSERT INTO devices(id,account,browser_key,name,last_login)
               VALUES(?,?,?,'Test device',?)""",
            [(i, owner, str(i), START.isoformat()) for i, owner in ((1, 1), (2, 1), (3, 2))],
        )

    def record(self, person=1, device=1, stamp=START, up=10, down=35):
        self.db.execute(
            "INSERT INTO usage VALUES(?,?,?,?,?)", (person, device, stamp.isoformat(), up, down)
        )

    def test_monthly_ranking_groups_domains_without_adding_them_to_service_bytes(self):
        db, cfg = self.db, self.cfg
        self.record(up=20, down=100)
        attach(db, 1, 1, START, {"netflix": (2, 25), "net_aws": (18, 75)})
        db.executemany(
            "INSERT INTO personal_sites(patrol,cycle,person,domain,uploaded,downloaded) VALUES(?,?,?,?,?,?)",
            [
                (1, cfg["start"], 1, "netflix.com", 1, 20),
                (1, cfg["start"], 1, "nflxvideo.net", 1, 5),
                (1, cfg["start"], 1, "example.org", 5, 55),
                (1, cfg["start"], 2, "private.example", 10, 90),
                (2, cfg["start"], 1, "later.example", 10, 90),
                (1, cfg["end"], 1, "another.example", 10, 90),
            ],
        )
        self.assertEqual(attribution.usage_month(db, cfg, None), [])
        self.assertEqual(attribution.usage_month(db, cfg, 2), [])
        self.assertEqual(
            attribution.usage_month(db, cfg, 1),
            [
                Entry("example.org", "example.org", 5, 55),
                Entry("unknown", "Unclassified", 13, 20),
                Entry("netflix", "Netflix", 2, 25),
            ],
        )

    def test_monthly_ranking_uses_metered_services_when_sites_overlap_or_exceed_ledger(self):
        db, cfg = self.db, self.cfg
        self.record()
        self.record(device=2, stamp=MIDNIGHT)
        self.record(stamp=datetime.fromisoformat(cfg["end"]))
        self.record(2, 3)
        attach(db, 1, 1, START, {"youtube": (3, 19)})
        attach(db, 1, 2, MIDNIGHT, {"youtube": (2, 10)})
        attach(db, 1, 1, datetime.fromisoformat(cfg["end"]), {"steam": (10, 35)})
        attach(db, 2, 3, START, {"steam": (10, 35)})
        db.execute("UPDATE devices SET revoked=1 WHERE id=2")
        db.execute(
            "INSERT INTO personal_sites(patrol,cycle,person,domain,uploaded,downloaded) VALUES(1,?,1,'youtube.com',5,29)",
            (cfg["start"],),
        )
        account = db.execute("SELECT * FROM accounts WHERE id=1").fetchone()
        balance = state.balance(db, cfg, account)
        expected = [Entry("unknown", "Unclassified", 15, 41), Entry("youtube", "YouTube", 5, 29)]
        self.assertEqual(attribution.usage_month(db, cfg, 1, balance=balance), expected)
        db.execute("UPDATE personal_sites SET uploaded=21")
        self.assertEqual(attribution.usage_month(db, cfg, 1), expected)

    def test_repeated_hour_and_partial_days_have_matching_device_and_service_totals(self):
        # Pacific clocks repeat 01:30 on November 3, 2024. Exclude both outer readings.
        start = datetime(2024, 11, 3, 6, 30, tzinfo=UTC)
        end = start + timedelta(hours=26)
        cfg = dict(self.cfg, start=start.isoformat(), end=end.isoformat())
        for offset in (-1, 0, 2, 3, 25.5, 26):
            stamp = start + timedelta(hours=offset)
            self.record(stamp=stamp)
            attach(self.db, 1, 1, stamp, {"netflix": (10, 35)})
        result = state.breakdown(self.db, cfg, 1)
        self.assertEqual(result["devices"], {1: 180})
        services = breakdown(self.db, cfg, 1)
        self.assertEqual(services[None][0].total, 180)
        for day, total in ((2, 45), (3, 90), (4, 45)):
            key = date(2024, 11, day)
            self.assertEqual(result["days"][key]["total"], total)
            self.assertEqual(services[key][0].total, total)

    def test_exact_retry_and_conflict_preserve_ledger_and_estimates(self):
        self.record()
        db = self.db
        before = state.totals(db, self.cfg)
        amounts = {"instagram": (2, 30), "unknown": (1, 1)}
        self.assertTrue(attach(db, 1, 1, START, amounts))
        attribution.initialize(db)
        equivalent = START.astimezone(timezone(timedelta(hours=-8)))
        self.assertFalse(attach(db, 1, 1, equivalent, dict(reversed(amounts.items()))))
        for conflict in ({"instagram": (2, 30)}, {"youtube": (1, 2)}, {"instagram": (2, 32)}):
            with self.assertRaisesRegex(ValueError, "Conflicting"):
                attach(db, 1, 1, START, conflict)
        self.assertEqual(state.totals(db, self.cfg), before)
        self.assertEqual(
            breakdown(db, self.cfg, 1)[None],
            [Entry("instagram", "Instagram", 2, 30), Entry("unknown", "Unclassified", 8, 5)],
        )

    def test_upgrade_preserves_untagged_history_and_exact_large_counters(self):
        maximum = 2**63 - 1
        self.record(up=maximum, down=maximum)
        self.db.execute("DROP TABLE service_usage")
        self.db.execute("PRAGMA user_version=4")
        self.db.commit()
        state.init()
        state.init()
        with state.database(write=True) as db:
            result = breakdown(db, self.cfg, 1)
            self.assertEqual(result[None], [Entry("unknown", "Unclassified", maximum, maximum)])
            attach(db, 1, 1, START, {"netflix": (maximum, maximum)})
            self.assertEqual(breakdown(db, self.cfg, 1)[None][0].total, 2 * maximum)
            with patch.dict(attribution.LABELS, {"unknown": "Unclassified"}, clear=True):
                self.assertEqual(breakdown(db, self.cfg, 1), result)

    def test_requires_exact_usage_identity_timestamp_and_counts_in_each_direction(self):
        self.record()
        db = self.db
        for key in (
            (2, 1, START),
            (1, 2, START),
            (True, 1, START),
            (1, 1.0, START),
            (1, 1, START.replace(tzinfo=None)),
            (1, 1, START + timedelta(microseconds=1)),
        ):
            with self.subTest(key=key), self.assertRaises(ValueError):
                attach(db, *key, {"facebook": (1, 1)})
        for amounts in (
            None,
            {},
            {"private.example": (2, 4)},
            {"facebook": (4,)},
            {"facebook": (2, 1), "youtube": (9, 0)},
            {"facebook": (0, 15), "unknown": (0, 21)},
            {"youtube": (0, 0)},
            {"youtube": (1.0, 2)},
            {"youtube": (True, 0)},
            {"youtube": (1, -1)},
            {"youtube": (0, 2**63)},
        ):
            with self.subTest(amounts=amounts), self.assertRaises(ValueError):
                attach(db, 1, 1, START, amounts)
        self.assertIsNone(db.execute("SELECT 1 FROM service_usage").fetchone())
        self.assertEqual(
            breakdown(db, self.cfg, 1)[None], [Entry("unknown", "Unclassified", 10, 35)]
        )

    def test_failed_write_can_retry_and_parent_deletion_removes_estimates(self):
        self.record()
        db = self.db
        db.execute("""CREATE TEMP TRIGGER fail BEFORE INSERT ON service_usage
                      WHEN NEW.service='youtube' BEGIN SELECT RAISE(ABORT,'failed'); END""")
        amounts = {"facebook": (0, 1), "youtube": (10, 34)}
        with self.assertRaises(sqlite3.IntegrityError):
            attach(db, 1, 1, START, amounts)
        self.assertIsNone(db.execute("SELECT 1 FROM service_usage").fetchone())
        db.execute("DROP TRIGGER fail")
        self.assertTrue(attach(db, 1, 1, START, amounts))
        self.assertEqual([e.key for e in breakdown(db, self.cfg, 1)[None]], ["youtube", "facebook"])
        db.execute("DELETE FROM usage")
        self.assertIsNone(db.execute("SELECT 1 FROM service_usage").fetchone())
        self.assertEqual(breakdown(db, self.cfg, 1), {None: []})

    def test_account_scope_and_provider_dates_across_reset_and_daylight_saving(self):
        db = self.db
        for outside in (START - timedelta(microseconds=1), datetime.fromisoformat(self.cfg["end"])):
            self.record(stamp=outside)
            attach(db, 1, 1, outside, {"facebook": (10, 35)})
        self.record(2, 3, MIDNIGHT)
        attach(db, 2, 3, MIDNIGHT, {"facebook": (10, 35)})
        self.record()
        self.record(stamp=MIDNIGHT - timedelta(seconds=1))
        self.record(stamp=MIDNIGHT)
        self.record(device=2, stamp=MIDNIGHT + timedelta(hours=2))
        attach(db, 1, 1, MIDNIGHT, {"youtube": (5, 21), "whatsapp": (4, 4)})
        attach(db, 1, 2, MIDNIGHT + timedelta(hours=2), {"youtube": (1, 31)})
        db.execute("UPDATE devices SET revoked=1 WHERE id=2")
        daily = state.breakdown(db, self.cfg, 1)["days"]
        queries = []
        db.execute("PRAGMA query_only=ON")
        db.set_trace_callback(queries.append)
        result = breakdown(db, self.cfg, 1, daily=daily)
        self.assertEqual(len(queries), 1)
        self.assertEqual(result, breakdown(db, self.cfg, 1))
        self.assertEqual(
            set(result), {None, date(2024, 2, 29), date(2024, 3, 9), date(2024, 3, 10)}
        )
        self.assertEqual(
            result[date(2024, 3, 10)],
            [
                Entry("youtube", "YouTube", 6, 52),
                Entry("unknown", "Unclassified", 10, 14),
                Entry("whatsapp", "WhatsApp", 4, 4),
            ],
        )
        self.assertEqual(result[None][0], Entry("unknown", "Unclassified", 30, 84))
        for day, totals in daily.items():
            self.assertEqual(sum(item.total for item in result[day]), totals["total"])
        self.assertEqual(sum(item.total for item in result[None]), 4 * 45)

    def test_generated_crew_have_estimates_and_removing_them_preserves_real_rows(self):
        db = self.db
        self.record()
        attach(db, 1, 1, START, {"whatsapp": (10, 35)})
        samples.create(db, self.cfg, "operator")
        for account in db.execute(
            "SELECT * FROM accounts WHERE is_sample=1 AND person IS NOT NULL"
        ):
            entries = breakdown(db, self.cfg, account["person"])[None]
            self.assertIn("unknown", {entry.key for entry in entries})
            self.assertGreater(len(entries), 2)
            self.assertEqual(
                sum(e.total for e in entries), state.balance(db, self.cfg, account)["used"]
            )
        samples.clear(db, self.cfg, "operator")
        self.assertEqual(db.execute("SELECT count(*) FROM service_usage").fetchone()[0], 1)
        self.assertEqual(breakdown(db, self.cfg, 1)[None], [Entry("whatsapp", "WhatsApp", 10, 35)])
