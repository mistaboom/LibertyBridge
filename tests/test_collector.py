"""Cumulative accounting in an isolated installation with two registrations."""

import os
import sqlite3
import unittest
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime, timedelta, timezone
from tempfile import TemporaryDirectory
from unittest.mock import patch

from libertybridge import accounts, collector, meter, state

START = datetime(2024, 2, 1, tzinfo=UTC)
T1 = START + timedelta(seconds=1)
T2 = START + timedelta(seconds=2)
RESET = datetime(2024, 3, 1, tzinfo=UTC)
GEN = "bridge-1"


class CollectorTests(unittest.TestCase):
    def setUp(self):
        directory = self.enterContext(TemporaryDirectory())
        self.enterContext(patch.dict(os.environ, LIBERTYBRIDGE_DATA=directory))
        self.clock = self.enterContext(patch.object(state, "datetime", wraps=datetime))
        self.clock.now.return_value = START
        state.init()
        with state.database(write=True) as db:
            cfg = state.config(db)
            pending = accounts.insert_pending(
                db, cfg, dict(first_name="Test", last_name="Operator", username="fixture"), None
            )
            accounts.accept(
                db,
                pending,
                cfg["terms"],
                dict(agree="yes", version="1", method="typed", typed="Test Operator"),
            )
            uid = pending["id"]
            accounts.review(db, cfg, "tester", dict(id=uid, action="approve", verified="yes"))
            person = db.execute("SELECT person FROM accounts WHERE id=?", (uid,)).fetchone()[0]
            self.phone = accounts.bind_browser(db, uid, "one", "Phone")
            self.laptop = accounts.bind_browser(db, uid, "two", "Laptop")
            self.bindings = {self.phone: person, self.laptop: person}
            self.readings = {self.phone: (11, 7), self.laptop: (5, 3)}
            self.empty = {self.phone: (0, 0), self.laptop: (0, 0)}

    def test_restart_retries_rotation_and_infrastructure(self):
        with state.database(write=True) as db:
            collector.begin(db, GEN, self.bindings, START)
            self.assertEqual(
                collector.ingest(db, GEN, self.readings, T1, infrastructure=(8, 4)), 38
            )
        state.init()
        with state.database(write=True) as db:
            collector.initialize(db)
            self.assertEqual(collector.current_generation(db), GEN)
            with self.assertRaises(ValueError):
                collector.begin(db, "new", self.bindings, T1)
            same = T1.astimezone(timezone(timedelta(hours=-8)))
            self.assertEqual(
                collector.ingest(db, GEN, self.readings, same, infrastructure=(8, 4)), 0
            )
            extra = dict(self.readings)
            extra[self.phone] = (15, 8)
            self.assertEqual(collector.finish(db, GEN, extra, T2, infrastructure=(9, 4)), 6)
            self.assertEqual(collector.finish(db, GEN, extra, T2, infrastructure=(9, 4)), 0)
            self.assertIsNone(collector.current_generation(db))
            with self.assertRaises(ValueError):
                collector.ingest(db, GEN, extra, T2, infrastructure=(9, 4))
            collector.begin(db, "new", {}, T2)
            with self.assertRaises(ValueError):
                collector.finish(db, GEN, extra, T2, infrastructure=(9, 4))
            last = T2 + timedelta(seconds=1)
            self.assertEqual(collector.finish(db, "new", {}, last, infrastructure=(3, 5)), 8)
            with self.assertRaises(ValueError):
                collector.begin(db, GEN, self.bindings, last)
            cfg = state.config(db)
            self.assertEqual(state.totals(db, cfg), dict(up=20, down=11))
            self.assertEqual(collector.infrastructure_totals(db, cfg), dict(up=12, down=9))
            self.assertEqual(db.execute("SELECT count(*) FROM usage").fetchone()[0], 3)

    def test_patrol_changes_preserve_cycle_totals_and_scope_each_infrastructure_delta(self):
        with state.database(write=True) as db:
            collector.begin(db, GEN, {}, START)
            collector.finish(db, GEN, {}, T1, infrastructure=(1, 9))
            db.execute("UPDATE settings SET patrol=42")
            collector.begin(db, "second", {}, T1)
            collector.ingest(db, "second", {}, T2, infrastructure=(20, 30))
            collector.finish(db, "second", {}, T2, infrastructure=(20, 30))
            cfg = state.config(db)
            self.assertEqual(collector.infrastructure_totals(db, cfg), dict(up=21, down=39))
            self.assertEqual(state.totals(db, cfg), dict(up=0, down=0))
            owners = db.execute("SELECT stamp,patrol FROM infrastructure_patrols ORDER BY stamp")
            self.assertEqual(
                [tuple(row) for row in owners], [(T1.isoformat(), 1), (T2.isoformat(), 42)]
            )
            db.execute("DELETE FROM infrastructure_usage WHERE stamp=?", (T1.isoformat(),))
            self.assertEqual(
                db.execute("SELECT patrol FROM infrastructure_patrols").fetchone()[0], 42
            )
            self.assertIsNone(db.execute("PRAGMA foreign_key_check").fetchone())

    def test_legacy_infrastructure_requires_direct_evidence_of_patrol_ownership(self):
        with state.database(write=True) as db:
            collector.begin(db, GEN, {}, START)
            collector.ingest(db, GEN, {}, T1, infrastructure=(1, 9))
            collector.finish(db, GEN, {}, T2, infrastructure=(3, 12))
            db.execute("UPDATE settings SET patrol=42")
            db.execute("DROP TABLE infrastructure_patrols")
            db.execute("PRAGMA user_version=4")
        state.init()
        with state.database(write=True) as db:
            owners = db.execute("SELECT stamp,patrol FROM infrastructure_patrols")
            self.assertEqual([tuple(row) for row in owners], [(T2.isoformat(), 1)])
            collector.migrate_patrols(db)
            self.assertEqual(
                db.execute("SELECT count(*) FROM infrastructure_patrols").fetchone()[0], 1
            )
            self.assertEqual(
                collector.infrastructure_totals(db, state.config(db)), dict(up=3, down=12)
            )

    def test_legacy_boundary_at_new_generation_start_cannot_claim_previous_delta(self):
        with state.database(write=True) as db:
            collector.begin(db, GEN, {}, START)
            collector.finish(db, GEN, {}, T1, infrastructure=(1, 9))
            db.execute("UPDATE settings SET patrol=42")
            collector.begin(db, "second", {}, T1)
            db.execute("DROP TABLE infrastructure_patrols")
            collector.migrate_patrols(db)
            self.assertIsNone(db.execute("SELECT 1 FROM infrastructure_patrols").fetchone())
            self.assertEqual(
                collector.infrastructure_totals(db, state.config(db)), dict(up=1, down=9)
            )

    def test_invalid_or_partial_readings_leave_checkpoints_intact(self):
        with state.database(write=True) as db:
            for name, bindings, stamp in (
                ("", self.bindings, START),
                ("# invalid", self.bindings, START),
                (GEN, self.bindings, datetime.now()),
                (GEN, self.bindings, datetime.now(UTC) + timedelta(days=1)),
                (GEN, {True: 1}, START),
                (GEN, {self.phone: False}, START),
                (GEN, {self.phone: 27}, START),
                (GEN, {**self.bindings, 999: 1}, START),
                (GEN, [(1, 1), (1, 2)], START),
            ):
                with self.subTest(bindings=bindings, stamp=stamp), self.assertRaises(ValueError):
                    collector.begin(db, name, bindings, stamp)
            collector.begin(db, GEN, self.bindings, START)
            self.assertEqual(collector.ingest(db, GEN, self.readings, T1), 26)
            bad = [
                (GEN, self.readings, START),
                ("wrong", self.readings, T2),
                (GEN, {}, T2),
                (GEN, {**self.readings, 123: (0, 0)}, T2),
                (GEN, {self.phone: (14, 8), self.laptop: (5, 4)}, T1),
                (GEN, [(self.phone, (11, 7)), (self.phone, (11, 7))], T2),
            ]
            for pair in [(5, 2), (4, 3), (-1, 3), (True, 4), (80.2, 3), (2**63, 3), (5,), [5, 3]]:
                bad.append((GEN, {self.phone: (14, 8), self.laptop: pair}, T2))
            for generation, readings, stamp in bad:
                with self.subTest(readings=readings), self.assertRaises(ValueError):
                    collector.finish(db, generation, readings, stamp)
            self.assertEqual(collector.finish(db, GEN, self.readings, T1), 0)
            self.assertEqual(state.totals(db, state.config(db)), dict(up=16, down=10))

    def test_cross_cycle_needs_a_drained_generation(self):
        with state.database(write=True) as db:
            collector.begin(db, GEN, self.bindings, START)
            for readings, infra in ((self.readings, (0, 0)), (self.empty, (0, 3))):
                with self.assertRaisesRegex(ValueError, "billing cycle"):
                    collector.finish(db, GEN, readings, RESET, infrastructure=infra)
            prev = RESET - timedelta(microseconds=1)
            collector.finish(db, GEN, self.readings, prev, infrastructure=(7, 4))
            old = state.config(db)
            self.clock.now.return_value = RESET
            cfg = state.config(db)
            collector.begin(db, "next", self.bindings, RESET)
            collector.finish(
                db, "next", {self.phone: (1, 2), self.laptop: (0, 0)}, RESET + timedelta(seconds=1)
            )
            self.assertEqual(state.totals(db, cfg), dict(up=1, down=2))
            self.assertEqual(state.totals(db, old), dict(up=16, down=10))
            self.assertEqual(collector.infrastructure_totals(db, cfg), dict(up=0, down=0))
            self.assertEqual(collector.infrastructure_totals(db, old), dict(up=7, down=4))

    def test_undrained_grants_do_not_accept_usage_after_revocation(self):
        for change in (
            "UPDATE devices SET paused=1 WHERE name='Laptop'",
            "UPDATE devices SET revoked=1",
            "UPDATE accounts SET status='suspended'",
            "UPDATE settings SET patrol=2",
            "INSERT INTO terms SELECT 2,vessel,body,published FROM terms",
        ):
            with self.subTest(change=change), self.assertRaises(ValueError):
                with state.database(write=True) as db:
                    collector.begin(db, GEN, self.bindings, START)
                    db.execute(change)
                    collector.finish(db, GEN, self.readings, T1, infrastructure=(7, 1))

    def test_interruption_rolls_back_usage_and_checkpoints(self):
        with state.database(write=True) as db:
            collector.begin(db, GEN, self.bindings, START)
        with self.assertRaises(OSError):
            with state.database(write=True) as db:
                collector.finish(db, GEN, self.readings, T1, infrastructure=(4, 7))
                raise OSError("shutdown before commit")
        with state.database(write=True) as db:
            db.execute("""CREATE TEMP TRIGGER interrupt BEFORE UPDATE ON collector_head
                          BEGIN SELECT RAISE(ABORT, 'stopped'); END""")
            with self.assertRaises(sqlite3.IntegrityError):
                collector.finish(db, GEN, self.readings, T1, infrastructure=(4, 7))
            self.assertEqual(state.totals(db, state.config(db)), dict(up=0, down=0))
            self.assertEqual(
                collector.infrastructure_totals(db, state.config(db)), dict(up=0, down=0)
            )
            self.assertIsNone(db.execute("SELECT 1 FROM infrastructure_patrols").fetchone())
            db.execute("DROP TRIGGER interrupt")
            self.assertEqual(
                collector.finish(db, GEN, self.readings, T1, infrastructure=(4, 7)), 37
            )

    def test_concurrent_retries_are_counted_once(self):
        with state.database(write=True) as db:
            collector.begin(db, GEN, self.bindings, START)

        def poll(_):
            with state.database(write=True) as db:
                return collector.ingest(db, GEN, self.readings, T1)

        with ThreadPoolExecutor(max_workers=2) as pool:
            self.assertEqual(sorted(pool.map(poll, range(2))), [0, 26])

    def test_independent_import_collision_stops_checkpoint(self):
        with state.database(write=True) as db:
            collector.begin(db, GEN, self.bindings, START)
            device = self.phone
            meter.import_usage(
                db, [meter.Sample(self.bindings[device], device, T1, *self.readings[device])]
            )
            with self.assertRaisesRegex(ValueError, "already exists"):
                collector.finish(db, GEN, self.readings, T1)
            self.assertEqual(state.totals(db, state.config(db)), dict(up=11, down=7))
            self.assertEqual(collector.current_generation(db), GEN)

    def test_infrastructure_regression_and_overflow_roll_back_crew_too(self):
        with state.database(write=True) as db:
            collector.begin(db, GEN, {}, START)
            collector.finish(db, GEN, {}, T1, infrastructure=(1, 2))
            collector.begin(db, "next", self.bindings, T1)
            with self.assertRaisesRegex(sqlite3.OperationalError, "overflow"):
                collector.ingest(db, "next", self.readings, T2, infrastructure=(2**63 - 1, 2))
            cfg = state.config(db)
            self.assertEqual(state.totals(db, cfg), dict(up=0, down=0))
            self.assertEqual(collector.infrastructure_totals(db, cfg), dict(up=1, down=2))
            self.assertEqual(
                collector.ingest(db, "next", self.readings, T2, infrastructure=(2, 4)), 32
            )
            with self.assertRaisesRegex(ValueError, "regression"):
                collector.finish(db, "next", self.readings, T2, infrastructure=(1, 4))

    def test_cannot_open_a_synthetic_binding_or_one_that_has_been_paused(self):
        with state.database(write=True) as db:
            db.execute("UPDATE devices SET paused=1")
            with self.assertRaises(ValueError):
                collector.begin(db, GEN, self.bindings, START)
            db.execute("UPDATE devices SET paused=0")
            db.execute("UPDATE accounts SET is_sample=1")
            db.execute("UPDATE people SET is_sample=1")
            with self.assertRaises(ValueError):
                collector.begin(db, GEN, self.bindings, START)
            self.assertIsNone(collector.current_generation(db))
