"""Unclassified collector storage with a disposable application clock and backend."""

import json
import os
import sqlite3
import unittest
from dataclasses import asdict, replace
from datetime import UTC, datetime, timedelta
from tempfile import TemporaryDirectory
from unittest.mock import patch

from libertybridge import attribution, collector, daily_budget, engine, meter, pace, state
from tools.ledger_stress import Clock, Counters, fixture


class HourlyTests(unittest.TestCase):
    def setUp(self):
        folder = self.enterContext(TemporaryDirectory())
        self.enterContext(patch.dict(os.environ, LIBERTYBRIDGE_DATA=folder))
        self.enterContext(patch.object(state, "datetime", Clock))
        self.enterContext(patch.object(engine, "datetime", Clock))
        Clock.instant = datetime(2024, 2, 1, 18, 10, tzinfo=UTC)
        state.init()
        self.bindings = fixture(1, 2, 0, 10**6)
        self.backend = Counters()
        self.agent = engine.Engine(self.backend, aggregate=True)

    def charge(self, delta=(1, 2), laptop=(0, 0), *, seconds=1, close=False):
        Clock.instant += timedelta(seconds=seconds)
        self.backend.advance({1: delta, 2: laptop}, (0, 0))
        self.assertEqual(self.agent.checkpoint(close=close), sum(delta) + sum(laptop))

    def rows(self):
        with state.database() as db:
            return [
                tuple(row)
                for row in db.execute("SELECT uploaded,downloaded FROM usage ORDER BY stamp,device")
            ]

    def test_merges_by_device_and_hour_but_only_within_one_controller_and_generation(self):
        self.agent.start(self.bindings)
        self.charge((1, 2), (3, 4))
        self.charge((5, 6), (7, 8))
        self.assertEqual(self.rows(), [(6, 8), (10, 12)])
        self.assertEqual(self.agent.checkpoint(), 0)
        self.charge(seconds=3600)
        self.charge()
        self.agent = engine.Engine(self.backend, aggregate=True)
        self.assertEqual(self.agent.checkpoint(), 0)
        self.charge()
        self.charge(close=True)
        self.agent.start(self.bindings)
        self.charge()
        self.assertEqual(self.rows(), [(6, 8), (10, 12), (2, 4), (2, 4), (1, 2)])

    def test_personal_budget_splits_a_merged_hour_at_the_selected_minute(self):
        with state.database(write=True) as db:
            person = db.execute("SELECT * FROM accounts WHERE id=1").fetchone()
            daily_budget.save(
                db, state.config(db), person, dict(enabled="yes", reset_time="18:15", zone="UTC")
            )
        self.agent.start(self.bindings)
        self.charge(seconds=10)
        self.charge(seconds=289)
        self.charge(seconds=1)
        self.charge(seconds=30)
        self.assertEqual(self.rows(), [(2, 4), (2, 4)])

    def test_calendar_midnight_and_provider_checkpoints_inside_one_utc_hour(self):
        with state.database(write=True) as db:
            plan = replace(
                state.config(db)["plan"], zone="Asia/Kathmandu", day=20, hour=0, minute=16
            )
            db.execute("UPDATE settings SET plan=?", (json.dumps(asdict(plan)),))
        self.agent.start(self.bindings)
        for minute in (13, 15, 20, 31, 32, 33):
            self.charge(seconds=(minute - Clock.instant.minute) * 60)
        # Midnight = 18:15 UTC, configured daily checkpoint = 18:31 UTC inclusive.
        self.assertEqual(self.rows(), [(1, 2), (3, 6), (2, 4)])
        with state.database() as db:
            cfg = state.config(db)
            days = state.breakdown(db, cfg, 1)["days"]
            self.assertEqual([d["total"] for d in days.values()], [15, 3])
            report = pace.report(db, cfg, sample=False, now=Clock.instant)
            self.assertEqual(report.points[-2].used, 12)
            self.assertEqual(report.used, 18)

    def test_exact_mode_preserves_historical_queries(self):
        self.agent = engine.Engine(self.backend)
        self.agent.start(self.bindings)
        self.charge()
        first = Clock.instant
        self.charge()
        self.assertEqual(self.rows(), [(1, 2), (1, 2)])
        with state.database() as db:
            report = pace.report(db, state.config(db), sample=False, now=first)
            self.assertEqual(report.used, 3)

    def test_never_overwrites_classified_rows(self):
        self.agent.start(self.bindings)
        self.charge()
        with state.database(write=True) as db:
            attribution.attach(db, 1, 1, Clock.instant, {"youtube": (1, 1)})
        self.charge()
        self.charge()
        self.assertEqual(self.rows(), [(1, 2), (2, 4)])
        with state.database() as db:
            entries = attribution.breakdown(db, state.config(db), 1)[None]
            self.assertEqual({e.key: e.total for e in entries}, {"youtube": 2, "unknown": 7})

    def test_independent_collision_rolls_back_all_devices_including_merges(self):
        self.agent.start(self.bindings)
        self.charge((1, 2), (1, 2))
        previous = Clock.instant
        with state.database(write=True) as db:
            meter.import_usage(db, [meter.Sample(1, 2, previous + timedelta(seconds=1), 1, 2)])
        with self.assertRaisesRegex(ValueError, "already exists"):
            self.charge((1, 2), (1, 2))
        self.assertEqual(self.rows(), [(1, 2), (1, 2), (1, 2)])
        self.assertTrue(self.backend.held)
        with state.database() as db:
            self.assertEqual(
                db.execute("SELECT stamp FROM collector_head").fetchone()[0], previous.isoformat()
            )

    def test_overflow_never_commits_or_renews(self):
        self.agent.start(self.bindings)
        self.charge((2**63 - 2, 0), (1, 0))
        with self.assertRaisesRegex(sqlite3.OperationalError, "integer overflow"):
            self.charge((1, 0))
        self.assertEqual(self.rows(), [(2**63 - 2, 0), (1, 0)])
        self.assertTrue(self.backend.held)

    def test_rollback_before_publishing_hints(self):
        self.agent.start(self.bindings)
        self.charge()
        with state.database(write=True) as db:
            db.execute("""CREATE TRIGGER abort_checkpoint BEFORE UPDATE ON collector_head
                          BEGIN SELECT RAISE(ABORT,'aborted'); END""")
        with self.assertRaisesRegex(sqlite3.IntegrityError, "aborted"):
            self.charge()
        self.assertTrue(self.backend.held)
        self.assertEqual(self.rows(), [(1, 2)])
        with state.database(write=True) as db:
            db.execute("DROP TRIGGER abort_checkpoint")
        self.assertEqual(self.agent.stop(), 3)
        self.assertEqual(self.rows(), [(2, 4)])
        with state.database() as db:
            self.assertIsNone(collector.current_generation(db))

    def test_recheck_authority_for_each_checkpoint(self):
        self.agent.start(self.bindings)
        self.charge()
        with state.database(write=True) as db:
            db.execute("UPDATE devices SET paused=1")
        with self.assertRaisesRegex(ValueError, "eligible"):
            self.charge()
        self.assertTrue(self.backend.held)
        self.assertEqual(self.rows(), [(1, 2)])
