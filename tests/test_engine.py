"""Accounting and lab controller tests without any kernel or network access."""

import os
import unittest
from dataclasses import replace
from datetime import datetime
from tempfile import TemporaryDirectory
from unittest.mock import Mock, patch

from libertybridge import collector, samples, state
from libertybridge.engine import Engine, Reading
from libertybridge.grants import Device, Policy
from tools import bridge_rules as rules

TOKEN = "a" * 32
PHONE = Device("02:00:00:00:00:01", 1, 100, 1024)
LAPTOP = Device("02:00:00:00:00:02", 2, 100, 1024)
PEERS = {PHONE.mac: "203.0.113.11", LAPTOP.mac: "203.0.113.12"}


class RuleTests(unittest.TestCase):
    def build(self, *devices):
        policy = Policy(("192.0.2.0/24",), (), devices)
        return rules.compile_policy(TOKEN, policy, PEERS, replace=True)

    def test_quota_precedes_admitted_counter_and_all_ports_start_held(self):
        base, devices = self.build(PHONE, LAPTOP)
        self.assertNotIn("add element bridge lb_test lease", base + devices)
        self.assertLess(base.index("ip daddr 192.0.2.0/24"), base.index("@lease"))
        self.assertLess(base.index("@lease"), base.index("vmap"))
        self.assertEqual(devices.count("add quota "), 1)
        self.assertEqual(devices.count('quota name "p100" counter name'), 4)
        self.assertIn("02:00:00:00:00:01 . 203.0.113.11 : goto d1", devices)
        self.assertNotIn("flush ruleset", base + devices)
        _, unlimited = self.build(replace(PHONE, remaining=None))
        self.assertNotIn("quota name", unlimited)
        self.assertEqual(unlimited.count(" accept"), 2)
        _, empty = self.build(replace(PHONE, remaining=0))
        self.assertNotIn(" accept", empty)
        self.assertIn('"quota_drop" drop', empty)

    def test_fail_before_compilation_of_conflicting_rules(self):
        for candidate in (
            replace(LAPTOP, remaining=3),
            replace(LAPTOP, mac=PHONE.mac),
            replace(LAPTOP, device=1),
            replace(LAPTOP, mac="02:00:00:00:00:03"),
            replace(LAPTOP, device=True),
            replace(LAPTOP, remaining=-1),
        ):
            with self.subTest(candidate=candidate), self.assertRaises(ValueError):
                self.build(PHONE, candidate)
        for generation, networks in (("bad", ()), (TOKEN, ("192.0.2.1/24",))):
            with self.assertRaises(ValueError):
                rules.compile_policy(generation, Policy(networks, (), ()), {}, replace=False)

    def test_counter_set_validation(self):
        def counter(name, amount=1):
            return {
                "counter": dict(
                    name=name, table=rules.TABLE, family="bridge", bytes=amount, packets=1
                )
            }

        base = [
            counter(name)
            for name in (*rules.DIAGNOSTICS, "infra_up", "infra_down", "generation_" + TOKEN)
        ]
        pairs = [counter("d1_up", 20), counter("d1_down", 32)]
        reading, info = rules.counters({"nftables": base + pairs})
        self.assertEqual(reading, Reading(TOKEN, {1: (20, 32)}, (1, 1)))
        self.assertEqual(info["blocked"], 1)
        for entries in (
            base[:-1],
            base + pairs[:1],
            base + pairs + pairs,
            base + [counter("unexpected")],
            base + [counter("generation_" + "b" * 32)],
            base + [counter("d1_up", -1), pairs[1]],
        ):
            with self.assertRaises(ValueError):
                rules.counters({"nftables": entries})


class EngineTests(unittest.TestCase):
    def setUp(self):
        work = self.enterContext(TemporaryDirectory())
        self.enterContext(patch.dict(os.environ, LIBERTYBRIDGE_DATA=work))
        state.init()
        self.backend = Mock()
        self.engine = Engine(self.backend)

    def current(self):
        with state.database() as db:
            return collector.current_generation(db)

    def test_reset_during_start_keeps_bridge_closed(self):
        with state.database() as db:
            end = datetime.fromisoformat(state.config(db)["end"])
        with patch("libertybridge.engine.datetime", wraps=datetime) as clock:
            clock.now.return_value = end
            with self.assertRaisesRegex(ValueError, "Billing cycle"):
                self.engine.start({})
        self.backend.hold.assert_called_once()
        self.backend.install.assert_not_called()
        self.assertIsNone(self.current())

    def test_recovery_and_renewal_only_after_commit(self):
        def renew(token):
            with state.database() as db:
                totals = collector.infrastructure_totals(db, state.config(db))
                self.assertEqual(totals, dict(up=10, down=11))
                self.assertEqual(collector.current_generation(db), token)

        self.backend.renew.side_effect = renew
        self.engine.start({})
        token = self.current()
        self.backend.read.return_value = Reading(token, {}, (10, 11))
        self.assertEqual(Engine(self.backend).checkpoint(), 21)
        self.backend.renew.assert_called_once_with(token)
        self.assertEqual(Engine(self.backend).stop(), 0)
        self.assertIsNone(self.current())
        self.backend.renew.assert_called_once()

    def test_lost_counters_or_installation_ack_cannot_reset_usage(self):
        self.backend.install.side_effect = TimeoutError()
        with self.assertRaises(TimeoutError):
            self.engine.start({})
        token = self.current()
        self.assertIsNotNone(token)
        self.backend.read.return_value = Reading("old", {}, (90, 2))
        with self.assertRaises(ValueError):
            self.engine.checkpoint()
        self.backend.hold.assert_called()
        self.backend.renew.assert_not_called()
        with self.assertRaises(ValueError):
            self.engine.start({})
        self.assertEqual(self.current(), token)
        self.backend.install.assert_called_once()

    def test_v5_timeline_upgrade_retains_usage_and_replaces_legacy_index(self):
        with state.database(write=True) as db:
            db.execute("CREATE INDEX time_index ON usage(stamp)")
            db.execute("DROP INDEX usage_timeline")
            db.execute("PRAGMA user_version=5")
            samples.create(db, state.config(db), "tester")
            before = db.execute("SELECT * FROM usage ORDER BY rowid").fetchall()
            self.assertTrue(before)
        state.init()
        state.init()
        with state.database() as db:
            self.assertEqual(before, db.execute("SELECT * FROM usage ORDER BY rowid").fetchall())
            self.assertFalse(db.execute("PRAGMA index_info(time_index)").fetchall())
            self.assertEqual(
                [row[2] for row in db.execute("PRAGMA index_info(usage_timeline)")],
                ["stamp", "uploaded", "downloaded"],
            )
            self.assertEqual(db.execute("PRAGMA user_version").fetchone()[0], 15)

    def test_migrate_v3_without_changing_portal_settings(self):
        with state.database(write=True) as db:
            before = state.config(db)
            for name in (
                "collector_ids",
                "collector_head",
                "collector_devices",
                "infrastructure_usage",
            ):
                db.execute("DROP TABLE " + name)
            db.execute("PRAGMA user_version=3")
        state.init()
        state.init()
        with state.database() as db:
            cfg = state.config(db)
            self.assertEqual(
                (before["vessel"], before["patrol"], before["plan"]),
                (cfg["vessel"], cfg["patrol"], cfg["plan"]),
            )
            self.assertEqual(db.execute("PRAGMA user_version").fetchone()[0], 15)
            self.assertIsNone(collector.current_generation(db))
            self.assertEqual(collector.infrastructure_totals(db, cfg), dict(up=0, down=0))
