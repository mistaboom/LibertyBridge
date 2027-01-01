"""Shared daily internet permissions over the existing transactional ledger."""

import json
import unittest
from dataclasses import asdict
from datetime import UTC, datetime, timedelta
from unittest.mock import patch

from isolated_state import fresh_state

from libertybridge import daily_budget, grants, live_meter, state, traffic, traffic_runtime
from libertybridge.billing import Plan
from tools.ledger_stress import Clock, fixture

PHONE = (7, "00:00:5e:00:53:01", "192.0.2.10")
LAPTOP = (7, "00:00:5e:00:53:02", "192.0.2.11")
OTHER = (7, "00:00:5e:00:53:03", "192.0.2.12")
SCHEDULE = dict(enabled="yes", reset_time="06:30", zone="UTC")


class DailyBudgetTests(unittest.TestCase):
    def setUp(self):
        fresh_state(self)
        self.enterContext(patch.object(state, "datetime", Clock))
        Clock.instant = datetime(2024, 1, 29, 6, 10, tzinfo=UTC)
        fixture(2, 2, 0, 4500)
        self.db = self.enterContext(state.database(write=True))
        plan = Plan(zone="UTC", day=1, hour=6, minute=30)
        self.db.execute("UPDATE settings SET plan=?", (json.dumps(asdict(plan)),))
        self.db.execute("INSERT INTO policy VALUES(1,'network','192.0.2.0/24','Lab')")
        self.db.executemany(
            "INSERT INTO traffic_links VALUES(?,?,?,?)",
            ((i, *address) for i, address in enumerate((PHONE, LAPTOP, OTHER), 1)),
        )
        self.policy = traffic.policy(self.db)
        self.record((450, 50))
        self.advance(1)
        self.save()

    def advance(self, minutes):
        Clock.instant += timedelta(minutes=minutes)

    def account(self):
        return self.db.execute("SELECT * FROM accounts WHERE id=1").fetchone()

    def save(self, **changes):
        daily_budget.save(self.db, state.config(self.db), self.account(), SCHEDULE | changes)

    def status(self):
        cfg = state.config(self.db)
        account = self.account()
        return daily_budget.status(self.db, cfg, account, state.balance(self.db, cfg, account))

    def record(self, phone, laptop=None):
        cfg = state.config(self.db)
        readings = {(*PHONE, "unknown"): phone}
        if laptop:
            readings[(*LAPTOP, "youtube")] = laptop
        owners = traffic.bindings(self.db, cfg, *self.policy)
        live_meter.record(self.db, cfg, readings, *self.policy, owners)

    def allowed(self):
        return set(traffic.allowed(self.db, state.config(self.db), *self.policy))

    def test_single_attachment_budget_matches_full_grant_without_other_schedules(self):
        self.db.execute("UPDATE accounts SET quota_mode='standard' WHERE id=2")
        other = self.db.execute("SELECT * FROM accounts WHERE id=2").fetchone()
        cfg = state.config(self.db)
        daily_budget.save(self.db, cfg, other, SCHEDULE | {"zone": "Asia/Tokyo"})
        self.assertEqual(set(daily_budget.periods(self.db, cfg, account=1)), {1})

        def check(peer):
            return set(traffic.allowed(self.db, cfg, *self.policy, attachment=peer))

        with patch.object(daily_budget, "_period", wraps=daily_budget._period) as period:
            self.assertEqual(check(PHONE), {PHONE})
            self.assertEqual(period.call_count, 1)
            period.reset_mock()
            self.assertEqual(self.allowed(), {PHONE, LAPTOP, OTHER})
            self.assertEqual(period.call_count, 2)  # Shared by the phone and laptop.
        self.record((250, 750))
        self.assertEqual(check(LAPTOP), set())
        self.assertEqual(check(OTHER), self.allowed())
        self.assertEqual(self.allowed(), {OTHER})

    def test_controller_withdraws_and_renews_only_in_quota_mode(self):
        self.record((250, 750))
        self.db.execute("UPDATE traffic_state SET capture=unixepoch()")
        self.db.commit()
        ports = traffic_runtime.Ports("lan", "wan", (), "192.0.2.1")
        with patch.object(traffic_runtime, "traffic_rules") as gate:
            gate.current.return_value = "monitor"
            traffic_runtime.reconcile(ports)
            gate.apply.assert_not_called()
            with state.database(write=True) as db:
                db.execute("UPDATE traffic_state SET requested='quota',capture=unixepoch()")
            gate.current.return_value = "quota"
            traffic_runtime.reconcile(ports)
            self.assertEqual(gate.apply.call_args.args[4], (OTHER,))
            self.advance(19)
            traffic_runtime.reconcile(ports)
            self.assertCountEqual(gate.apply.call_args.args[4], (PHONE, LAPTOP, OTHER))
            self.assertEqual(gate.verify_grants.call_count, 2)

    def test_common_limit_inside_hour_through_exact_reset_and_manual_pause(self):
        self.assertEqual(self.status()["limit"], 1000)  # Remaining 4000 over four periods.
        self.advance(1)
        self.record((400, 199), (250, 150))
        self.assertEqual(self.status()["left"], 1)
        with patch.object(state, "totals", wraps=state.totals) as totals:
            self.assertEqual(self.allowed(), {PHONE, LAPTOP, OTHER})
            self.assertEqual(totals.call_count, 2)  # Cycle and day, once per limited person.
        macs = {PHONE[1]: 1, LAPTOP[1]: 2}
        self.assertEqual([d.remaining for d in grants.freeze(self.db, macs).devices], [1, 1])
        self.advance(1)
        self.record((0, 1))
        self.assertEqual(self.allowed(), {OTHER})
        self.assertEqual([d.remaining for d in grants.freeze(self.db, macs).devices], [0, 0])
        self.assertTrue(self.status()["exhausted"])
        self.advance(1)
        self.save()  # A refresh or duplicate submission cannot mint another allowance.
        self.assertEqual(self.allowed(), {OTHER})
        self.assertEqual(self.db.execute("SELECT sum(paused) FROM devices").fetchone()[0], 0)
        self.db.execute("UPDATE devices SET paused=1 WHERE id=2")
        self.advance(16)
        self.assertEqual(self.allowed(), {PHONE, OTHER})
        self.assertEqual(self.status()["used"], 0)
        self.record((17, 2))
        self.assertEqual(self.status()["left"], 981)
        self.assertEqual(state.totals(self.db, state.config(self.db), 1), dict(up=1117, down=402))
        rows = self.db.execute("SELECT stamp FROM usage WHERE device=1 ORDER BY stamp")
        self.assertEqual([row[0][11:16] for row in rows], ["06:10", "06:12", "06:30"])

    def test_unused_data_overshoot_allowance_edits_and_new_cycle(self):
        self.advance(1)
        self.record((50, 50))
        self.advance(18)
        self.assertEqual(self.status()["limit"], 1300)
        self.record((1200, 110))  # Last controller poll crossed the daily limit.
        self.assertEqual(self.allowed(), {OTHER})
        self.advance(1440)
        self.assertEqual(self.status()["limit"], 1295)
        self.db.execute("UPDATE accounts SET custom_bytes=1910 WHERE id=1")
        self.assertEqual(self.allowed(), {OTHER})
        self.advance(1440)
        self.assertEqual(self.allowed(), {OTHER})
        self.advance(1440)
        self.assertEqual(self.status()["limit"], 1910 // 29)
        self.assertEqual(self.allowed(), {PHONE, LAPTOP, OTHER})

    def test_edits_use_remaining_bytes_and_never_override_other_holds(self):
        self.record((600, 500))
        self.assertEqual(self.allowed(), {OTHER})
        self.advance(2)
        self.save(reset_time="06:45")
        self.assertEqual(self.status()["limit"], 2900 // 4)
        self.assertEqual(self.status()["used"], 0)
        self.record((725, 0))
        self.assertEqual(self.allowed(), {OTHER})
        self.db.execute("UPDATE accounts SET status='suspended' WHERE id=1")
        daily_budget.save(self.db, state.config(self.db), self.account(), {})
        self.assertEqual(self.allowed(), {OTHER})
        self.db.execute("UPDATE accounts SET status='active' WHERE id=1")
        self.assertEqual(self.allowed(), {PHONE, LAPTOP, OTHER})
        self.assertEqual(
            state.balance(self.db, state.config(self.db), self.account())["left"], 2175
        )

    def test_unlimited_and_archive(self):
        self.record((2100, 500))
        self.db.execute("UPDATE accounts SET quota_mode='unlimited' WHERE id=1")
        self.assertEqual(self.allowed(), {PHONE, LAPTOP, OTHER})
        self.assertIsNone(self.status()["limit"])
        self.db.execute("UPDATE accounts SET status='archived' WHERE id=1")
        self.assertFalse(self.db.execute("SELECT * FROM daily_budgets").fetchall())
        self.assertEqual(self.allowed(), {OTHER})

    def test_existing_installation_starts_opted_out(self):
        for version in (24, 25):
            with self.subTest(version=version):
                self.db.execute("DROP TRIGGER daily_budget_archive")
                self.db.execute("DROP TABLE daily_budgets")
                self.db.execute(f"PRAGMA user_version={version}")
                self.db.commit()
                state.init()
                state.init()
                with state.database() as db:
                    current = db.execute("PRAGMA user_version").fetchone()[0]
                    self.assertEqual(current, state.SCHEMA_VERSION)
                    self.assertFalse(db.execute("SELECT * FROM daily_budgets").fetchall())
                    self.assertEqual(state.totals(db, state.config(db), 1), dict(up=450, down=50))
                    self.assertEqual(db.execute("SELECT count(*) FROM acceptance").fetchone()[0], 2)
