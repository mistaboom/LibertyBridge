"""Billing pace against isolated crew and infrastructure ledgers."""

import itertools
import sqlite3
import unittest
from datetime import UTC, datetime, timedelta, timezone

from libertybridge import charts, collector, pace, state
from libertybridge.billing import GB, Plan, cycle_bounds


def cycle(plan, when):
    start, end = cycle_bounds(plan, when)
    return {"plan": plan, "start": start.isoformat(), "end": end.isoformat()}


class PaceTests(unittest.TestCase):
    def setUp(self):
        self.db = sqlite3.connect(":memory:")
        self.addCleanup(self.db.close)
        self.db.row_factory = sqlite3.Row
        self.db.executescript((state.HERE / "schema.sql").read_text())
        collector.initialize(self.db)
        self.start = datetime(2024, 4, 1, tzinfo=UTC)
        self.plan = Plan(total_bytes=300 * GB, day=1, hour=0, zone="UTC")
        self.cfg = cycle(self.plan, self.start)

    def reading(self, stamp, sample=False):
        return pace.report(self.db, self.cfg, now=stamp, sample=sample)

    def test_cumulative_usage_with_multiple_devices_unlimited_and_infrastructure(self):
        day = self.start + timedelta(days=1)
        now = day + timedelta(hours=12)
        self.db.execute(
            """INSERT INTO accounts(id,patrol,person,username,full_name,name_key,created,status,quota_mode)
               VALUES (1,1,1,'tester','Test User','test user',?,'active','unlimited')""",
            (self.cfg["start"],),
        )
        self.db.executemany(
            "INSERT INTO usage VALUES (?,?,?,?,?)",
            [
                (1, 1, self.cfg["start"], 3 * GB, GB),
                (1, 2, day.isoformat(), GB, 2 * GB),
                (2, 3, day.isoformat(), 2 * GB, GB),
                (2, 3, now.isoformat(), 5 * GB, 2 * GB),
            ],
        )
        self.db.executemany(
            "INSERT INTO infrastructure_usage VALUES (?,?,?)",
            [(day.isoformat(), 2 * GB, GB), (now.isoformat(), 3 * GB, 2 * GB)],
        )
        result = self.reading(now.astimezone(timezone(timedelta(hours=4))))
        self.assertEqual(result.crew, sum(state.totals(self.db, self.cfg).values()))
        self.assertEqual(
            result.infrastructure, sum(collector.infrastructure_totals(self.db, self.cfg).values())
        )
        self.assertEqual((result.crew, result.infrastructure), (17 * GB, 8 * GB))
        self.assertEqual([p.used for p in result.points], [0, 13 * GB, 25 * GB])
        self.assertEqual([p.target for p in result.points], [0, 10 * GB, 15 * GB])
        self.assertEqual(result.points[-1], pace.Point(now, result.used, result.target, 0.05))
        self.assertIs(result.now.tzinfo, UTC)
        self.assertEqual(result.projected, 500 * GB)
        self.assertEqual(result.capacity, 300 * GB)

    def test_personal_graph_scopes_usage_and_pace_by_person(self):
        now = self.start + timedelta(days=3)
        self.db.executemany(
            "INSERT INTO usage VALUES (?,?,?,?,?)",
            [
                (1, 1, self.cfg["start"], GB, GB),
                (1, 2, now.isoformat(), GB, 0),
                (2, 3, now.isoformat(), GB, GB),
            ],
        )
        self.db.execute("INSERT INTO infrastructure_usage VALUES (?,0,?)", (now.isoformat(), GB))
        account = {"person": 1, "quota_mode": "custom", "custom_bytes": 20 * GB}
        result = pace.personal_report(self.db, self.cfg, account, now=now)
        self.assertEqual([p.used for p in result.points], [0, 2 * GB, 2 * GB, 3 * GB])
        self.assertEqual(result.target, 2 * GB)
        self.assertEqual(charts.chart(result, "UTC")["markers"][-1]["delta"], "1.00 GB above pace")
        account["quota_mode"] = "unlimited"
        for person, expected in ((None, 0), (1, 3 * GB)):
            account["person"] = person
            result = pace.personal_report(self.db, self.cfg, account, now=now)
            self.assertEqual(result.used, expected)
            self.assertIsNone(result.capacity)
            self.assertEqual(result.pace_bytes, self.plan.allowance_bytes)
            self.assertEqual(result.target, self.plan.allowance_bytes // 10)
            self.assertIsNone(charts.chart(result, "UTC")["markers"][-1]["delta"])

    def test_personal_summary_shares_one_query_and_preserves_full_cycle_balance(self):
        day = self.start + timedelta(days=1)
        now = day + timedelta(hours=5)
        end = datetime.fromisoformat(self.cfg["end"])
        tick = timedelta(microseconds=1)
        account = {"person": 1, "quota_mode": "custom", "custom_bytes": 80}
        self.db.executemany(
            "INSERT INTO usage VALUES(?,?,?,?,?)",
            [
                (1, 1, self.cfg["start"], 1, 10),
                (1, 2, day.isoformat(), 2, 10),
                (1, 2, (day + tick).isoformat(), 3, 10),
                (1, 1, now.isoformat(), 4, 10),
                (1, 2, (now + tick).isoformat(), 5, 10),
                (1, 1, (end - tick).isoformat(), 6, 10),
                (1, 1, end.isoformat(), 7, 10),
                (2, 3, now.isoformat(), 8, 10),
            ],
        )
        queries = []
        self.db.set_trace_callback(queries.append)
        summary = pace.personal_summary(self.db, self.cfg, account, now=now)
        self.assertEqual(len(queries), 1)
        self.assertEqual(summary.balance, state.balance(self.db, self.cfg, account))
        self.assertEqual(summary.balance["used"], 81)
        self.assertEqual(summary.device_totals, {1: 41, 2: 40})
        self.assertEqual(summary.device_totals, state.device_totals(self.db, self.cfg, 1))
        self.assertEqual([p.used for p in summary.cycle.points], [0, 23, 50])
        chart = pace.personal_summary(self.db, self.cfg, account, now=now, include_devices=False)
        self.assertEqual(chart.balance, summary.balance)
        self.assertEqual(chart.cycle, summary.cycle)
        self.assertEqual(chart.device_totals, {})
        self.assertEqual(pace.personal_summary(self.db, self.cfg, account, now=end).cycle.used, 81)

    def test_personal_and_vessel_summaries_preserve_large_direction_totals(self):
        maximum = 2**63 - 1
        self.db.execute(
            "INSERT INTO usage VALUES(1,1,?,?,?)", (self.cfg["start"], maximum, maximum)
        )
        account = {"person": 1, "quota_mode": "unlimited", "custom_bytes": None}
        result = pace.personal_summary(self.db, self.cfg, account, now=self.start)
        self.assertEqual(result.balance["used"], 2 * maximum)
        self.assertEqual(result.device_totals, {1: 2 * maximum})
        self.assertEqual(result.cycle.used, self.reading(self.start).used)

    def test_personal_guide_spans_the_cycle_and_actual_stops_at_now(self):
        now = self.start + timedelta(days=3)
        for mode, reference in (
            ("standard", self.plan.allowance_bytes),
            ("custom", 8 * GB),
            ("unlimited", self.plan.allowance_bytes),
        ):
            with self.subTest(mode=mode):
                account = {"person": 1, "quota_mode": mode, "custom_bytes": 8 * GB}
                report = pace.personal_report(self.db, self.cfg, account, now=now)
                plot = charts.chart(report, self.plan.zone)
                self.assertEqual((plot["dates"][0], plot["dates"][-1]), ("Apr 1", "May 1"))
                self.assertEqual(report.pace_bytes, reference)
                self.assertEqual(plot["ticks"][0], f"{reference / GB:g} GB")
                self.assertEqual(float(plot["guide"]), 0)
                self.assertEqual(float(plot["markers"][0]["guide"]), 100)
                self.assertEqual(float(plot["markers"][-1]["x"]), 10)
                self.assertEqual(float(plot["markers"][-1]["guide"]), 90)

    def test_personal_guide_preserves_custom_allowance_after_overage(self):
        now = self.start + timedelta(days=15)
        self.db.execute("INSERT INTO usage VALUES (1,1,?,?,0)", (now.isoformat(), 4 * GB))
        for amount, height in ((GB, 75), (0, 100)):
            account = {"person": 1, "quota_mode": "custom", "custom_bytes": amount}
            report = pace.personal_report(self.db, self.cfg, account, now=now)
            plot = charts.chart(report, self.plan.zone)
            self.assertEqual(report.target, amount // 2)
            self.assertEqual(float(plot["guide"]), height)
            self.assertEqual(float(plot["markers"][-1]["y"]), 0)

    def test_half_open_cycle_and_no_future_data(self):
        tick = timedelta(microseconds=1)
        end = datetime.fromisoformat(self.cfg["end"])
        now = self.start + timedelta(hours=1)
        for stamp in (self.start - tick, self.start, now, now + tick, end - tick, end):
            self.db.execute("INSERT INTO usage VALUES (1,1,?,3,1)", (stamp.isoformat(),))
            self.db.execute("INSERT INTO infrastructure_usage VALUES (?,1,1)", (stamp.isoformat(),))
        self.assertEqual(self.reading(self.start).used, 6)
        self.assertEqual(self.reading(now).used, 12)
        self.assertEqual(self.reading(end).used, 24)
        self.assertEqual(self.reading(end).target, self.plan.total_bytes)
        self.cfg = cycle(self.plan, end)
        self.assertEqual(self.reading(end).used, 6)

    def test_large_meter_values_remain_exact_and_all_points_share_one_query(self):
        maximum = 2**63 - 1
        self.db.execute("INSERT INTO usage VALUES (1,1,?,?,2)", (self.cfg["start"], maximum))
        queries = []
        self.db.set_trace_callback(queries.append)
        result = self.reading(self.start + timedelta(days=15))
        self.assertEqual(len(queries), 1)
        self.assertEqual(result.used, maximum + 2)
        self.assertEqual(result.projected, 2 * (maximum + 2))

    def test_empty_reset_and_partial_cycle(self):
        reset = self.reading(self.start)
        self.assertEqual(reset.points, (pace.Point(self.start, 0, 0, 0.0),))
        self.assertIsNone(reset.projected)
        with self.assertRaises(ValueError):
            self.reading(self.start.replace(tzinfo=None))
        result = self.reading(self.start + timedelta(days=20))
        self.assertEqual(len(result.points), 21)
        self.assertEqual(result.projected, 0)
        self.assertEqual(result.target, 200 * GB)

    def test_local_days_and_real_elapsed_time_across_dst(self):
        for month, hours in [(3, 23), (11, 25)]:
            with self.subTest(month=month):
                plan = Plan(day=1, hour=1, minute=30)
                now = datetime(2024, month, 17, 12, tzinfo=UTC)
                self.cfg = cycle(plan, now)
                result = self.reading(now)
                marks = [p.stamp for p in result.points]
                self.assertEqual(len(set(marks)), 18)
                self.assertIn(timedelta(hours=hours), [b - a for a, b in itertools.pairwise(marks)])
                self.assertEqual(marks[-1], now)
                self.assertEqual(marks[-2].minute, 30)
                for point in result.points:
                    elapsed = (point.stamp - result.start).total_seconds()
                    duration = (result.end - result.start).total_seconds()
                    self.assertEqual(point.fraction, elapsed / duration)
                    self.assertEqual(point.target, plan.total_bytes * int(elapsed) // int(duration))

    def test_preview_is_stable_independent_and_read_only(self):
        now = self.start + timedelta(days=27)
        expected = self.reading(now, sample=True)
        self.db.execute("INSERT INTO usage VALUES (1,1,?,100,200)", (self.cfg["start"],))
        self.db.execute("INSERT INTO infrastructure_usage VALUES (?,50,10)", (self.cfg["start"],))
        self.db.execute("PRAGMA query_only = ON")
        self.assertEqual(expected, self.reading(now, sample=True))
        self.assertEqual(self.reading(now).used, 360)
        earlier = self.reading(now - timedelta(days=7), sample=True)
        self.assertEqual(expected.points[: len(earlier.points)], earlier.points)
        self.assertTrue(any(p.used > p.target for p in earlier.points))
        self.assertLess(earlier.used, earlier.target)
        self.assertLess(expected.used, expected.target)
        self.assertEqual(expected.used, expected.crew + expected.infrastructure)
        self.assertGreater(expected.infrastructure, 0)
        self.assertGreater(expected.crew, expected.infrastructure)
        self.assertEqual(expected.points[-1].stamp, now)
        self.assertTrue(all(b.used >= a.used for a, b in zip(expected.points, expected.points[1:])))
