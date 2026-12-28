import unittest
from datetime import UTC, datetime, timedelta
from zoneinfo import ZoneInfo

from libertybridge.billing import Plan, cycle_bounds, remaining


class PlanTests(unittest.TestCase):
    def test_default_plan(self):
        plan = Plan()
        self.assertEqual(plan.reserve_bytes, 1_250_000_000_000)
        self.assertEqual(plan.allowance_bytes, 26_780_000_000)
        self.assertEqual(plan.unallocated_bytes, 1_250_800_000_000)

    def test_equivalent_decimal_units(self):
        for unit, value in (("%", "2.5"), ("GB", "125"), ("TB", "0.125")):
            with self.subTest(unit=unit):
                plan = Plan(users=125, reserve_unit=unit, reserve_value=value)
                self.assertEqual(plan.reserve_bytes, 125_000_000_000)
                self.assertEqual(plan.allowance_bytes, 39_000_000_000)
                self.assertEqual(plan.unallocated_bytes, plan.reserve_bytes)

    def test_fractional_byte_protects_full_reserve(self):
        plan = Plan(
            total_bytes=20_000_000,
            users=1,
            reserve_unit="GB",
            reserve_value="0.000000000000000000000000000000001",
        )
        self.assertEqual(plan.reserve_bytes, 1)
        self.assertEqual(plan.allowance_bytes, 10_000_000)

    def test_zero_and_full_reserves(self):
        plan = Plan(total_bytes=29_999_999, users=2, reserve_value="0")
        self.assertEqual(plan.allowance_bytes, 10_000_000)
        self.assertEqual(plan.unallocated_bytes, 9_999_999)
        self.assertEqual(Plan(reserve_value="100").allowance_bytes, 0)

    def test_invalid_plans_fail_at_construction(self):
        for field, values in {
            "total_bytes": [0, -1, 1.5, True],
            "users": [0, -1, 3.0, False],
            "reserve_unit": ["GiB", "percent", None],
            "reserve_value": [-1, 25, "", "-1", "NaN", "1e2", "100.01", " 25"],
            "zone": ["Invalid/Zone", "", None],
            "day": [-1, 32, False],
            "hour": [-1, 24, "8"],
            "minute": [-1, 60, 1.5],
        }.items():
            for value in values:
                with self.subTest(field=field, value=value), self.assertRaises(ValueError):
                    Plan(**{field: value})
        with self.assertRaises(ValueError):
            Plan(reserve_unit="TB", reserve_value="5.000000000001")


class CycleTests(unittest.TestCase):
    def test_default_reset_is_local_month_end(self):
        start = datetime(2024, 3, 1, tzinfo=UTC)  # Feb 29 at 16:00 Pacific
        end = datetime(2024, 3, 31, 23, tzinfo=UTC)
        for now in (start, end - timedelta(microseconds=1)):
            self.assertEqual(cycle_bounds(Plan(), now), (start, end))
        self.assertEqual(
            cycle_bounds(Plan(), end),
            (end, datetime(2024, 4, 30, 23, tzinfo=UTC)),
        )

    def test_short_month_clamps_without_drifting(self):
        for day in (29, 30, 31):
            with self.subTest(day=day):
                plan = Plan(zone="UTC", day=day, hour=0, minute=15)
                start = datetime(2025, 2, 28, 0, 15, tzinfo=UTC)
                end = datetime(2025, 3, day, 0, 15, tzinfo=UTC)
                self.assertEqual(cycle_bounds(plan, start), (start, end))

    def test_year_boundary_from_either_month(self):
        start = datetime(2026, 1, 1, 0, 0, tzinfo=UTC)
        end = datetime(2026, 2, 1, 0, 0, tzinfo=UTC)
        for now in (start, end - timedelta(seconds=1)):
            self.assertEqual(cycle_bounds(Plan(), now), (start, end))

    def test_spring_gap_shifts_forward(self):
        plan = Plan(day=10, hour=2, minute=30)
        start = datetime(2024, 3, 10, 10, 30, tzinfo=UTC)
        self.assertEqual(cycle_bounds(plan, start)[0], start)

    def test_fall_repeat_resets_only_once(self):
        plan = Plan(day=3, hour=1, minute=30)
        now = datetime(2024, 11, 3, 1, 15, tzinfo=ZoneInfo(plan.zone), fold=1)
        start, end = cycle_bounds(plan, now)
        self.assertIs(start.tzinfo, UTC)
        self.assertIs(end.tzinfo, UTC)
        self.assertEqual(start, datetime(2024, 11, 3, 8, 30, tzinfo=UTC))
        self.assertEqual(end, datetime(2024, 12, 3, 9, 30, tzinfo=UTC))

    def test_naive_datetime_rejected(self):
        with self.assertRaises(ValueError):
            cycle_bounds(Plan(), datetime(2024, 1, 1))


class RemainingTests(unittest.TestCase):
    def test_both_directions_and_overage(self):
        self.assertEqual(remaining(100, 10, 20), 70)
        self.assertEqual(remaining(100, 50, 60), 0)
        self.assertEqual(remaining(0, 0, 0), 0)
        self.assertIsNone(remaining(None, 100, 100))

    def test_negative_or_noninteger_counts_rejected(self):
        for counts in ((-1, 0, 0), (10, -1, 0), (None, 0, -1), (10, 1.5, 0)):
            with self.subTest(counts=counts), self.assertRaises(ValueError):
                remaining(*counts)
