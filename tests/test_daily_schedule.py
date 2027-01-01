import unittest
from datetime import UTC, datetime, timedelta
from zoneinfo import ZoneInfo

from libertybridge import daily_schedule
from libertybridge.billing import Plan, cycle_bounds


def cycle(now):
    start, end = cycle_bounds(Plan(zone="UTC", day=1, hour=0), now)
    return dict(start=start.isoformat(), end=end.isoformat(), as_of=now)


class DailyScheduleTests(unittest.TestCase):
    def test_only_24_hour_times_and_selectable_zones(self):
        zones = daily_schedule.zones()
        self.assertEqual(zones, tuple(sorted(set(zones))))
        for clock, zone in (("00:00", "UTC"), ("23:59", "America/Anchorage")):
            self.assertIn(zone, zones)
            daily_schedule.validate(clock, zone)
        for clock in ("", None, "1:30", "13:60", "24:00", "17:00:00", "04:00 PM", "１２:３０"):
            with self.subTest(clock=clock), self.assertRaisesRegex(ValueError, "24-hour"):
                daily_schedule.validate(clock, "UTC")
        for zone in ("", None, "Invalid/Zone", "localtime", "../UTC", "/etc/localtime"):
            with self.subTest(zone=zone), self.assertRaisesRegex(ValueError, "time zone"):
                daily_schedule.validate("12:30", zone)

    def test_aligned_resets_include_today_and_switch_at_cycle_boundary(self):
        today = datetime(2024, 2, 1, tzinfo=UTC)
        for day, remaining in ((today, 29), (today + timedelta(days=28), 1)):
            tomorrow = day + timedelta(days=1)
            for now in (day, tomorrow - timedelta(microseconds=1)):
                self.assertEqual(
                    daily_schedule.window(cycle(now), "15:00", "America/Anchorage"),
                    (day, tomorrow, remaining),
                )
        march = datetime(2024, 3, 1, tzinfo=UTC)
        self.assertEqual(daily_schedule.window(cycle(march), "00:00", "UTC")[2], 31)

    def test_partial_days_and_exact_reset_minute(self):
        start = datetime(2026, 12, 1, tzinfo=UTC)
        first_reset = start + timedelta(hours=8, minutes=15)
        last_reset = first_reset + timedelta(days=30)
        end = datetime(2027, 1, 1, tzinfo=UTC)
        for now, expected in (
            (start, (start, first_reset, 32)),
            (first_reset - timedelta(microseconds=1), (start, first_reset, 32)),
            (first_reset, (first_reset, first_reset + timedelta(days=1), 31)),
            (last_reset, (last_reset, end, 1)),
        ):
            with self.subTest(now=now):
                self.assertEqual(daily_schedule.window(cycle(now), "08:15", "UTC"), expected)

    def test_missing_hour_moves_forward_and_recovers_the_next_day(self):
        reset = datetime(2024, 3, 10, 10, 30, tzinfo=UTC)
        before = reset - timedelta(minutes=1)
        self.assertEqual(
            daily_schedule.window(cycle(before), "02:30", "America/Los_Angeles")[1], reset
        )
        self.assertEqual(
            daily_schedule.window(cycle(reset), "02:30", "America/Los_Angeles"),
            (reset, reset + timedelta(hours=23), 22),
        )

    def test_repeated_hour_does_not_restore_a_second_budget(self):
        zone = "America/Los_Angeles"
        reset = datetime(2024, 11, 3, 8, 30, tzinfo=UTC)
        repeated = datetime(2024, 11, 3, 1, 15, tzinfo=ZoneInfo(zone), fold=1)
        for now in (reset, repeated, repeated + timedelta(hours=1)):
            self.assertEqual(
                daily_schedule.window(cycle(now), "01:30", zone),
                (reset, reset + timedelta(hours=25), 28),
            )

    def test_skipped_calendar_date_has_no_budget(self):
        # Samoa skipped 30 December 2011 while moving across the date line.
        start = datetime(2011, 12, 29, 10, tzinfo=UTC)
        end = start + timedelta(days=2)
        cfg = dict(start=start.isoformat(), end=end.isoformat(), as_of=start)
        self.assertEqual(
            daily_schedule.window(cfg, "00:00", "Pacific/Apia"),
            (start, start + timedelta(days=1), 2),
        )

    def test_stale_or_naive_timestamp_rejected(self):
        start = datetime(2026, 12, 1, tzinfo=UTC)
        cfg = cycle(start)
        for now in (
            start.replace(tzinfo=None),
            start - timedelta(seconds=1),
            start + timedelta(days=31),
        ):
            with self.subTest(now=now), self.assertRaises(ValueError):
                daily_schedule.window(dict(cfg, as_of=now), "00:00", "UTC")
