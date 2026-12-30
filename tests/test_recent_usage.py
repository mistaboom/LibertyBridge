"""Short-lived warning totals in a disposable ledger, without live counters."""

import sqlite3
import unittest
from datetime import UTC, datetime, timedelta
from unittest.mock import patch

from isolated_state import writable_database
from test_live_meter import DEVICE, SERVER

from libertybridge import (
    accounts,
    billing,
    kernel_meter,
    live_meter,
    recent_usage,
    state,
    traffic,
    usage_events,
)
from libertybridge.kernel_counters import Snapshot

SECOND = (7, "00:00:00:00:00:03", "10.0.0.3")
OTHER = (7, "00:00:00:00:00:04", "10.0.0.4")
GUEST = (7, "00:00:00:00:00:05", "10.0.0.5")


class RecentUsageTests(unittest.TestCase):
    def setUp(self):
        db = self.db = writable_database(self)
        db.execute("INSERT INTO policy VALUES(1,'network','10.0.0.0/24','Lab')")
        db.execute("INSERT INTO policy VALUES(2,'infrastructure',?,'Server')", (SERVER[1],))
        self.policy = traffic.policy(db)
        self.cfg = state.config(db)
        self.start, end = billing.cycle_bounds(self.cfg["plan"], datetime(2025, 1, 10, tzinfo=UTC))
        self.cfg.update(start=self.start.isoformat(), end=end.isoformat(), as_of=self.start)
        with patch.object(
            accounts, "now", return_value=datetime(2024, 1, 1, tzinfo=UTC).isoformat()
        ):
            for name, links in (("Alex", (DEVICE, SECOND)), ("Casey", (OTHER,))):
                user = accounts.insert_pending(
                    db,
                    self.cfg,
                    {"username": name.lower(), "first_name": name, "last_name": "Example"},
                    None,
                )
                accounts.accept(
                    db,
                    user,
                    self.cfg["terms"],
                    {"agree": "yes", "version": "1", "method": "typed", "typed": user["full_name"]},
                )
                accounts.review(
                    db,
                    self.cfg,
                    "operator",
                    {"id": user["id"], "action": "approve", "verified": "yes"},
                )
                for index, link in enumerate(links):
                    device = accounts.bind_browser(db, user["id"], str(index), "Test")
                    db.execute("INSERT INTO traffic_links VALUES(?,?,?,?)", (device, *link))
        self.owners = traffic.bindings(db, self.cfg, *self.policy)

    def at(self, minutes, **changes):
        return dict(self.cfg, as_of=self.start + timedelta(minutes=minutes, **changes))

    def test_only_assigned_bytes_across_devices_labels_and_both_directions(self):
        readings = {
            (*DEVICE, "unknown"): (4, 6),
            (*DEVICE, "steam"): (1, 3),
            (*SECOND, "site"): (5, 7),
            (*OTHER, "unknown"): (11, 0),
            (*GUEST, "unknown"): (13, 14),
            (*SERVER, "steam"): (30, 40),
        }
        for second in (0, 15):
            live_meter.record(
                self.db,
                self.at(0, seconds=second),
                readings,
                *self.policy,
                self.owners,
                unattributed=(50, 60),
            )
        self.db.execute("UPDATE devices SET revoked=1")
        live_meter.record(self.db, self.at(0, seconds=30), readings, *self.policy, self.owners)
        expected = {1: 52, 2: 22}
        self.assertEqual(recent_usage.totals(self.db, self.cfg, 1), expected)
        for person, amount in expected.items():
            self.assertEqual(sum(state.totals(self.db, self.cfg, person).values()), amount)
        self.assertEqual(self.db.execute("SELECT count(*) FROM recent_usage").fetchone()[0], 2)

    def test_late_bank_and_repeated_counter_snapshot_never_change_current_window(self):
        prior, _ = billing.cycle_bounds(self.cfg["plan"], self.start - timedelta(seconds=1))
        before = Snapshot("a", prior, {})
        current = Snapshot("b", self.start, {DEVICE: (4, 2)})
        for first, second in (
            (before, Snapshot("b", self.start, {})),
            (before, current),
            (Snapshot("a", prior, {DEVICE: (200, 300)}), current),
        ):
            kernel_meter.commit(self.db, self.cfg, (first, second), *self.policy)
        previous = dict(self.cfg, start=prior.isoformat(), end=self.cfg["start"])
        self.assertEqual(state.totals(self.db, previous, 1), {"up": 200, "down": 300})
        self.assertEqual(recent_usage.totals(self.db, previous, 60), {})
        self.assertEqual(recent_usage.totals(self.db, self.cfg, 60), {1: 6})

    def test_controller_records_once_without_an_open_browser_and_closes_idle_bursts(self):
        gb = billing.GB
        self.db.execute("UPDATE accounts SET quota_mode='custom',custom_bytes=?", (3 * gb,))
        for seconds, down in ((0, 0), (3, 2 * gb), (6, 2 * gb + 1), (9, 3 * gb)):
            snapshot = Snapshot("a", self.start, {DEVICE: (0, down)})
            kernel_meter.commit(self.db, self.at(0, seconds=seconds), (snapshot,), *self.policy)
        self.assertEqual(self.db.execute("SELECT count(*) FROM usage_events").fetchone()[0], 2)
        kernel_meter.commit(self.db, self.at(60), (snapshot,), *self.policy)
        history = usage_events.recent(self.db, self.at(60))
        self.assertEqual(
            [(e.kind, e.status, e.used) for e in history],
            [("over", "pending", 3 * gb), ("rapid", "inactive", 2 * gb)],
        )
        snapshot = Snapshot("a", self.start, {DEVICE: (0, 5 * gb)})
        kernel_meter.commit(self.db, self.at(60, seconds=3), (snapshot,), *self.policy)
        self.assertEqual(self.db.execute("SELECT count(*) FROM usage_events").fetchone()[0], 3)

    def test_history_failure_never_discards_a_billed_interval(self):
        kernel_meter.commit(self.db, self.cfg, (Snapshot("a", self.start, {}),), *self.policy)
        self.db.execute("""CREATE TEMP TRIGGER unavailable BEFORE INSERT ON usage_events
                           BEGIN SELECT RAISE(ABORT,'unavailable'); END""")
        changed = Snapshot("a", self.start, {DEVICE: (billing.GB, billing.GB)})
        with self.assertLogs(usage_events.LOG, "WARNING"):
            kernel_meter.commit(self.db, self.at(1), (changed,), *self.policy)
        self.assertTrue(self.db.in_transaction)
        self.assertFalse(self.db.execute("SELECT 1 FROM usage_events").fetchone())
        self.db.execute("DROP TRIGGER unavailable")
        kernel_meter.commit(self.db, self.at(2), (changed,), *self.policy)
        self.assertEqual(recent_usage.totals(self.db, self.at(2), 5), {1: 2 * billing.GB})
        self.assertEqual(state.totals(self.db, self.cfg), dict(up=billing.GB, down=billing.GB))
        self.assertTrue(self.db.execute("SELECT 1 FROM usage_events").fetchone())

    def test_minute_edges_idle_pruning_and_clock_correction(self):
        recent_usage.record(self.db, self.at(0, seconds=59, microseconds=999999), {1: (1, 3)})
        recent_usage.record(self.db, self.at(1), {1: (2, 4)})
        self.assertEqual(recent_usage.totals(self.db, self.at(1), 1), {1: 6})
        self.assertEqual(recent_usage.totals(self.db, self.at(1), 2), {1: 10})
        self.assertEqual(recent_usage.totals(self.db, self.at(1439), 1440), {1: 10})
        self.assertEqual(recent_usage.totals(self.db, self.at(1440), 1440), {1: 6})
        live_meter.record(self.db, self.at(1440), {}, *self.policy, {})
        self.assertEqual(self.db.execute("SELECT count(*) FROM recent_usage").fetchone()[0], 1)
        self.assertFalse(recent_usage.totals(self.db, self.cfg, 1440))
        live_meter.record(self.db, self.cfg, {}, *self.policy, {})
        self.assertIsNone(self.db.execute("SELECT 1 FROM recent_usage").fetchone())

    def test_patrol_and_cycle_scopes_are_immediate_even_before_cleanup(self):
        for changed in (dict(self.cfg, patrol=2), dict(self.cfg, start=self.cfg["end"])):
            recent_usage.record(self.db, self.cfg, {1: (4, 8)})
            self.assertEqual(recent_usage.totals(self.db, changed, 1440), {})
            recent_usage.record(self.db, changed, {})
            self.assertIsNone(self.db.execute("SELECT 1 FROM recent_usage").fetchone())

    def test_valid_directional_totals_can_exceed_signed_range_together(self):
        recent_usage.record(self.db, self.cfg, {1: (2**62, 2**62)})
        self.assertEqual(recent_usage.totals(self.db, self.cfg, 1), {1: 2**63})
        for value in (0, -1, 1441, 1.5, True):
            with self.assertRaises(ValueError):
                recent_usage.totals(self.db, self.cfg, value)

    def test_optional_failure_rolls_back_the_entire_warning_batch_only(self):
        self.db.execute("""CREATE TEMP TRIGGER unavailable BEFORE INSERT ON recent_usage
                           WHEN NEW.person=2 BEGIN SELECT RAISE(ABORT,'unavailable'); END""")
        readings = {(*DEVICE, "unknown"): (1, 2), (*OTHER, "unknown"): (3, 4)}
        with self.assertLogs(recent_usage.LOG, "WARNING"):
            live_meter.record(self.db, self.cfg, readings, *self.policy, self.owners)
        self.assertEqual(recent_usage.totals(self.db, self.cfg, 5), {})
        self.assertTrue(self.db.in_transaction)
        self.db.execute("DROP TABLE recent_usage")
        with self.assertLogs(recent_usage.LOG, "WARNING"):
            live_meter.record(self.db, self.cfg, readings, *self.policy, self.owners)
            self.assertEqual(recent_usage.totals(self.db, self.cfg, 5), {})
        self.assertEqual(state.totals(self.db, self.cfg), {"up": 8, "down": 12})

    def test_lost_outer_transaction_cannot_advance_checkpoint(self):
        kernel_meter.commit(self.db, self.cfg, (Snapshot("a", self.start, {}),), *self.policy)
        self.db.commit()
        self.db.execute("BEGIN IMMEDIATE")
        self.db.execute("""CREATE TEMP TRIGGER lost BEFORE INSERT ON recent_usage
                           BEGIN SELECT RAISE(ROLLBACK,'lost'); END""")
        changed = Snapshot("a", self.start, {DEVICE: (2, 3)})
        with self.assertRaisesRegex(sqlite3.Error, "lost"):
            kernel_meter.commit(self.db, self.cfg, (changed,), *self.policy)
        self.assertFalse(self.db.in_transaction)
        self.db.execute("BEGIN IMMEDIATE")
        kernel_meter.commit(self.db, self.cfg, (changed,), *self.policy)
        self.assertEqual(state.totals(self.db, self.cfg, 1), {"up": 2, "down": 3})
        self.assertEqual(recent_usage.totals(self.db, self.cfg, 5), {1: 5})
