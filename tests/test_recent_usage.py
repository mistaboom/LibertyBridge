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
    outage_usage,
    recent_usage,
    state,
    traffic,
    upstream,
    usage_events,
)
from libertybridge.kernel_counters import Snapshot

SECOND = (7, "00:00:00:00:00:03", "10.0.0.3")
OTHER = (7, "00:00:00:00:00:04", "10.0.0.4")
GUEST = (7, "00:00:00:00:00:05", "10.0.0.5")


class MeterCase(unittest.TestCase):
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

    def poll(self, second, readings, *, sampled=None, overflow=False):
        cfg = self.at(0, seconds=second)
        sample = Snapshot("current", self.start, readings, overflow=overflow)
        before = self.at(0, seconds=sampled)["as_of"] if sampled is not None else None
        return kernel_meter.commit(self.db, cfg, (sample,), *self.policy, sampled=before)

    def incident(self, first=0, last=15):
        start = int(self.start.timestamp())
        return upstream.Incident(
            start + first,
            start + last,
            4,
            "suspected",
            "dns_network",
            {"network": 2, "dns_network": 2},
        )


class RecentUsageTests(MeterCase):
    def test_infrastructure_blocks_projection_without_changing_observed_balances(self):
        self.poll(0, {})
        self.poll(3, {})
        self.poll(6, {DEVICE: (11, 0), SERVER: (8, 1)})
        self.poll(9, {DEVICE: (13, 0), SERVER: (9, 1)})
        self.poll(12, {DEVICE: (19, 0), SERVER: (9, 3), GUEST: (0, 1)})
        cfg = self.at(1)
        user = self.db.execute("SELECT * FROM accounts WHERE id=1").fetchone()
        before = state.balance(self.db, cfg, user)
        self.assertEqual(before["used"], 19)
        self.db.execute("PRAGMA query_only=ON")
        details = upstream.Report(history=(self.incident(),)).details(self.db, cfg)
        for data in (details["exposure"], details["history"][0]["exposure"]):
            self.assertEqual((data["infrastructure_polls"], data["polls"]), (2, 3))
            self.assertEqual((data["uploaded"], data["downloaded"]), (19, 0))
            self.assertEqual((data["potential"], data["applied"]), (2, 0))
            self.assertEqual(data["legacy_potential"], 0)
            self.assertEqual([r["username"] for r in data["rows"]], ["alex"])
        self.assertEqual(state.balance(self.db, cfg, user), before)
        self.assertEqual(accounts.cycle_usage(self.db, cfg), {1: 19})

    def test_polls_predating_unassigned_evidence_still_only_describe_rates(self):
        self.poll(0, {})
        self.poll(3, {})
        self.poll(6, {DEVICE: (11, 0)})
        self.db.execute("UPDATE outage_polls SET unassigned_down=NULL, infrastructure_down=NULL")
        report = upstream.Report(history=(self.incident(),))
        details = report.details(self.db, self.at(1))
        self.assertIsNone(details["exposure"])
        self.assertIsNone(details["history"][0]["exposure"])
        self.assertTrue(details["history"][0]["plot"]["bars"])

    def test_outages_compare_complete_polls_per_account_and_merge_without_billing(self):
        self.poll(0, {})
        self.poll(3, {DEVICE: (100, 0)})  # Straddles the first check.
        first = {
            DEVICE: (110, 0),
            SECOND: (5, 0),
            OTHER: (7, 0),
            SERVER: (1000, 0),
            GUEST: (2000, 0),
        }
        self.poll(6, first)
        # A reply to Casey also excludes Alex's uploads in this poll.
        second = dict(first)
        second.update({DEVICE: (118, 0), OTHER: (10, 2)})
        self.poll(9, second)
        self.poll(12, second)  # A covered idle interval.
        self.poll(15.000001, {**second, DEVICE: (1118, 0)})  # Crosses the end.
        self.poll(18, {**second, DEVICE: (1118, 0)})
        self.poll(21, {**second, DEVICE: (1138, 0)})
        cfg = self.at(1)
        history = self.incident(17, 32), self.incident()
        report = upstream.Report(history=history)
        before = self.db.total_changes
        charged = state.totals(self.db, cfg, 1)
        self.db.execute("PRAGMA query_only=ON")
        for _ in range(2):
            details = report.details(self.db, cfg)
            exposure = details["exposure"]
            self.assertEqual((exposure["seconds"], exposure["polls"]), (12, 4))
            self.assertEqual(
                (exposure["potential"], exposure["uploaded"], exposure["downloaded"]), (42, 53, 2)
            )
            self.assertEqual(
                [
                    (r["username"], r["potential"], r["uploaded"], r["downloaded"])
                    for r in exposure["rows"]
                ],
                [("alex", 35, 43, 0), ("casey", 7, 10, 2)],
            )
            self.assertEqual([r["exposure"]["potential"] for r in details["history"]], [20, 22])
            self.assertTrue(all(r["usage"] is None for r in details["history"]))
            self.assertEqual(state.totals(self.db, cfg, 1), charged)
            self.assertEqual(self.db.total_changes, before)

    def test_status_graph_aligns_real_checks_and_meter_rates_without_filling_gaps(self):
        self.poll(0, {})
        self.poll(3, {DEVICE: (120_000, 3_000_000), OTHER: (180_000, 3_000_000)})
        self.poll(6, {DEVICE: (120_000, 3_000_000), OTHER: (180_000, 3_000_000)})
        self.poll(14, {DEVICE: (800_000, 3_000_000), OTHER: (180_000, 3_000_000)})
        self.poll(17, {DEVICE: (1_100_000, 3_000_000), OTHER: (180_000, 3_000_000)})
        epoch = int(self.start.timestamp())
        observations = ((epoch + 6, "network"), (epoch + 11, "dns_network"), (epoch + 17, "ok"))
        report = upstream.Report(samples=observations, history=(self.incident(),))
        self.db.execute("PRAGMA query_only=ON")
        cfg = self.at(3)
        details = report.details(self.db, cfg)
        plot = details["plot"]
        self.assertEqual([c["ok"] for c in plot["checks"]], [False, False, True])
        self.assertEqual(plot["failed"], 2)
        self.assertEqual(plot["bands"], [(0, 8.333)])
        self.assertEqual(
            [(b["down"], b["up"]) for b in plot["bars"]],
            [("2.000", "0.100"), ("0.000", "0.000"), ("0.000", "0.100")],
        )
        self.assertEqual(plot["line"].count("M"), 2)
        self.assertNotIn("alex", str(plot))
        event = details["history"][0]["plot"]
        self.assertTrue(event["bands"])
        self.assertEqual(event["checks"], [])
        dns = upstream.Incident(epoch, epoch + 15, 4, "dns", "dns_ok", {"dns_ok": 4})
        detail = upstream.Report(history=(dns,)).details(self.db, cfg)["history"][0]
        self.assertIsNone(detail["exposure"])
        self.assertTrue(detail["plot"]["bars"])
        self.assertIsNone(report.details(self.db, self.at(7))["plot"])
        self.assertIsNone(upstream.Report().details(self.db, dict(cfg, patrol=2))["plot"])

    def test_day_uses_recorded_minutes_and_marks_brief_incidents_without_inventing_checks(self):
        self.poll(0, {})
        self.poll(3, {DEVICE: (60_000, 120_000_000)})
        self.poll(6, {DEVICE: (60_000, 180_000_000)})
        report = upstream.Report(history=(self.incident(),))
        cfg = self.at(360)
        day = report.details(self.db, cfg)["day"]
        self.assertEqual(day["ticks"][0], day["since"])
        self.assertNotEqual(day["ticks"][0], day["ticks"][-1])
        self.assertEqual(len(day["bars"]), 1)
        bar = day["bars"][0]
        self.assertEqual((bar["x"], bar["up"], bar["down"]), (0, "0.001", "3.000"))
        self.assertEqual(day["checks"], [])
        self.assertEqual(len(day["bands"]), 1)
        self.assertEqual(day["bands"][0][0], 0)
        gap = report.details(self.db, dict(cfg, patrol=2))["day"]
        self.assertEqual(gap["bars"], [])
        self.assertEqual(gap["bands"][0][0], 75)
        self.assertIsNone(report.details(self.db, self.at(1441))["day"])

    def test_outage_coverage_skips_uncertain_boundaries_gaps_and_unverified_incidents(self):
        self.poll(0, {})
        self.poll(3, {}, sampled=0.9)
        self.poll(6, {DEVICE: (50, 0)})  # Previous snapshot may predate the failure.
        self.poll(14, {DEVICE: (60, 0)})  # Stall
        self.assertFalse(self.poll(17, {DEVICE: (70, 0)}, overflow=True))
        self.poll(20, {DEVICE: (80, 0)}, overflow=True)
        history = (self.incident(0, 21),)
        self.assertEqual(outage_usage.compare(self.db, self.at(1), history), (None, {}))
        self.assertEqual(state.totals(self.db, self.at(1), 1)["up"], 80)
        self.poll(23, {DEVICE: (85, 0)})
        outage = self.incident(1, 24)
        for state_key, reason, causes in (
            ("unknown", "dns", {"dns": 4}),
            ("dns", "dns_ok", {"dns_ok": 4}),
            ("unreachable", "network", None),
            ("suspected", "network", {"network": 3, "dns": 1}),
        ):
            event = upstream.Incident(outage.first, outage.last, 4, state_key, reason, causes)
            self.assertIsNone(
                upstream.Report(history=(event,)).details(self.db, self.at(1))["exposure"]
            )
        self.assertEqual(outage_usage.compare(self.db, self.at(1), (outage,))[0]["potential"], 5)
        for cfg in (
            self.at(1441),
            dict(self.at(1), patrol=2),
            dict(self.at(1), start=self.at(1)["as_of"].isoformat()),
        ):
            self.assertIsNone(outage_usage.compare(self.db, cfg, (outage,))[0])

    def test_failed_optional_write_cannot_affect_meter_or_create_a_fake_quiet_interval(self):
        self.poll(0, {})
        self.poll(3, {})
        self.db.execute("""CREATE TEMP TRIGGER unavailable BEFORE INSERT ON outage_polls
                        BEGIN SELECT RAISE(ABORT,'unavailable'); END""")
        with self.assertLogs(outage_usage.LOG, "WARNING"):
            self.assertTrue(self.poll(6, {DEVICE: (40, 0)}))
        self.db.execute("DROP TRIGGER unavailable")
        self.poll(9, {DEVICE: (55, 0)})
        self.assertIsNone(outage_usage.compare(self.db, self.at(1), (self.incident(),))[0])
        self.poll(12, {DEVICE: (55, 0)})
        self.assertEqual(state.totals(self.db, self.at(1), 1), dict(up=55, down=0))
        report = outage_usage.compare(self.db, self.at(1), (self.incident(),))[0]
        self.assertEqual((report["polls"], report["potential"], report["rows"]), (1, 0, []))

    def test_retention_scope_and_anonymous_account_resolution(self):
        self.poll(0, {})
        self.poll(3, {})
        self.poll(6, {DEVICE: (123, 0)})
        history = (self.incident(),)
        self.db.execute("UPDATE accounts SET status='archived' WHERE id=1")
        row = outage_usage.compare(self.db, self.at(1), history)[0]["rows"][0]
        self.assertEqual((row["username"], row["full_name"]), ("", "Former member"))
        with patch.object(outage_usage, "_BUDGET", 180):
            self.poll(9, {DEVICE: (123, 0)})
        self.assertEqual(self.db.execute("SELECT COUNT(*) FROM outage_polls").fetchone()[0], 1)
        self.assertIsNone(outage_usage.compare(self.db, self.at(1), history)[0])
        self.poll(86412, {DEVICE: (123, 0)})
        self.assertEqual(self.db.execute("SELECT COUNT(*) FROM outage_polls").fetchone()[0], 1)
        self.poll(3, {DEVICE: (123, 0)})
        self.assertEqual(self.db.execute("SELECT COUNT(*) FROM outage_polls").fetchone()[0], 1)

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

    def test_upstream_comparison_is_read_only_across_reset_and_partial_minutes(self):
        # Retired counters arrive after a reset. One person has two devices,
        # the other has one. Exclude guests, servers and the recovery minute.
        prior, _ = billing.cycle_bounds(self.cfg["plan"], self.start - timedelta(seconds=1))
        previous = Snapshot("old", prior, {})
        current = Snapshot("new", self.start, {})
        kernel_meter.commit(self.db, self.cfg, (previous, current), *self.policy)
        previous = Snapshot("old", prior, {DEVICE: (120, 150)})
        for minute, readings in enumerate(
            (
                {DEVICE: (10, 2), SECOND: (5, 3), OTHER: (4, 1), GUEST: (70, 0), SERVER: (50, 0)},
                {DEVICE: (12, 6), SECOND: (6, 8), OTHER: (7, 2), GUEST: (70, 0), SERVER: (50, 0)},
                {DEVICE: (15, 900), SECOND: (6, 8), OTHER: (7, 2), GUEST: (70, 0), SERVER: (50, 0)},
            )
        ):
            current = Snapshot("new", self.start, readings)
            kernel_meter.commit(
                self.db, self.at(minute, seconds=3), (previous, current), *self.policy
            )
        cfg = self.at(4)
        start = int(self.start.timestamp())
        incident = upstream.Incident(start - 60, start + 140, 41, "unreachable", "network")
        report = upstream.Report(start + 150, start + 150, 5, "online", "ok", (incident,))
        changes = self.db.total_changes
        before = list(self.db.execute("SELECT * FROM traffic_state"))
        self.db.execute("PRAGMA query_only=ON")
        for _ in range(2):
            usage = report.details(self.db, cfg)["history"][0]["usage"]
            self.assertEqual((usage["people"], usage["uploaded"], usage["downloaded"]), (2, 25, 16))
            self.assertEqual(usage["start"], self.start.strftime("%Y-%m-%d %H:%M"))
        partial = recent_usage.comparison(self.db, cfg, start + 1, start + 140)
        self.assertEqual((partial["uploaded"], partial["downloaded"]), (6, 10))
        self.assertIsNone(recent_usage.comparison(self.db, cfg, start + 1, start + 119))
        self.assertIsNone(recent_usage.comparison(self.db, dict(cfg, patrol=2), start, start + 120))
        self.assertIsNone(recent_usage.comparison(self.db, self.at(1443), start, start + 120))
        self.assertEqual(state.totals(self.db, cfg, 1), {"up": 21, "down": 908})
        self.assertEqual(state.totals(self.db, cfg, 2), {"up": 7, "down": 2})
        self.assertEqual(before, list(self.db.execute("SELECT * FROM traffic_state")))
        self.assertEqual(self.db.total_changes, changes)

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
            [("over", "pending", 3 * gb), ("rapid", "pending", 2 * gb)],
        )
        self.assertEqual(
            self.db.execute("SELECT active FROM usage_events WHERE kind='rapid'").fetchone()[0], 0
        )
        snapshot = Snapshot("a", self.start, {DEVICE: (0, 5 * gb)})
        kernel_meter.commit(self.db, self.at(60, seconds=3), (snapshot,), *self.policy)
        self.assertEqual(self.db.execute("SELECT count(*) FROM usage_events").fetchone()[0], 3)

    def test_scoped_activity_matches_full_window_and_respects_sqlite_limits(self):
        cfg = self.at(1440)
        recent_usage.record(self.db, self.at(1), {1: (3, 1), 2: (8, 2)})
        recent_usage.record(self.db, cfg, {1: (2, 5)})
        all_activity = recent_usage.activity(self.db, cfg, 1440)
        self.assertEqual(set(all_activity), {1, 2})
        self.assertEqual(recent_usage.activity(self.db, cfg, 1440, people=()), {})
        self.assertEqual(
            recent_usage.activity(self.db, cfg, 1440, people=[1, 1]), {1: all_activity[1]}
        )
        self.assertEqual(recent_usage.activity(self.db, cfg, 1439, people={2}), {})
        limit = sqlite3.SQLITE_LIMIT_VARIABLE_NUMBER
        previous = self.db.setlimit(limit, 5)
        try:
            self.assertEqual(
                recent_usage.activity(self.db, cfg, 1440, people={2, 3}), {2: all_activity[2]}
            )
        finally:
            self.db.setlimit(limit, previous)

    def test_controller_scopes_rapid_checks_until_the_next_full_sweep(self):
        self.poll(0, {})
        readings = {DEVICE: (billing.GB, billing.GB)}
        with patch.object(recent_usage, "activity", wraps=recent_usage.activity) as activity:
            self.poll(3, readings)
            self.assertEqual(set(activity.call_args.kwargs["people"]), {1})
            self.poll(60, readings)
            self.assertIsNone(activity.call_args.kwargs["people"])

    def test_broad_meter_update_preserves_unchanged_warnings_until_sweep(self):
        self.db.execute("INSERT INTO people(id,name_key,full_name) VALUES(3,'lee lab','Lee Lab')")
        self.db.execute(
            """INSERT INTO accounts(id,patrol,person,username,full_name,name_key,created,status)
               VALUES(3,1,3,'lee','Lee Lab','lee lab',?,'active')""",
            (self.cfg["start"],),
        )
        recent_usage.record(self.db, self.cfg, {i: (billing.GB, billing.GB) for i in (1, 2, 3)})

        def active():
            return {
                row[0] for row in self.db.execute("SELECT account FROM usage_events WHERE active")
            }

        usage_events.observe(self.db, self.cfg, {1, 2})
        self.assertEqual(active(), {1, 2})
        usage_events.observe(self.db, self.cfg)
        self.assertEqual(active(), {1, 2, 3})
        usage_events.observe(self.db, self.at(60), {1, 2})
        self.assertEqual(active(), {3})
        usage_events.observe(self.db, self.at(60))
        self.assertEqual(active(), set())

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

    def test_day_rates_preserve_gaps_and_split_at_utc_five_minute_boundaries(self):
        offset = -(int(self.start.timestamp()) // 60) % 5
        epoch = int(self.at(offset)["as_of"].timestamp())
        for minute in (0, 1, 2, 4, 5, 6, 7):
            recent_usage.record(
                self.db,
                self.at(offset + minute),
                {1: (minute * 60_000_000, 90_000_000), 2: (30_000_000, 30_000_000)},
            )
        cfg = self.at(offset + 7, seconds=30)
        self.db.execute("PRAGMA query_only=ON")
        early = recent_usage.rates(self.db, cfg, epoch + 1, epoch + 480)
        self.assertEqual(len(early), 5)
        self.assertEqual(early[0], (epoch + 60, epoch + 120, 1.5, 2.0))
        self.assertEqual(early[-1], (epoch + 360, epoch + 420, 6.5, 2.0))
        cfg = self.at(offset + 1201)
        expected = [
            (epoch + 60, epoch + 180, 2.0, 2.0),
            (epoch + 240, epoch + 300, 4.5, 2.0),
            (epoch + 300, epoch + 480, 6.5, 2.0),
        ]
        self.assertEqual(recent_usage.rates(self.db, cfg, epoch + 1, epoch + 86400), expected)
        self.assertEqual(recent_usage.rates(self.db, cfg, epoch + 1, epoch + 119), [])
        for other in (dict(cfg, patrol=2), dict(cfg, start=self.cfg["end"])):
            self.assertEqual(recent_usage.rates(self.db, other, epoch, epoch + 450), [])

    def test_day_rates_clip_expired_minutes_and_tolerate_unavailable_history(self):
        for minute in (0, 1):
            recent_usage.record(self.db, self.at(minute), {1: (0, 60_000_000)})
        cfg = self.at(1440)
        epoch = int(self.start.timestamp())
        self.assertEqual(
            recent_usage.rates(self.db, cfg, epoch, epoch + 86400),
            [(epoch + 60, epoch + 120, 0.0, 1.0)],
        )
        self.db.execute("DROP TABLE recent_usage")
        with self.assertLogs(recent_usage.LOG, "WARNING"):
            self.assertEqual(recent_usage.rates(self.db, cfg, epoch, epoch + 86400), [])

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
