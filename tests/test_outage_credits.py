"""Exercise the complete path from real meter deltas to the optional allowance offsets."""

import csv
import io
import sqlite3
import tempfile
import unittest
from contextlib import closing
from dataclasses import replace
from datetime import timedelta
from pathlib import Path
from unittest.mock import patch

from isolated_state import fresh_state
from test_live_meter import DEVICE, SERVER
from test_recent_usage import GUEST, OTHER, MeterCase

from libertybridge import (
    cli,
    outage_credits,
    outage_usage,
    state,
    traffic,
    upstream,
    upstream_probe,
    usage_reset,
)


class CreditTests(MeterCase):
    def setUp(self):
        super().setUp()
        self.epoch = int(self.start.timestamp())
        self.runtime = Path(self.enterContext(tempfile.TemporaryDirectory())) / "status.json"
        self.enterContext(patch.object(upstream, "CURRENT", self.runtime))
        self.monitor = upstream_probe.Monitor(5)
        self.deltas = {}

    def set_mode(self, name, second=0):
        outage_credits.configure(self.db, self.at(0, seconds=second), name, "operator")

    def report(self, *, count=3, timed=True, first=7, kind="network"):
        for n in range(count):
            stamp = self.epoch + first + n * 5
            result = self.monitor.observe(stamp, kind, attempt=stamp - 3 if timed else None)
        self.runtime.write_bytes(result.encode())
        return result

    def run_polls(self):
        self.poll(0, {})
        self.poll(3, {})
        self.poll(6, {DEVICE: (20, 0)})  # Begins before the first failed connection attempt.
        self.poll(9, {DEVICE: (30, 0), OTHER: (4, 0)})
        self.poll(12, {DEVICE: (50, 0), OTHER: (5, 1)})  # A reply to anyone disqualifies both.
        self.poll(15, {DEVICE: (53, 0), OTHER: (5, 1)})
        self.deltas = {DEVICE: (58, 0), OTHER: (5, 1)}
        self.poll(18, self.deltas)  # Crosses the last confirmed failure.

    def rows(self):
        return [
            tuple(r)
            for r in self.db.execute(
                "SELECT account,uploaded FROM outage_credits ORDER BY ended,account"
            )
        ]

    def test_observe_has_identical_projection_without_adjusting_anyone(self):
        self.assertEqual(outage_credits.mode(self.db), "observe")
        report = self.report()
        with patch.object(upstream, "read", side_effect=AssertionError("writer read evidence")):
            self.run_polls()
        projected = report.details(self.db, self.at(1))["exposure"]
        self.assertEqual(
            (projected["polls"], projected["potential"], projected["applied"]), (3, 17, 0)
        )
        self.assertEqual(self.rows(), [])
        self.assertEqual(state.totals(self.db, self.at(1)), dict(up=63, down=1))
        self.set_mode("auto", 19)
        self.poll(21, self.deltas)
        self.report(count=1, first=22)
        self.poll(24, self.deltas)
        self.assertEqual(self.rows(), [])  # No backdating of an ongoing outage.

    def test_auto_expands_one_confirmed_interval_at_a_time_and_survives_replay(self):
        self.set_mode("auto")
        report = self.report()
        self.run_polls()
        self.assertEqual(self.rows(), [(1, 10), (2, 4), (1, 3)])
        cfg = self.at(0, seconds=18)
        projected = report.details(self.db, cfg)["exposure"]
        self.assertEqual(projected["potential"], 17)
        self.assertEqual(projected["applied"], 17)
        self.assertEqual([r["applied"] for r in projected["rows"]], [13, 4])
        self.assertEqual(outage_credits.applied(self.db, cfg, 1), 13)
        self.assertEqual(state.totals(self.db, cfg, 1), dict(up=58, down=0))
        self.assertEqual(state.totals(self.db, cfg), dict(up=63, down=1))
        self.set_mode("auto", 18)  # Resaving the setting must not reset eligibility.
        self.poll(21, self.deltas)
        extended = self.report(first=22, count=1)
        self.poll(24, self.deltas)
        self.assertEqual(self.rows(), [(1, 10), (2, 4), (1, 3), (1, 5)])
        self.assertEqual(extended.details(self.db, self.at(1))["exposure"]["applied"], 22)
        self.db.execute("UPDATE outage_settings SET through=0")
        outage_credits.reconcile(self.db, self.at(0, seconds=25))
        self.assertEqual(len(self.rows()), 4)
        self.set_mode("disabled", 25)
        self.poll(27, {DEVICE: (65, 0), OTHER: (5, 1)})
        self.assertEqual(self.db.execute("SELECT count(*) FROM outage_polls").fetchone()[0], 9)
        self.assertEqual(outage_credits.applied(self.db, cfg, 1), 18)
        rows = list(csv.DictReader(io.StringIO(outage_credits.export(self.db, cfg))))
        self.assertEqual(
            [(r["Account"], r["Credited upload bytes"]) for r in rows], [("1", "18"), ("2", "4")]
        )
        self.db.execute("DELETE FROM outage_polls")
        self.assertEqual(outage_credits.applied(self.db, cfg, 1), 18)
        usage_reset.clear(self.db)
        self.assertEqual(self.rows(), [])
        self.assertEqual(outage_credits.mode(self.db), "disabled")

    def test_stale_restarted_untimed_or_mixed_history_cannot_post(self):
        self.set_mode("auto")
        self.run_polls()
        r = self.report()
        outage_credits.reconcile(self.db, self.at(1))
        self.assertFalse(self.rows())
        restarted = upstream_probe.Monitor(5, r.history).observe(self.epoch + 19, "ok")
        self.runtime.write_bytes(restarted.encode())
        outage_credits.reconcile(self.db, self.at(0, seconds=20))
        self.assertFalse(self.rows())
        for kind in ("dns_ok", "dns", "tls", "network"):
            self.monitor = upstream_probe.Monitor(5)
            self.report(kind=kind, timed=False)
            outage_credits.reconcile(self.db, self.at(0, seconds=20))
            self.assertFalse(self.rows())
        self.runtime.write_bytes(replace(r, history=r.history + r.history).encode())
        outage_credits.reconcile(self.db, self.at(0, seconds=20))
        self.assertFalse(self.rows())
        self.runtime.write_bytes(r.encode())
        outage_credits.reconcile(self.db, self.at(0, seconds=20))
        self.assertEqual(len(self.rows()), 3)

    def test_lost_credit_transaction_retries_safely_without_losing_the_gross_ledger(self):
        self.set_mode("auto")
        self.report()
        self.db.execute("""CREATE TEMP TRIGGER bad BEFORE INSERT ON outage_credits
            WHEN NEW.account=2 BEGIN SELECT RAISE(ABORT,'unavailable'); END""")
        with self.assertLogs(outage_credits.LOG, "WARNING"):
            self.run_polls()
        self.assertEqual(self.rows(), [])
        self.assertEqual(state.totals(self.db, self.at(1)), dict(up=63, down=1))
        self.db.execute("DROP TRIGGER bad")
        self.poll(21, self.deltas)
        self.assertEqual(len(self.rows()), 3)
        self.assertEqual(state.totals(self.db, self.at(1)), dict(up=63, down=1))

    def test_clock_rollback_cannot_apply_previously_unprocessed_evidence(self):
        self.set_mode("auto")
        self.run_polls()
        self.report()
        for second in (3, 6, 9, 12, 15, 18, 21):
            self.poll(second, {DEVICE: (300 + second, 0), OTHER: (5, 1)})
        self.assertFalse(self.rows())

    def test_slow_writer_and_unassigned_downloads_cannot_prove_an_outage(self):
        self.set_mode("auto")
        self.poll(0, {})
        self.poll(17, {}, sampled=5)
        self.poll(20, {DEVICE: (20, 0)})
        self.poll(23, {DEVICE: (40, 0), GUEST: (0, 1)})
        self.poll(26, {DEVICE: (50, 0), GUEST: (0, 1)})
        report = self.report(count=5)
        self.poll(29, {DEVICE: (50, 0), GUEST: (0, 1)})
        self.assertEqual(self.rows(), [(1, 10)])
        projected = report.details(self.db, self.at(1))["exposure"]
        self.assertEqual((projected["uploaded"], projected["potential"]), (30, 10))
        self.assertEqual(state.totals(self.db, self.at(1), 1)["up"], 50)

    def test_bypass_downloads_veto_all_crews_uploads_only_in_the_same_interval(self):
        self.set_mode("auto")
        report = self.report()
        for second in (0, 3, 6):
            self.poll(second, {})
        self.poll(9, {DEVICE: (10, 0), OTHER: (4, 0), SERVER: (0, 1)})
        # The server's cumulative download stays at 1. Only new replies disqualify a poll.
        self.poll(12, {DEVICE: (15, 0), OTHER: (4, 0), SERVER: (9, 1)})
        readings = {DEVICE: (22, 0), OTHER: (12, 0), SERVER: (9, 2)}
        self.poll(15, readings)
        self.poll(18, readings)
        cfg = self.at(1)
        self.assertEqual(self.rows(), [(1, 5)])
        details = report.details(self.db, cfg)
        for data in (details["exposure"], details["history"][0]["exposure"]):
            self.assertEqual((data["infrastructure_polls"], data["legacy_polls"]), (2, 0))
            self.assertEqual((data["uploaded"], data["downloaded"]), (34, 0))
            self.assertEqual((data["potential"], data["applied"]), (5, 5))
        self.assertEqual(state.totals(self.db, cfg), dict(up=34, down=0))
        for uid, used in ((1, 17), (2, 12)):
            account = self.db.execute("SELECT * FROM accounts WHERE id=?", (uid,)).fetchone()
            self.assertEqual(state.balance(self.db, cfg, account)["used"], used)

    def test_no_configured_infrastructure_still_observes_quiet_intervals(self):
        self.db.execute("DELETE FROM policy WHERE category='infrastructure'")
        self.policy = traffic.policy(self.db)
        self.assertFalse(self.policy[1])
        self.set_mode("auto")
        report = self.report()
        self.run_polls()
        data = report.details(self.db, self.at(1))["exposure"]
        self.assertEqual((data["infrastructure_polls"], data["legacy_polls"]), (0, 0))
        self.assertEqual((data["potential"], data["applied"]), (17, 17))

    def test_older_probe_report_cannot_authorize_even_current_meter_intervals(self):
        self.set_mode("auto")
        self.run_polls()
        current = self.report()
        previous = replace(current, version=3)
        self.runtime.write_bytes(previous.encode())
        cfg = self.at(0, seconds=20)
        self.assertEqual(upstream.read(now=self.epoch + 20), previous)
        self.assertEqual(previous.details(self.db, cfg)["exposure"]["potential"], 17)
        outage_credits.reconcile(self.db, cfg)
        self.assertEqual(self.rows(), [])
        self.runtime.write_bytes(current.encode())
        outage_credits.reconcile(self.db, cfg)
        self.assertEqual(self.rows(), [(1, 10), (2, 4), (1, 3)])

    def test_schema_29_upgrade_preserves_estimates_and_credits_but_cannot_backfill(self):
        self.set_mode("auto")
        self.report()
        self.run_polls()
        self.poll(21, self.deltas)
        cfg = self.at(1)
        account = self.db.execute("SELECT * FROM accounts WHERE id=1").fetchone()
        balance = state.balance(self.db, cfg, account)
        self.assertEqual(balance["credited"], 13)
        self.db.execute("ALTER TABLE outage_polls DROP COLUMN infrastructure_down")
        self.db.execute("PRAGMA user_version=29")
        self.db.commit()
        state.init()
        self.db.execute("BEGIN IMMEDIATE")
        self.assertEqual(outage_credits.mode(self.db), "auto")
        self.assertEqual(
            self.db.execute("SELECT count(infrastructure_down) FROM outage_polls").fetchone()[0], 0
        )
        # Five additional upload bytes at second 18 now fall inside a confirmed
        # outage. The old meter never verified silence from infrastructure.
        extended = self.report(first=22, count=1)
        self.poll(24, self.deltas)
        self.assertEqual(state.balance(self.db, cfg, account), balance)
        self.assertEqual(self.rows(), [(1, 10), (2, 4), (1, 3)])
        exposure = extended.details(self.db, cfg)["exposure"]
        self.assertEqual((exposure["potential"], exposure["legacy_potential"]), (22, 22))
        self.assertEqual((exposure["applied"], exposure["legacy_polls"]), (17, 5))
        self.assertEqual([r["legacy_potential"] for r in exposure["rows"]], [18, 4])
        current = self.report(first=27, count=1)
        self.poll(27, {**self.deltas, DEVICE: (65, 0)})
        mixed = current.details(self.db, cfg)["exposure"]
        self.assertEqual((mixed["potential"], mixed["legacy_potential"]), (29, 22))
        self.assertEqual((mixed["applied"], mixed["legacy_polls"]), (24, 5))
        self.assertEqual((mixed["polls"], mixed["infrastructure_polls"]), (7, 0))

    def test_malformed_meter_rows_do_not_post_or_block_real_usage(self):
        self.set_mode("auto")
        self.run_polls()
        self.report()
        for payload in (
            "[" * 12000,
            "null",
            "[[true,1,0]]",
            "[[1,1,null]]",
            "[[1,1,0],[1,2,0]]",
            "[[1,-1,0]]",
            "[[1,9223372036854775808,0]]",
        ):
            with self.subTest(payload=payload[:30]):
                self.db.execute("SAVEPOINT damaged")
                self.db.execute("UPDATE outage_polls SET deltas=?", (payload,))
                self.poll(21, {DEVICE: (68, 0), OTHER: (5, 1)})
                self.assertFalse(self.rows())
                self.assertEqual(state.totals(self.db, self.at(1), 1)["up"], 68)
                self.db.execute("ROLLBACK TO damaged")
                self.db.execute("RELEASE damaged")

    def test_posting_requires_current_samples_even_if_history_and_counts_are_valid(self):
        self.set_mode("auto")
        self.run_polls()
        self.report()
        report = self.report(first=22, count=upstream.SAMPLE_LIMIT, kind="ok")
        self.assertTrue(report.history[0].outage)
        self.assertEqual(upstream.read(now=report.checked), report)
        outage_credits.reconcile(self.db, self.at(0, seconds=report.checked - self.epoch))
        self.assertFalse(self.rows())

    def test_credits_follow_uploads_when_a_plan_boundary_moves_within_an_hour(self):
        self.set_mode("auto")
        self.poll(0, {})
        self.poll(3, {DEVICE: (20, 0)})
        self.poll(60, {DEVICE: (20, 0)})
        self.poll(63, {DEVICE: (25, 0)})
        self.report(first=62)
        self.poll(72, {DEVICE: (25, 0)})
        self.assertEqual(self.rows(), [(1, 5)])
        after = dict(self.at(2), start=(self.start + timedelta(minutes=1)).isoformat())
        self.assertEqual(state.totals(self.db, after, 1)["up"], 5)
        self.assertEqual(outage_credits.applied(self.db, after, 1), 5)

    def test_rollover_and_invalid_mode(self):
        with self.assertRaises(ValueError):
            self.set_mode("automatic")
        self.assertEqual(outage_credits.mode(self.db), "observe")
        self.set_mode("auto")
        self.run_polls()
        self.report()
        cfg = self.at(0, seconds=20)
        for outside in [
            dict(cfg, patrol=2),
            dict(cfg, start=(self.start + timedelta(seconds=19)).isoformat()),
        ]:
            self.db.execute("SAVEPOINT wrong_scope")
            outage_credits.reconcile(self.db, outside)
            self.assertEqual(self.rows(), [])
            self.db.execute("ROLLBACK TO wrong_scope")
            self.db.execute("RELEASE wrong_scope")
        self.poll(3, {DEVICE: (60, 0), OTHER: (5, 1)})
        self.poll(6, {DEVICE: (70, 0), OTHER: (5, 1)})
        outage_credits.reconcile(self.db, cfg)
        self.assertFalse(self.rows())


class CreditUpgradeTests(unittest.TestCase):
    def test_upgrades_are_observe_only_and_backup_keeps_credits_without_poll_history(self):
        fresh_state(self)
        for version in (24, 25, 26):
            with state.database(write=True) as db:
                db.execute("DROP TABLE outage_credits")
                db.execute("DROP TABLE outage_settings")
                db.execute("ALTER TABLE outage_polls DROP COLUMN unassigned_down")
                db.execute("ALTER TABLE outage_polls DROP COLUMN infrastructure_down")
                db.execute(f"PRAGMA user_version={version}")
            state.init()
            with state.database() as db:
                self.assertEqual(outage_credits.mode(db), "observe")
                self.assertEqual(
                    db.execute("PRAGMA user_version").fetchone()[0], state.SCHEMA_VERSION
                )
        with state.database(write=True) as db:
            cfg = state.config(db)
            outage_credits.configure(db, cfg, "auto", "operator")
            stamp = cfg["as_of"].isoformat()
            db.execute(
                "INSERT INTO people(id,name_key,full_name) VALUES(1,'example','Alex Example')"
            )
            db.execute(
                "INSERT INTO outage_credits VALUES(1,?,1,1,123,?,8,100,?)",
                (cfg["start"], stamp, stamp),
            )
            outage_usage.record(db, cfg, cfg["as_of"], None, {}, {})
        state.init()
        with closing(sqlite3.connect(cli.backup())) as copy:
            self.assertEqual(outage_credits.mode(copy), "auto")
            self.assertEqual(copy.execute("SELECT count(*) FROM outage_polls").fetchone()[0], 0)
            self.assertEqual(outage_credits.applied(copy, cfg, 1), 8)
