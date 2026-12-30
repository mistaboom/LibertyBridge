"""Read-only, local dashboard diagnostics with a disposable data store."""

import io
import subprocess
import unittest
from contextlib import redirect_stdout
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from unittest.mock import patch

from isolated_state import fresh_state

from libertybridge import cli, health, state, traffic, web


class HealthTests(unittest.TestCase):
    def setUp(self):
        fresh_state(self)
        self.path = state.location()
        self.query = self.enterContext(patch.object(health.subprocess, "run"))
        self.query.return_value.stdout = b"yes\n"
        health._clock.cache_clear()
        self.addCleanup(health._clock.cache_clear)

    def test_historical_unsupported_frames_have_no_report_time_after_upgrade(self):
        clock = self.enterContext(patch.object(traffic, "time"))
        clock.time.return_value = 1000
        with state.database(write=True) as db:
            for column in (
                "last_unsupported",
                "counter_gaps",
                "counter_fault",
                "grant_state",
                "granted_infrastructure",
                "granted_devices",
                "management_address",
                "capture_seq",
            ):
                db.execute(f"ALTER TABLE traffic_state DROP COLUMN {column}")
            db.execute("PRAGMA user_version=11")
            db.execute("UPDATE traffic_state SET capture=999,controller=999,unsupported=2")
        for _ in range(2):
            self.assertEqual(web.health()["status"], "ok")
            with redirect_stdout(io.StringIO()) as output:
                cli.status()
            self.assertIn("Unsupported frames · 2 total · Last reported unknown", output.getvalue())
            self.assertNotIn("incomplete", output.getvalue())
            state.init()

    def test_recent_unsupported_frames_warn_separately_from_worker_health(self):
        clock = self.enterContext(patch.object(traffic, "time"))
        clock.time.return_value = 1000
        with state.database(write=True) as db:
            db.execute(
                "UPDATE traffic_state SET capture=1000,controller=1000,unsupported=3,last_unsupported=1000"
            )
        self.assertEqual(web.health()["status"], "ok")
        with redirect_stdout(io.StringIO()) as output:
            cli.status()
        self.assertIn("Last reported 1970-01-01 00:16:40 UTC", output.getvalue())
        self.assertIn("Linux counts forwarded bytes separately", output.getvalue())
        with state.database(write=True) as db:
            db.execute("UPDATE traffic_state SET counter_fault=1")
            self.assertIn("forwarded byte counts", traffic.status(db, None)["error"])
        self.assertEqual(web.health()["status"], "degraded")
        with state.database(write=True) as db:
            db.execute("UPDATE traffic_state SET counter_fault=0, capture=0")
            self.assertIn("meter", traffic.status(db, None)["error"])
            for age, warned in [(-1, False), (299, True), (300, False)]:
                clock.time.return_value = now = 1000 + age
                db.execute("UPDATE traffic_state SET capture=?,controller=?", (now, now))
                info = traffic.status(db, None)
                self.assertTrue(info["healthy"] and info["ready"])
                self.assertEqual(bool(info["classification_warning"]), warned)
                self.assertEqual((info["unsupported"], info["last_unsupported"]), (3, 1000))

    def test_local_clock_is_cached_and_failures_are_unknown(self):
        with patch.object(health.time, "monotonic", return_value=600):
            self.assertTrue(health.snapshot().synchronized)
            self.assertTrue(health.snapshot().synchronized)
        self.query.assert_called_once()
        self.query.return_value.stdout = b"no\n"
        self.assertIs(health._clock(11), False)
        self.query.return_value.stdout = b"?"
        self.assertIsNone(health._clock(12))
        self.query.side_effect = subprocess.TimeoutExpired("timedatectl", 0.3)
        self.assertIsNone(health._clock(13))
        self.query.side_effect = FileNotFoundError
        self.assertIsNone(health._clock(14))

    def test_database_zip_and_snapshot_usage(self):
        now = datetime.now(UTC)
        self.assertIn("No local snapshots", health.snapshot().backup_warning(now))
        with state.database(write=True) as db:
            db.execute(
                """INSERT INTO patrol_archives VALUES (1,'Test',?,'Lab',1,1,42,'test',zeroblob(42))""",
                (state.now(),),
            )
            self.assertEqual(health.snapshot(db).archives, 42)
        backup = cli.backup()
        (backup.parent / "ignored.sqlite3").touch()
        (backup.parent / "libertybridge-2001-01-01.sqlite3").symlink_to(self.path)
        report = health.snapshot()
        self.assertEqual(report.database, self.path.stat().st_size)
        self.assertEqual(report.archives, 42)
        self.assertEqual(report.backups, backup.stat().st_size)
        self.assertEqual(report.latest, datetime.fromtimestamp(backup.stat().st_mtime, UTC))
        self.assertEqual(report.backup_warning(now), "")
        self.assertIn("36 hours", report.backup_warning(now + timedelta(days=2)))
        self.assertIn("future", report.backup_warning(now - timedelta(days=1)))
        self.assertEqual(report.clock, "Synchronized")
        with redirect_stdout(io.StringIO()) as output:
            cli.status()
        self.assertIn("42 bytes of patrol ZIPs", output.getvalue())
        self.assertIn("Latest snapshot", output.getvalue())

    def test_missing_or_unreadable_state_never_creates_files(self):
        self.path.unlink()
        with (
            patch.object(health.shutil, "disk_usage", side_effect=OSError),
            patch.object(health.os, "scandir", side_effect=PermissionError),
        ):
            report = health.snapshot()
        self.assertFalse(self.path.exists())
        self.assertFalse(report.low_space)
        self.assertIsNone(report.free)
        self.assertIsNone(report.archives)
        self.assertIsNone(report.backups)
        self.assertIsNone(report.database)
        self.assertIn("Cannot check", report.backup_warning(datetime.now(UTC)))

    def test_health_template_and_low_space_warning(self):
        with state.database() as db:
            cfg = state.config(db)
            cfg["as_of"] = datetime(2026, 1, 1, tzinfo=UTC)
            with patch.object(
                health.shutil, "disk_usage", return_value=SimpleNamespace(free=5, total=100)
            ):
                report = health.snapshot(db)
        self.assertTrue(report.low_space)
        rendered = web.templates.get_template("health.html").render(
            cfg=cfg, plan=cfg["plan"], health=report
        )
        self.assertIn("Dec 31, 2025", rendered)
        self.assertIn("4:00 PM PST", rendered)
        self.assertIn("Low disk space", rendered)
        self.assertIn("No local snapshots found", rendered)
