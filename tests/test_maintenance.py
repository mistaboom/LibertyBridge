import os
import sqlite3
import unittest
from contextlib import closing
from tempfile import TemporaryDirectory
from unittest.mock import patch

from libertybridge import cli, state


class MaintenanceTests(unittest.TestCase):
    def setUp(self):
        tmp = self.enterContext(TemporaryDirectory())
        self.enterContext(patch.dict(os.environ, LIBERTYBRIDGE_DATA=tmp))
        state.init()

    def test_waiting_writer_retries_only_begin_and_restores_timeout(self):
        with state.database(write=True) as other:
            # Simulate the first writer finishing between reservation attempts.
            with patch.object(state.time, "sleep", side_effect=lambda _: other.commit()) as retry:
                with state.database(write=True) as db:
                    self.assertTrue(db.in_transaction)
                    self.assertEqual(db.execute("PRAGMA busy_timeout").fetchone()[0], 8000)
                retry.assert_called_once()

    def test_busy_writer_stops_at_deadline_without_replaying_a_transaction(self):
        with state.database(write=True), patch.object(state, "LOCK_SECONDS", 0):
            with self.assertRaises(sqlite3.OperationalError) as error:
                with state.database(write=True):
                    self.fail("Entered a transaction with no write lock")
            self.assertEqual(error.exception.sqlite_errorcode, sqlite3.SQLITE_BUSY)

    def test_snapshot_strips_sessions_and_setup_codes_only_in_copy(self):
        with state.database(write=True) as db:
            db.execute("INSERT INTO sessions VALUES('hash','csrf',NULL,NULL,'admin',3000000000)")
            db.execute(
                "INSERT INTO accounts(id,patrol,username,full_name,name_key,created,status) VALUES(1,1,'alex','Alex Smith','alex smith','2026','pending')"
            )
            db.execute("INSERT INTO password_setup VALUES(1,'testhash',123)")
            db.execute("UPDATE settings SET patrol=5")
        copy = cli.backup()
        self.assertEqual(copy.stat().st_mode & 0o777, 0o600)
        with closing(sqlite3.connect(copy)) as db:
            self.assertEqual(db.execute("SELECT patrol FROM settings").fetchone()[0], 5)
            for table in ["sessions", "password_setup"]:
                self.assertIsNone(db.execute("SELECT * FROM " + table).fetchone())
        with state.database() as db:
            for table in ["sessions", "password_setup"]:
                self.assertIsNotNone(db.execute("SELECT * FROM " + table).fetchone())

    def test_rotation_and_daily_replacement(self):
        first = cli.backup()
        for day in range(1, 10):
            (first.parent / f"libertybridge-2001-01-{day:02d}.sqlite3").touch()
        unrelated = first.parent / "preserve.sqlite3"
        unrelated.touch()
        self.assertEqual(first, cli.backup())
        self.assertTrue(unrelated.exists())
        self.assertEqual(len(list(first.parent.glob("libertybridge-*.sqlite3"))), 7)
        self.assertFalse((first.parent / "libertybridge-2001-01-03.sqlite3").exists())

    def test_no_snapshot_of_missing_store(self):
        state.location().unlink()
        with self.assertRaises(FileNotFoundError):
            cli.backup()
        self.assertFalse(state.location().exists())
