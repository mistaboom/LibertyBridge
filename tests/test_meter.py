import os
import sqlite3
import unittest
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from datetime import UTC, datetime, timedelta, timezone
from tempfile import TemporaryDirectory
from unittest.mock import patch

from libertybridge import state
from libertybridge.meter import Sample, import_usage

FIRST = Sample(7, 5, datetime(2024, 3, 1, tzinfo=UTC), 6, 4)
SECOND = replace(FIRST, device=6, uploaded=0, downloaded=8)


class MeterTests(unittest.TestCase):
    def setUp(self):
        directory = self.enterContext(TemporaryDirectory())
        self.enterContext(patch.dict(os.environ, LIBERTYBRIDGE_DATA=directory))
        clock = self.enterContext(patch.object(state, "datetime", wraps=datetime))
        clock.now.return_value = datetime(2024, 2, 1, tzinfo=UTC)
        state.init()
        with state.database(write=True) as db:
            db.execute(
                "INSERT INTO people(id,full_name,name_key) VALUES(7,'Morgan Stone','morgan stone')"
            )
            db.execute(
                """
                INSERT INTO accounts(id,patrol,person,username,full_name,name_key,created,
                                     status,approved_at,approved_by,quota_mode,custom_bytes)
                VALUES(4,1,7,'morgan','Morgan Stone','morgan stone',?,
                       'active',?,'tester','custom',12)
            """,
                (state.now(), state.now()),
            )
            db.execute(
                """
                INSERT INTO acceptance(account,version,accepted_at,method,signature)
                VALUES(4,1,?,'typed','Morgan Stone')
            """,
                (state.now(),),
            )
            db.executemany(
                """
                INSERT INTO devices(id,account,browser_key,name,last_login)
                VALUES(?,4,?,'Test device',?)
            """,
                [(5, "one", state.now()), (6, "two", state.now())],
            )
        clock.now.return_value = datetime(2024, 3, 15, tzinfo=UTC)

    def balance(self, db):
        account = db.execute("SELECT * FROM accounts WHERE id=4").fetchone()
        return state.balance(db, state.config(db), account)

    def test_retries_across_restart_and_time_zones(self):
        equivalent = replace(FIRST, stamp=FIRST.stamp.astimezone(timezone(timedelta(hours=-8))))
        with state.database(write=True) as db:
            self.assertEqual(import_usage(db, [equivalent, FIRST]), 1)
            self.assertEqual(
                db.execute("SELECT stamp FROM usage").fetchone()[0], FIRST.stamp.isoformat()
            )
        state.init()
        with state.database(write=True) as db:
            self.assertEqual(import_usage(db, [FIRST]), 0)
            db.execute("UPDATE devices SET revoked=1")
            self.assertEqual(import_usage(db, [FIRST]), 0)
            self.assertEqual(self.balance(db)["used"], 10)

    def test_concurrent_collectors_commit_once(self):
        def submit(_):
            with state.database(write=True) as db:
                return import_usage(db, [FIRST, SECOND])

        with ThreadPoolExecutor(max_workers=2) as workers:
            self.assertEqual(sorted(workers.map(submit, range(2))), [0, 2])

    def test_conflict_rolls_back_only_the_batch(self):
        with state.database(write=True) as db:
            import_usage(db, [FIRST])
            with self.assertRaisesRegex(ValueError, "Conflicting"):
                import_usage(db, [SECOND, replace(FIRST, downloaded=9)])
            self.assertEqual(self.balance(db)["used"], 10)
            self.assertEqual(import_usage(db, [SECOND]), 1)

    def test_interrupted_stream_can_be_retried(self):
        def interrupted():
            yield FIRST
            raise OSError("Collector interrupted")

        with state.database(write=True) as db:
            with self.assertRaises(OSError):
                import_usage(db, interrupted())
            self.assertEqual(self.balance(db)["used"], 0)
            self.assertEqual(import_usage(db, [FIRST, SECOND]), 2)

    def test_final_delta_over_limit_and_late_samples(self):
        late = replace(FIRST, stamp=FIRST.stamp + timedelta(microseconds=1), downloaded=0)
        with state.database(write=True) as db:
            self.assertEqual(import_usage(db, [FIRST, SECOND]), 2)
            self.assertEqual(self.balance(db)["left"], 0)
            self.assertEqual(import_usage(db, [SECOND, late]), 1)
            self.assertEqual(self.balance(db), dict(up=12, down=12, used=24, limit=12, left=0))
            db.execute("UPDATE accounts SET quota_mode='unlimited',custom_bytes=NULL")
            self.assertEqual(import_usage(db, [replace(late, device=6)]), 1)
            self.assertEqual(self.balance(db)["used"], 30)
            self.assertIsNone(self.balance(db)["left"])

    def test_boundary_is_inclusive_and_history_remains_separate(self):
        previous = replace(FIRST, stamp=FIRST.stamp - timedelta(microseconds=1))
        with state.database(write=True) as db:
            self.assertEqual(import_usage(db, [FIRST, previous]), 2)
            self.assertEqual(self.balance(db)["used"], 10)
            self.assertEqual(db.execute("SELECT count(*) FROM usage").fetchone()[0], 2)

    def test_eligibility_required_for_new_samples(self):
        changes = (
            "UPDATE devices SET paused=1",
            "UPDATE devices SET revoked=1",
            "UPDATE accounts SET status='pending'",
            "UPDATE accounts SET status='suspended'",
            "UPDATE accounts SET status='archived'",
            "UPDATE accounts SET approved_at=NULL",
            "UPDATE settings SET patrol=2",
            "DELETE FROM acceptance",
            "INSERT INTO terms SELECT 2,vessel,body,published FROM terms",
        )
        for change in changes:
            with self.subTest(change=change), self.assertRaises(ValueError):
                with state.database(write=True) as db:
                    db.execute(change)
                    import_usage(db, [FIRST])

    def test_bad_data_or_wrong_identity_rolls_back_whole_batch(self):
        invalid = (
            {"device": 99},
            {"person": 8},
            {"device": False},
            {"person": 0},
            {"uploaded": -1},
            {"downloaded": -1},
            {"uploaded": True},
            {"downloaded": 1.5},
            {"uploaded": 0, "downloaded": 0},
            {"uploaded": 2**63},
            {"stamp": datetime(2024, 3, 2)},
            {"stamp": datetime(2020, 1, 1, tzinfo=UTC)},
            {"stamp": datetime.now(UTC) + timedelta(days=1)},
        )
        with state.database(write=True) as db:
            for changes in invalid:
                with self.subTest(changes=changes), self.assertRaises(ValueError):
                    import_usage(db, [SECOND, replace(FIRST, **changes)])
                self.assertEqual(self.balance(db)["used"], 0)

    def test_batch_cannot_overflow_dashboard_totals(self):
        with state.database(write=True) as db:
            with self.assertRaisesRegex(sqlite3.OperationalError, "integer overflow"):
                import_usage(db, [FIRST, replace(SECOND, downloaded=2**63 - 1)])
            self.assertEqual(self.balance(db)["used"], 0)
