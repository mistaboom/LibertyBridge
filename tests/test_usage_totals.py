"""Cross-check the advisory day cache against authoritative usage ranges."""

import unittest
from datetime import UTC, datetime, timedelta

from isolated_state import fresh_state, writable_database

from libertybridge import accounts, inbox, recent_usage, state, usage_events, usage_warnings
from libertybridge.billing import GB


def _crew(db):
    for uid in (1, 2):
        db.execute(
            """INSERT INTO accounts(id,patrol,username,full_name,name_key,created,status,
                                    quota_mode,custom_bytes)
               VALUES(?,1,?,'Taylor Example','taylor example',?,'active','custom',?)""",
            (uid, f"example{uid}", state.now(), 10 * GB),
        )
        db.execute(
            "UPDATE accounts SET person=? WHERE id=?", (accounts.create_person(db, uid), uid)
        )
        accounts.bind_browser(db, uid, f"device{uid}", "Tablet")


class DailyCacheTests(unittest.TestCase):
    def setUp(self):
        self.db = writable_database(self)
        _crew(self.db)
        self.cfg = dict(
            state.config(self.db),
            start="2026-03-01T00:00:00+00:00",
            end="2026-04-01T00:00:00+00:00",
            as_of=datetime(2026, 3, 10, tzinfo=UTC),
        )

    def check_totals(self, expected):
        self.assertEqual(accounts.cycle_usage(self.db, self.cfg), expected)
        for person in (1, 2):
            raw = state.totals(self.db, self.cfg, person)
            self.assertEqual(expected.get(person, 0), raw["up"] + raw["down"])

    def test_partial_days_and_inclusive_start_across_dst(self):
        start = datetime(2026, 3, 7, 23, 15, tzinfo=UTC)
        end = start + timedelta(hours=47)
        tick = timedelta(microseconds=1)
        middle = start + timedelta(hours=1)
        for i, stamp in enumerate((start - tick, start, middle, end - tick, end)):
            self.db.execute("INSERT INTO usage VALUES(1,1,?,?,1)", (stamp.isoformat(), i))
        self.check_totals({1: 15})
        self.cfg.update(start=start.isoformat(), end=end.isoformat())
        self.check_totals({1: 9})
        self.cfg["end"] = middle.isoformat()
        self.check_totals({1: 2})
        self.cfg["end"] = (start + tick).isoformat()
        self.check_totals({1: 2})

    def test_mutations_rollback_and_identity_changes_share_the_transaction(self):
        stamp = self.cfg["start"]
        self.db.execute("INSERT INTO usage VALUES(1,1,?,1,2)", (stamp,))
        self.db.execute("INSERT INTO usage VALUES(1,2,?,5,7)", (stamp,))
        self.check_totals({1: 15})
        self.db.execute("SAVEPOINT edits")
        self.db.execute("INSERT OR REPLACE INTO usage VALUES(1,1,?,2,3)", (stamp,))
        self.check_totals({1: 17})
        self.db.execute("UPDATE usage SET uploaded=13, downloaded=17 WHERE device=1")
        self.check_totals({1: 42})
        self.db.execute("UPDATE usage SET person=2,uploaded=12 WHERE device=1")
        self.check_totals({1: 12, 2: 29})
        self.db.execute("UPDATE usage SET stamp=? WHERE device=1", (self.cfg["end"],))
        self.check_totals({1: 12})
        self.db.execute("DELETE FROM usage WHERE device=2")
        self.check_totals({})
        self.db.execute("ROLLBACK TO edits")
        self.db.execute("RELEASE edits")
        self.check_totals({1: 15})
        self.assertEqual(
            [tuple(row) for row in self.db.execute("SELECT * FROM usage_days")],
            [(1, stamp[:10], 2, 6, 9)],
        )
        self.db.execute("UPDATE accounts SET quota_mode='unlimited'")
        self.assertEqual(accounts.cycle_usage(self.db, self.cfg, capped_only=True), {})
        self.check_totals({1: 15})

    def test_changed_people_only_and_large_batches(self):
        self.db.executemany(
            "INSERT INTO usage VALUES(?,?,?,0,?)",
            ((uid, uid, self.cfg["start"], 11 * GB) for uid in (1, 2)),
        )
        self.assertEqual(accounts.cycle_usage(self.db, self.cfg, people=()), {})
        self.assertEqual(accounts.cycle_usage(self.db, self.cfg, people={1}), {1: 11 * GB})
        both = [1, *range(3, 310), 2]
        self.assertEqual(
            accounts.cycle_usage(self.db, self.cfg, people=both), {1: 11 * GB, 2: 11 * GB}
        )
        usage_events.observe(self.db, self.cfg)
        self.db.execute("UPDATE usage SET downloaded=0")
        usage_events.observe(self.db, self.cfg, people={1})
        self.assertEqual(
            [
                tuple(row)
                for row in self.db.execute(
                    "SELECT account,active FROM usage_events ORDER BY account"
                )
            ],
            [(1, 0), (2, 1)],
        )

    def test_badge_keeps_time_settings_limits_and_reviews_live(self):
        def count():
            return inbox.count(inbox.summary(self.db, self.cfg, {"enabled": False}))

        self.assertEqual(count(), 0)
        self.db.execute("INSERT INTO usage VALUES(1,1,?,0,?)", (self.cfg["start"], 8 * GB))
        self.assertEqual(count(), 1)
        recent_usage.record(self.db, self.cfg, {1: (GB, GB)})
        self.assertEqual(count(), 2)
        self.cfg["as_of"] += timedelta(hours=1)
        self.assertEqual(count(), 1)
        form = usage_warnings.read(self.db).form()
        usage_warnings.save(self.db, "reviewer", form | {"percent": "90"})
        self.assertEqual(count(), 0)
        self.db.execute("UPDATE accounts SET custom_bytes=? WHERE id=1", (8 * GB,))
        warning = inbox.summary(self.db, self.cfg, {"enabled": False})[0].details[0]
        self.assertEqual(warning.kind, "over")
        usage_warnings.review(
            self.db, self.cfg, "reviewer", dict(id=1, kind="over", token=warning.token)
        )
        self.assertEqual(count(), 0)
        self.db.execute("UPDATE accounts SET custom_bytes=? WHERE id=1", (7 * GB,))
        self.assertEqual(count(), 1)
        self.cfg.update(start=self.cfg["end"], end="2026-05-01T00:00:00+00:00")
        self.assertEqual(count(), 0)


class DailyCacheUpgradeTests(unittest.TestCase):
    def test_upgrade_backfills_cache_and_handles_two_cycles_sharing_a_large_day(self):
        fresh_state(self)
        start = "2026-03-01T00:00:00+00:00"
        cutoff = "2026-03-01T12:00:00+00:00"
        maximum = 2**63 - 1
        with state.database(write=True) as db:
            _crew(db)
            for trigger in ("add", "remove", "extend", "move"):
                db.execute(f"DROP TRIGGER usage_days_{trigger}")
            db.execute("DROP TABLE usage_days")
            db.execute("PRAGMA user_version=23")
            db.execute("INSERT INTO usage VALUES(1,1,?,?,1)", (start, maximum))
            db.execute("INSERT INTO usage VALUES(1,1,?,2,3)", (cutoff,))
            db.execute("INSERT INTO usage VALUES(2,2,?,4,5)", (cutoff,))
            before = list(db.execute("SELECT * FROM usage ORDER BY rowid"))
        state.init()
        state.init()
        with state.database(write=True) as db:
            self.assertEqual(list(db.execute("SELECT * FROM usage ORDER BY rowid")), before)
            self.assertEqual(db.execute("PRAGMA user_version").fetchone()[0], state.SCHEMA_VERSION)
            cfg = dict(state.config(db), start=cutoff, end="2026-04-01T00:00:00+00:00")
            self.assertEqual(accounts.cycle_usage(db, cfg), {1: 5, 2: 9})
            db.execute("DELETE FROM usage WHERE stamp=?", (start,))
            # The rounded day counter cannot recover two bytes by subtraction.
            cfg["start"] = start
            self.assertEqual(accounts.cycle_usage(db, cfg), {1: 5, 2: 9})
