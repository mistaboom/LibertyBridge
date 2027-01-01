"""Shared warnings on synthetic accounts, independent of access and billing."""

import sqlite3
import unittest
from contextlib import closing
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from unittest.mock import patch

from isolated_state import fresh_state, writable_database

from libertybridge import accounts, cli, recent_usage, state, usage_events, usage_warnings
from libertybridge.billing import GB
from libertybridge.identity import Problem


class WarningTests(unittest.TestCase):
    def setUp(self):
        self.db = writable_database(self)
        self.cfg = state.config(self.db)
        self.cfg.update(
            start="2026-01-01T00:00:00+00:00",
            end="2026-02-01T00:00:00+00:00",
            as_of=datetime(2026, 1, 15, tzinfo=UTC),
        )
        self.db.execute(
            "INSERT INTO people(id,name_key,full_name) VALUES(1,'alex example','Alex Example')"
        )
        self.db.execute(
            """INSERT INTO accounts(id,patrol,person,username,full_name,name_key,created,status,
                                                quota_mode,custom_bytes)
                           VALUES(1,1,1,'example','Alex Example','alex example',?,'active','custom',?)""",
            (self.cfg["start"], 10 * GB),
        )
        self.db.execute(
            """INSERT INTO devices(id,account,browser_key,name,last_login)
                           VALUES(1,1,'synthetic','Tablet',?)""",
            (self.cfg["start"],),
        )

    def pending(self):
        members = [dict(row) for row in self.db.execute("SELECT * FROM accounts")]
        return {
            w.kind: w
            for w in usage_warnings.pending(
                self.db, self.cfg, members, usage_warnings.read(self.db)
            )
        }

    def review(self, warning):
        form = {"id": str(warning.account), "kind": warning.kind, "token": warning.token}
        usage_warnings.review(self.db, self.cfg, "reviewer", form)

    def save(self, **changes):
        form = usage_warnings.read(self.db).form() | changes
        usage_warnings.save(self.db, "editor", form)

    def test_thresholds_validate_and_preserve_last_good_values(self):
        original = usage_warnings.read(self.db)
        self.assertEqual(
            original.form(),
            {
                "previous": "1",
                "percent": "80",
                "rapid_mode": "on",
                "rapid_gb": "2",
                "minutes": "60",
            },
        )
        for key, values in (
            ("percent", ("0", "-1", "1.5", "100")),
            ("minutes", ("", "0", "1441", "-1")),
            ("rapid_mode", ("", "yes", "no")),
            ("rapid_gb", ("", "0", "-1", "1.0012", "1e2", "NaN", "10000.001", "9" * 8000)),
        ):
            for value in values:
                with self.subTest(key=key, value=value[:10]), self.assertRaises(Problem):
                    self.save(**{key: value})
        self.assertEqual(usage_warnings.read(self.db), original)
        self.save(percent="1", rapid_gb=".001", minutes="1440")
        self.assertEqual(usage_warnings.read(self.db).rapid_bytes, 1_000_000)
        self.save(percent="99", rapid_gb="10000", minutes="1")
        with self.assertRaises(Problem) as blocked:
            self.save(previous="1")
        self.assertEqual(blocked.exception.status, 409)
        self.assertEqual(usage_warnings.read(self.db).revision, 3)

    def test_cards_concurrently_save_only_their_own_fields(self):
        forms = usage_warnings.read(self.db).cards()
        rapid = forms["rapid-use"] | {"rapid_gb": "0.125", "minutes": "25"}
        allowance = forms["allowance"] | {"percent": "68"}
        usage_warnings.save(self.db, "first", rapid | {"percent": "100"})
        self.assertEqual(usage_warnings.read(self.db).percent, 80)
        usage_warnings.save(self.db, "second", allowance | {"rapid_mode": "off"})
        settings = usage_warnings.read(self.db)
        self.assertEqual(
            (settings.percent, settings.rapid_bytes, settings.minutes), (68, 125_000_000, 25)
        )
        for original in forms.values():
            with self.assertRaises(Problem) as stale:
                usage_warnings.save(self.db, "stale", original)
            self.assertEqual(stale.exception.status, 409)
        self.assertEqual(usage_warnings.read(self.db), settings)

    def test_cards_require_explicit_modes_and_valid_enabled_thresholds(self):
        original = usage_warnings.read(self.db)
        rapid, allowance = original.form("rapid-use"), original.form("allowance")
        for invalid in (
            rapid | {"section": "unknown"},
            rapid | {"rapid_gb": ""},
            allowance | {"near_mode": "invalid"},
            allowance | {"percent": ""},
            allowance | {"percent": "100"},
            {key: value for key, value in allowance.items() if key != "near_mode"},
            {key: value for key, value in rapid.items() if key != "rapid_mode"},
        ):
            with self.assertRaises(Problem) as invalid_form:
                usage_warnings.save(self.db, "editor", invalid)
            self.assertEqual(invalid_form.exception.status, 400)
        self.assertEqual(usage_warnings.read(self.db), original)
        usage_warnings.save(self.db, "editor", allowance | {"near_mode": "off"})
        settings = usage_warnings.read(self.db)
        self.assertIsNone(settings.percent)
        self.assertEqual(settings.form("rapid-use"), rapid)
        self.assertEqual(settings.form("allowance")["near_mode"], "off")
        usage_warnings.save(
            self.db, "editor", settings.form("allowance") | {"near_mode": "on", "percent": "90"}
        )
        self.assertEqual(usage_warnings.read(self.db).percent, 90)

    def test_live_cycle_totals_preserve_zero_and_full_width_direction_sums(self):
        maximum = 2**63 - 1
        self.db.execute("INSERT INTO usage VALUES(1,1,?,1,1)", (self.cfg["end"],))
        self.assertEqual(accounts.cycle_usage(self.db, self.cfg), {})
        self.db.execute("INSERT INTO usage VALUES(1,1,?,0,0)", (self.cfg["start"],))
        self.assertEqual(accounts.cycle_usage(self.db, self.cfg), {1: 0})
        self.db.execute(
            "UPDATE usage SET uploaded=?, downloaded=? WHERE stamp=?",
            (maximum, maximum, self.cfg["start"]),
        )
        self.assertEqual(accounts.cycle_usage(self.db, self.cfg), {1: 2 * maximum})
        self.assertEqual(self.pending()["over"].used, 2 * maximum)

    def test_exact_threshold_review_escalation_and_cycle_rollover(self):
        self.db.execute(
            "INSERT INTO usage VALUES(1,1,?,?,?)", (self.cfg["start"], 3 * GB, 5 * GB - 1)
        )
        self.assertFalse(self.pending())
        self.db.execute("UPDATE usage SET uploaded=uploaded+1")
        first = self.pending()["near"]
        self.assertEqual(first.used, 8 * GB)
        self.review(first)
        self.assertFalse(self.pending())
        with self.assertRaises(Problem):
            self.review(first)
        self.save(rapid_gb="1")
        self.assertFalse(self.pending())
        self.db.execute("UPDATE usage SET uploaded=uploaded+?", (2 * GB,))
        self.assertEqual(set(self.pending()), {"over"})
        self.review(self.pending()["over"])
        self.assertFalse(self.pending())
        self.cfg.update(
            start=self.cfg["end"],
            end="2026-03-01T00:00:00+00:00",
            as_of=datetime(2026, 2, 2, tzinfo=UTC),
        )
        self.db.execute("INSERT INTO usage VALUES(1,1,?,?,?)", (self.cfg["start"], 2 * GB, 6 * GB))
        self.assertIn("near", self.pending())
        with self.assertRaises(Problem):
            self.review(first)
        self.db.execute("UPDATE accounts SET custom_bytes=?", (7 * GB,))
        self.assertIn("over", self.pending())

    def test_rapid_window_and_independent_reviews(self):
        self.db.execute("INSERT INTO usage VALUES(1,1,?,?,?)", (self.cfg["start"], 2 * GB, 6 * GB))
        recent_usage.record(self.db, self.cfg, {1: (GB, GB)})
        self.assertEqual(set(self.pending()), {"near", "rapid"})
        warning = self.pending()["rapid"]
        self.review(warning)
        self.cfg["as_of"] += timedelta(minutes=59)
        recent_usage.record(self.db, self.cfg, {1: (GB, GB)})
        self.assertEqual(set(self.pending()), {"near"})
        self.cfg["as_of"] += timedelta(minutes=1)
        self.assertEqual(self.pending()["rapid"].used, 2 * GB)
        with self.assertRaises(Problem):
            self.review(warning)
        self.review(self.pending()["rapid"])
        self.save(percent="75")
        self.assertNotIn("rapid", self.pending())
        self.save(rapid_gb="1.999")
        self.assertIn("rapid", self.pending())
        self.save(percent="", rapid_mode="off")
        self.assertFalse(self.pending())
        self.db.execute("UPDATE usage SET downloaded=?", (12 * GB,))
        self.assertIn("over", self.pending())

    def test_rapid_switch_amount_and_window_reuse_existing_reviews(self):
        recent_usage.record(self.db, self.cfg, {1: (GB, GB)})
        self.cfg["as_of"] += timedelta(minutes=5)
        self.save(rapid_mode="off")
        self.assertFalse(self.pending())
        self.assertIsNone(usage_warnings.read(self.db).rapid_bytes)
        self.assertEqual(usage_warnings.read(self.db).percent, 80)
        self.save(rapid_mode="on", rapid_gb="1.5", minutes="5")
        self.assertFalse(self.pending())
        self.save(minutes="6")
        warning = self.pending()["rapid"]
        self.assertEqual(warning.limit, 1_500_000_000)
        self.review(warning)
        self.save(rapid_mode="on", rapid_gb="1.500", minutes="6")
        self.assertFalse(self.pending())
        legacy = usage_warnings.read(self.db).form()
        del legacy["rapid_mode"]
        usage_warnings.save(self.db, "editor", legacy | {"rapid_gb": ""})
        self.assertEqual(usage_warnings.read(self.db).form()["rapid_mode"], "off")

    def test_unlimited_accounts_and_ineligible_accounts(self):
        recent_usage.record(self.db, self.cfg, {1: (GB, GB)})
        self.db.execute("UPDATE accounts SET quota_mode='unlimited'")
        self.assertEqual(set(self.pending()), {"rapid"})
        self.db.execute("UPDATE accounts SET is_sample=1")
        self.assertFalse(self.pending())
        self.db.execute("UPDATE accounts SET is_sample=0, status='suspended'")
        self.assertFalse(self.pending())

    def test_history_reuses_current_inbox_then_keeps_first_observation_and_review(self):
        self.db.execute("INSERT INTO usage VALUES(1,1,?,?,?)", (self.cfg["start"], 2 * GB, 6 * GB))
        current = self.pending()
        before = self.db.total_changes
        with patch.object(usage_warnings, "pending", side_effect=AssertionError):
            preview = usage_events.recent(self.db, self.cfg, current=current.values())
        self.assertEqual(before, self.db.total_changes)
        self.assertEqual(
            [(e.kind, e.status, e.percent) for e in preview], [("near", "pending", 80)]
        )
        usage_events.observe(self.db, self.cfg)
        self.cfg["as_of"] += timedelta(minutes=5)
        self.db.execute("UPDATE usage SET downloaded=downloaded+?", (GB,))
        usage_events.observe(self.db, self.cfg, {1})
        self.assertEqual(usage_events.recent(self.db, self.cfg), preview)
        self.review(current["near"])
        self.db.execute("UPDATE usage SET downloaded=downloaded+?", (GB,))
        usage_events.observe(self.db, self.cfg)
        history = usage_events.recent(self.db, self.cfg)
        self.assertEqual(
            [(e.kind, e.status) for e in history], [("over", "pending"), ("near", "reviewed")]
        )
        self.assertEqual(history[1].used, 8 * GB)
        self.assertEqual(history[1].limit, 10 * GB)
        self.assertEqual(history[1].operator, "reviewer")
        self.assertEqual(history[1].reviewed_at, self.cfg["as_of"].isoformat())
        self.assertEqual(usage_events.recent(self.db, self.cfg, limit=1), history[:1])
        self.assertFalse(usage_events.recent(self.db, dict(self.cfg, patrol=2)))
        self.assertFalse(usage_events.recent(self.db, self.cfg, limit=0))

    def test_unseen_burst_survives_minute_boundary_and_review_targets_only_latest(self):
        self.save(minutes="1")
        self.cfg["as_of"] += timedelta(seconds=59)
        recent_usage.record(self.db, self.cfg, {1: (GB, GB)})
        usage_events.observe(self.db, self.cfg)
        first = self.pending()["rapid"]
        self.cfg["as_of"] += timedelta(seconds=2)
        missed = self.pending()["rapid"]
        self.assertEqual(missed.activity, first.activity)
        self.assertEqual(missed.event_id, first.event_id)
        self.assertIsNotNone(missed.triggered_at)

        # The next poll already exceeds the threshold. Even a two-second-old
        # review form must not acknowledge the replacement episode.
        recent_usage.record(self.db, self.cfg, {1: (GB, 2 * GB)})
        usage_events.observe(self.db, self.cfg)
        with self.assertRaises(Problem) as stale:
            self.review(missed)
        self.assertEqual(stale.exception.status, 409)
        latest = self.pending()["rapid"]
        self.assertNotEqual(latest.event_id, first.event_id)
        recent_usage.record(self.db, self.cfg, {1: (GB, 0)})
        usage_events.observe(self.db, self.cfg)
        self.assertEqual(self.pending()["rapid"].used, 4 * GB)
        self.cfg["as_of"] += timedelta(minutes=1)
        usage_events.observe(self.db, self.cfg)
        saved = self.pending()["rapid"]
        self.assertEqual(saved.activity, latest.activity)
        self.assertEqual(saved.used, 3 * GB)
        self.assertEqual(saved.triggered_at, usage_events.recent(self.db, self.cfg)[0].last)
        self.review(saved)
        self.assertFalse(self.pending())
        self.assertEqual(
            [(e.used, e.status) for e in usage_events.recent(self.db, self.cfg)],
            [(3 * GB, "reviewed"), (2 * GB, "inactive")],
        )

    def test_rapid_queue_obeys_cycle_eligibility_settings_and_retention(self):
        self.cfg["as_of"] = datetime(2026, 1, 1, tzinfo=UTC)
        recent_usage.record(self.db, self.cfg, {1: (GB, GB)})
        usage_events.observe(self.db, self.cfg)
        self.cfg["as_of"] += timedelta(hours=2)
        self.save(percent="75")
        self.assertEqual(self.pending()["rapid"].used, 2 * GB)
        self.db.execute("UPDATE accounts SET status='suspended'")
        self.assertFalse(self.pending())
        self.db.execute("UPDATE accounts SET status='active'")
        with patch.dict(self.cfg, start=self.cfg["end"]):
            self.assertFalse(self.pending())
        with patch.dict(self.cfg, as_of=self.cfg["as_of"] + timedelta(days=30)):
            self.assertFalse(self.pending())
        self.save(rapid_mode="off")
        self.save(rapid_mode="on", rapid_gb="2")
        self.assertFalse(self.pending())
        self.assertIsNone(self.db.execute("SELECT 1 FROM rapid_inbox").fetchone())

    def test_history_keeps_distinct_bursts_and_original_settings(self):
        recent_usage.record(self.db, self.cfg, {1: (2**62, 2**62)})
        usage_events.observe(self.db, self.cfg)
        self.cfg["as_of"] += timedelta(minutes=60)
        usage_events.observe(self.db, self.cfg)
        (initial,) = usage_events.recent(self.db, self.cfg)
        self.assertEqual((initial.used, initial.minutes, initial.status), (2**63, 60, "pending"))
        recent_usage.record(self.db, self.cfg, {1: (GB, GB)})
        usage_events.observe(self.db, self.cfg)
        self.save(minutes="10", rapid_gb="1.5")
        self.review(self.pending()["rapid"])  # Reviewed before the next poll.
        usage_events.observe(self.db, self.cfg)
        history = usage_events.recent(self.db, self.cfg)
        self.assertEqual(
            [(e.minutes, e.status) for e in history],
            [(10, "reviewed"), (60, "inactive"), (60, "inactive")],
        )
        self.assertEqual(history[0].limit, 1_500_000_000)
        self.assertEqual(history[1].limit, 2 * GB)
        self.assertEqual(history[2], replace(initial, status="inactive"))
        with patch.object(usage_events, "_MAX_EVENTS", 2):
            usage_events.observe(self.db, self.cfg)
        self.assertEqual(usage_events.recent(self.db, self.cfg), history[:2])

    def test_history_expires_before_cleanup_without_masking_the_live_warning(self):
        self.db.execute("INSERT INTO usage VALUES(1,1,?,?,?)", (self.cfg["start"], 2 * GB, 8 * GB))
        self.cfg["as_of"] = datetime(2026, 1, 1, tzinfo=UTC)
        usage_events.observe(self.db, self.cfg)
        self.cfg["as_of"] += timedelta(days=30, minutes=1)
        self.assertFalse(usage_events.recent(self.db, self.cfg, current=[]))
        visible = usage_events.recent(self.db, self.cfg)
        self.assertEqual(visible[0].last, self.cfg["as_of"].isoformat())
        usage_events.observe(self.db, self.cfg)
        self.assertEqual(usage_events.recent(self.db, self.cfg), visible)
        self.assertEqual(self.db.execute("SELECT count(*) FROM usage_events").fetchone()[0], 1)


class WarningUpgradeTests(unittest.TestCase):
    def test_v27_restores_latest_eligible_unreviewed_burst_once(self):
        fresh_state(self)
        with state.database(write=True) as db:
            cfg = state.config(db)
            scope = usage_warnings.warning_scope(cfg, 2 * GB)
            stamp = cfg["as_of"].isoformat()
            db.execute("DROP TABLE rapid_inbox")
            db.execute("PRAGMA user_version=27")
            for uid in range(1, 5):
                name = f"Example {uid}"
                db.execute(
                    "INSERT INTO people(id,name_key,full_name) VALUES(?,?,?)", (uid, name, name)
                )
                db.execute(
                    """INSERT INTO accounts(id,patrol,person,username,full_name,name_key,created,status)
                       VALUES(?,1,?,?,?,?,?,'active')""",
                    (uid, uid, f"example{uid}", name, name, stamp),
                )
                for total in (2 * GB, 3 * GB):
                    db.execute(
                        """INSERT INTO usage_events(account,kind,scope,observed,used,threshold,
                                                   minutes,active,reviewed_at)
                           VALUES(?,'rapid',?,?,?,?,?,0,?)""",
                        (
                            uid,
                            "previous" if uid == 3 else scope,
                            stamp,
                            str(total),
                            2 * GB,
                            20 if uid == 4 else 60,
                            stamp if uid == 2 and total == 3 * GB else None,
                        ),
                    )
        state.init()
        state.init()
        with state.database(write=True) as db:
            cfg = state.config(db)
            self.assertEqual(db.execute("SELECT count(*) FROM rapid_inbox").fetchone()[0], 1)
            (alert,) = usage_warnings.pending(
                db, cfg, usage_warnings.active_members(db, cfg), usage_warnings.read(db)
            )
            self.assertEqual((alert.account, alert.used, alert.triggered_at), (1, 3 * GB, stamp))
            self.assertIsNone(alert.activity)
            usage_warnings.review(
                db, cfg, "reviewer", {"kind": "rapid", "id": "1", "token": alert.token}
            )
            self.assertFalse(db.execute("SELECT 1 FROM rapid_inbox").fetchall())
            self.assertEqual(db.execute("SELECT count(*) FROM usage_events").fetchone()[0], 8)

    def test_upgrade_and_snapshot_keep_settings_without_short_lived_activity(self):
        fresh_state(self)
        transient = ("recent_usage", "usage_reviews", "rapid_inbox", "usage_events", "outage_polls")
        with state.database(write=True) as db:
            for table in (*transient, "usage_warning_settings"):
                db.execute(f"DROP TABLE {table}")
            db.execute("ALTER TABLE traffic_state DROP COLUMN last_unsupported")
            db.execute("UPDATE traffic_state SET unsupported=2")
            db.execute("PRAGMA user_version=13")
        cli.backup()
        state.init()
        with state.database(write=True) as db:
            self.assertEqual(db.execute("PRAGMA user_version").fetchone()[0], state.SCHEMA_VERSION)
            self.assertEqual(
                tuple(
                    db.execute("SELECT unsupported,last_unsupported FROM traffic_state").fetchone()
                ),
                (2, 0),
            )
            usage_warnings.save(db, "editor", usage_warnings.read(db).form() | {"percent": "67"})
            db.execute(
                "INSERT INTO people(id,name_key,full_name) VALUES(1,'alex example','Alex Example')"
            )
            db.execute(
                """INSERT INTO accounts(id,patrol,person,username,full_name,name_key,created,status)
                          VALUES(1,1,1,'alex','Alex Example','alex example',?,'active')""",
                (state.now(),),
            )
            recent_usage.record(db, state.config(db), {1: (GB, GB)})
            from libertybridge import outage_usage

            cfg = state.config(db)
            outage_usage.record(db, cfg, cfg["as_of"], None, {}, {})
            usage_events.observe(db, state.config(db))
            db.execute("INSERT INTO usage_reviews VALUES(1,'rapid','example',123)")
        state.init()
        with closing(sqlite3.connect(cli.backup())) as copy, state.database() as db:
            for table in transient:
                self.assertIsNone(copy.execute(f"SELECT 1 FROM {table}").fetchone())
                self.assertIsNotNone(db.execute(f"SELECT 1 FROM {table}").fetchone())
            self.assertEqual(usage_warnings.read(copy).percent, 67)
            self.assertEqual(usage_warnings.read(db), usage_warnings.read(copy))

    def test_v20_upgrade_keeps_reviews_and_does_not_invent_trigger_amounts(self):
        fresh_state(self)
        with state.database(write=True) as db:
            db.execute("DROP TABLE usage_events")
            db.execute("DROP INDEX usage_by_person_cycle")
            db.execute("PRAGMA user_version=20")
            db.execute(
                "INSERT INTO people(id,name_key,full_name) VALUES(1,'alex example','Alex Example')"
            )
            db.execute(
                """INSERT INTO accounts(id,patrol,person,username,full_name,name_key,created,status)
                          VALUES(1,1,1,'alex','Alex Example','alex example',?,'active')""",
                (state.now(),),
            )
            cfg = state.config(db)
            recent_usage.record(db, cfg, {1: (GB, GB)})
            scope = f"1|{cfg['start']}|{2 * GB}"
            db.execute(
                "INSERT INTO usage_reviews VALUES(1,'rapid',?,?)",
                (scope, int(cfg["as_of"].timestamp())),
            )
        state.init()
        state.init()
        with state.database() as db:
            self.assertEqual(db.execute("PRAGMA user_version").fetchone()[0], state.SCHEMA_VERSION)
            self.assertTrue(db.execute("PRAGMA index_info(usage_by_person_cycle)").fetchall())
            self.assertEqual(db.execute("SELECT scope FROM usage_reviews").fetchone()[0], scope)
            self.assertFalse(usage_events.recent(db, cfg))
