"""Synthetic matches only. No DNS, traffic capture or external host access."""

import os
import sqlite3
import unittest
from contextlib import closing
from datetime import timedelta
from tempfile import TemporaryDirectory
from unittest.mock import patch

from libertybridge import cli, policy_events as alerts, state, traffic
from libertybridge.identity import Problem

CLIENT = (2, "02:00:00:00:00:12", "10.0.0.12")
OTHER = (2, "02:00:00:00:00:13", "10.0.0.12")
UDP = (CLIENT, "gambling", "udp", "gaming.test", 30_000)
TLS = (CLIENT, "gambling", "tls", "gaming.test", 40_000)
HTTP = (CLIENT, "adult", "http", "restricted.test", 50_000)


def catalog(host):
    site = host.decode("ascii")
    for domain, category in (("gaming.test", "gambling"), ("restricted.test", "adult")):
        if site == domain or site.endswith("." + domain):
            return category, domain
    return "unknown", ""


class PolicyEventTests(unittest.TestCase):
    def setUp(self):
        folder = self.enterContext(TemporaryDirectory())
        self.enterContext(patch.dict(os.environ, LIBERTYBRIDGE_DATA=folder))
        self.enterContext(patch.object(alerts.policy_domains, "match", side_effect=catalog))
        state.init()
        self.db = self.enterContext(state.database(write=True))
        self.db.execute("INSERT INTO policy VALUES (1,'network','10.0.0.0/24','Lab')")
        self.db.execute("INSERT INTO people(id,full_name,name_key) VALUES(1,'Test User','test user')")
        self.db.execute("""INSERT INTO accounts(id,patrol,person,username,full_name,name_key,created,
                           status,approved_at,approved_by)
                           VALUES(4,1,1,'tester','Test User','test user',?,'active',?,'operator')""",
                        (state.now(), state.now()))
        self.db.execute("INSERT INTO acceptance VALUES(4,1,?,'typed','Test User',NULL)", (state.now(),))
        self.db.execute("INSERT INTO devices(id,account,browser_key,name,last_login) VALUES(3,4,'key','Phone',?)",
                        (state.now(),))
        self.cfg = state.config(self.db)
        # Start just inside a fixed UTC observation window.
        self.start = self.cfg["as_of"].replace(minute=0, second=1, microsecond=0) + timedelta(hours=1)
        self.cfg["as_of"] = self.start

    def link(self):
        endpoint = CLIENT[2], 11234
        policy = traffic.policy(self.db)
        traffic.queue_peer(self.db, 3, endpoint)
        traffic.match_peers(self.db, {endpoint:CLIENT[:2]}, *policy)
        return traffic.bindings(self.db, self.cfg, *policy)

    def record(self, events, owners=None):
        return alerts.record(self.db, self.cfg, events, owners or {})

    def recent(self, limit=100):
        return alerts.recent(self.db, self.cfg, limit)

    def pending(self):
        return alerts.recent(self.db, self.cfg, pending=True)

    def test_shared_review_covers_only_observations_shown_even_in_same_second(self):
        self.record([TLS, TLS], self.link())
        first, = self.pending()
        self.assertNotIn("fingerprint", first)
        self.assertNotIn("token", self.recent()[0])
        self.record([TLS], self.link())
        alerts.review(self.db, self.cfg, "operator", first)
        next_event, = self.pending()
        self.assertEqual((next_event["id"], next_event["count"]), (first["id"], 3))
        self.assertNotEqual(first["token"], next_event["token"])
        with self.assertRaises(Problem) as stale:
            alerts.review(self.db, self.cfg, "other", first)
        self.assertEqual(stale.exception.status, 409)
        alerts.review(self.db, self.cfg, "other", next_event)
        self.assertFalse(self.pending())
        self.assertEqual(self.recent()[0]["downloaded"], 120_000)
        self.record([TLS], self.link())
        self.assertEqual(len(self.pending()), 1)
        self.assertFalse(self.db.execute("SELECT 1 FROM audit WHERE event LIKE '%gaming.test%'").fetchone())

    def test_review_rejects_missing_expired_mismatched_and_reused_group(self):
        self.record([HTTP])
        old, = self.pending()
        alerts.clear(self.db)
        self.record([HTTP, UDP])
        other, current = self.pending()
        self.assertEqual(old["id"], current["id"])
        for invalid in ({}, old, dict(other, id=current["id"]), dict(current, token=current["token"][:-1])):
            with self.assertRaises(Problem):
                alerts.review(self.db, self.cfg, "operator", invalid)
        self.assertEqual(len(self.pending()), 2)
        for changed in (dict(patrol=2), dict(as_of=self.start + timedelta(days=31))):
            with self.assertRaises(Problem):
                alerts.review(self.db, dict(self.cfg, **changed), "operator", current)
        self.assertFalse(self.db.execute("SELECT 1 FROM policy_events WHERE reviewed_count>0").fetchone())

    def test_existing_observations_become_reviewable_on_upgrade(self):
        self.record([HTTP, HTTP])
        self.db.execute("DROP INDEX policy_pending")
        self.db.execute("ALTER TABLE policy_events DROP COLUMN reviewed_count")
        self.db.execute("PRAGMA user_version=17")
        self.db.commit()
        state.init()
        event, = self.pending()
        self.assertEqual(event["downloaded"], 100_000)
        alerts.review(self.db, self.cfg, "operator", event)
        self.db.commit()
        state.init()
        self.assertFalse(self.pending())
        self.assertEqual(self.recent()[0]["downloaded"], 100_000)

    def test_event_validation_uses_current_monitor_catalog(self):
        event = (CLIENT, "adult", "tls", "refreshed.test", 70000)
        def current(name):
            return ("adult", "refreshed.test") if name == b"refreshed.test" else ("unknown", "")

        self.assertEqual(self.record([event]), 0)
        accepted = alerts.record(self.db, self.cfg, [event, HTTP], {}, policy_match=current)
        self.assertEqual(accepted, 1)
        self.assertEqual([r["site"] for r in self.recent()], ["refreshed.test"])

    def test_group_by_client_evidence_and_window(self):
        self.assertEqual(self.record([UDP, UDP, TLS, HTTP]), 4)
        self.cfg["as_of"] = self.start + timedelta(minutes=13)
        self.record([UDP])
        rows = self.recent()
        self.assertEqual(len(rows), 3)
        self.assertEqual({r["evidence"]:r["count"] for r in rows}, {"udp":3, "tls":1, "http":1})
        self.assertEqual({r["evidence"]:r["downloaded"] for r in rows},
                         {"udp":90_000, "tls":40_000, "http":50_000})
        self.assertEqual(rows[0]["first"], self.start.isoformat())
        self.assertEqual(rows[0]["last"], self.cfg["as_of"].isoformat())
        self.assertEqual(rows[0]["address"], CLIENT[2])
        self.assertIsNone(rows[0]["device"])
        self.assertNotIn("fingerprint", rows[0])
        self.record([(OTHER, *UDP[1:])])
        self.cfg["as_of"] = self.start + timedelta(minutes=15)
        self.record([UDP])
        self.assertEqual(len(self.recent()), 5)
        self.assertEqual(len(self.recent(2)), 2)
        self.assertEqual(self.recent(0), [])

    def test_no_retroactive_matching_or_blended_evidence(self):
        self.record([UDP])
        owners = self.link()
        self.record([UDP])  # Link was unknown at the start of this interval.
        self.record([UDP, TLS], owners)
        self.db.execute("UPDATE devices SET paused=1")
        self.record([UDP], owners)
        self.db.execute("DELETE FROM traffic_links")
        self.assertEqual(len(self.recent()), 3)
        anonymous, = (r for r in self.recent() if r["account"] is None)
        self.assertEqual(anonymous["count"], 3)
        self.assertEqual(anonymous["downloaded"], 90_000)
        self.assertIsNone(anonymous["username"])
        self.assertIsNone(anonymous["name"])
        for row in self.recent():
            if row["account"] is not None:
                self.assertEqual((row["account"],row["device"],row["full_name"],row["name"]),
                                 (4,3,"Test User","Phone"))
                self.assertIsNone(row["address"])
        self.assertNotIn(CLIENT[1], str(self.recent()))
        self.assertFalse(self.db.execute("SELECT * FROM usage").fetchall())
        self.assertFalse(self.db.execute("SELECT * FROM traffic_hours").fetchall())

    def test_malformed_or_excessive_data_is_discarded(self):
        self.assertEqual(self.record(None), 0)
        self.assertEqual(self.record(42), 0)
        invalid = [None, {}, "value", ("incomplete",), (None,*UDP[1:]),
                   ((True,CLIENT[1],CLIENT[2]),*UDP[1:]),
                   ((0,"bad",CLIENT[2]),*UDP[1:]),
                   ((1,CLIENT[1],"192.0.2.13"),*UDP[1:]),
                   ((1,CLIENT[1],"10.0.0.1%zone"),*UDP[1:]),
                   (CLIENT,"gambling","payload","gaming.test", 50_000),
                   (CLIENT,"adult","http","gaming.test", 50_000),
                   (CLIENT,"unknown","http","invalid.test", 50_000)]
        invalid.extend((CLIENT,"gambling","tls",site, 50_000) for site in (
            None, b"gaming.test", "unmatched.test", "private.gaming.test",
            "https://gaming.test/user", "gaming.test?x", "gaming.test\n", "Z"*260, [], {}
        ))
        self.assertEqual(self.record(invalid + [UDP]), 1)
        self.assertEqual(len(self.recent()), 1)
        self.assertEqual(self.recent()[0]["site"], "gaming.test")
        with patch.object(alerts, "_MAX_INTERVAL", 3):
            self.assertEqual(self.record([UDP] * 16), 3)
        self.assertEqual(self.recent()[0]["count"], 4)

    def test_no_dns_attempts_or_invalid_downloads_ever_persist(self):
        invalid = [(CLIENT, "gambling", "dns", "gaming.test"),
                   (CLIENT, "gambling", "dns", "gaming.test", 4096),
                   (CLIENT, "gambling", "attempt", "gaming.test", 4096)]
        for event in (UDP, TLS, HTTP):
            invalid.append(event[:-1])
            invalid.extend((*event[:-1], value) for value in (0, -1, 1.0, "123", None, True, 2**63))
        self.assertEqual(self.record(invalid, self.link()), 0)
        self.assertFalse(self.recent())
        self.assertFalse(self.db.execute("SELECT * FROM policy_events").fetchone())
        self.assertFalse(self.db.execute("SELECT * FROM policy_event_scope").fetchone())

    def test_valid_deltas_sum_and_cannot_overflow_across_intervals(self):
        self.assertEqual(self.record([TLS, (*TLS[:-1], 7)]), 2)
        self.assertEqual(self.record([(*TLS[:-1], 2**63 - 1)]), 0)
        self.assertEqual(self.record([(*TLS[:-1], 11)]), 1)
        (row,) = self.recent()
        self.assertEqual((row["count"], row["downloaded"]), (3, 40_018))

    def test_invalid_catalog_preserves_monthly_accounting(self):
        self.db.execute(
            "INSERT INTO traffic_hours VALUES(1,'window',?,'unassigned','unknown',4,5)",
            (self.start.isoformat(),),
        )
        with patch.object(alerts.policy_domains, "match", side_effect=ImportError):
            self.assertEqual(self.record([UDP]), 0)
        self.assertFalse(self.recent())
        counts = self.db.execute("SELECT uploaded,downloaded FROM traffic_hours").fetchone()
        self.assertEqual(tuple(counts), (4, 5))

    def test_daily_backup_excludes_matches_and_grouping_key(self):
        self.record([UDP, TLS], self.link())
        self.db.commit()
        with closing(sqlite3.connect(cli.backup())) as copy:
            self.assertFalse(copy.execute("SELECT * FROM policy_events").fetchone())
            self.assertFalse(copy.execute("SELECT * FROM policy_event_scope").fetchone())
        self.assertEqual(len(self.recent()), 2)

    def test_retention_is_limited_to_current_patrol_and_30_days(self):
        with patch.object(alerts, "_MAX_GROUPS", 2):
            self.record([UDP, TLS, HTTP])
            self.assertEqual(len(self.recent()), 2)
        self.cfg["as_of"] = self.start + timedelta(days=30, seconds=1)
        self.assertFalse(self.recent())
        self.record([])
        self.assertEqual(self.db.execute("SELECT count(*) FROM policy_events").fetchone()[0], 0)
        self.record([HTTP])
        self.cfg["patrol"] += 1
        self.assertFalse(self.recent())
        self.record([TLS])
        self.assertEqual([row["evidence"] for row in self.recent()], ["tls"])
        alerts.clear(self.db)
        self.assertFalse(self.recent())
        self.assertFalse(self.db.execute("SELECT * FROM policy_event_scope").fetchone())
